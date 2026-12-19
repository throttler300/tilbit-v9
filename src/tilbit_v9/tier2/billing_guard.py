"""Tier 2/3 Prepaid Atomic Billing Guard & 5-Driver Cost Pricing.

Kills Claude Pass 2 Red-Team:
- P1-2: Unpriced query egress & unbounded response size (prices QUERY_BYTES >= $0.10/GB
  and enforces a hard 64 MiB per-query response cap).
- P1-5: Non-atomic query balance checks (uses PostgreSQL SELECT ... FOR UPDATE atomic
  reserve -> settle/release so concurrent requests can NEVER overdraw below $0).
- P0-2: Starter-credit WORM hole (strictly separates paid_cash_micro_usd from
  starter_credit_micro_usd; WORM_RECEIPT_OPS fails closed with WORM_REQUIRES_PAID_BALANCE
  unless funded by real paid cash).
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Literal
from uuid import UUID, uuid4

import psycopg

OpType = Literal[
    "INGEST_BYTES",
    "STORAGE_GB_MO",
    "QUERY_BYTES",
    "KMS_OPS",
    "WORM_RECEIPT_OPS",
]

# 1 USD = 1,000,000 micro-USD (exact integer arithmetic, zero float drift)
MICRO_USD_PER_USD = 1_000_000
BYTES_PER_GB = 1_000_000_000

# Hard per-query egress cap (kills P1-2 unbounded grantee egress)
MAX_QUERY_RESPONSE_BYTES = 64 * 1024 * 1024  # 64 MiB

# Normative 5-driver price schedule (micro-USD)
PRICE_INGEST_PER_GB_MICRO_USD = 50_000        # $0.05 / GB ingested
PRICE_STORAGE_PER_GB_MO_MICRO_USD = 250_000   # $0.25 / GB-mo (managed compressed bytes)
PRICE_QUERY_EGRESS_PER_GB_MICRO_USD = 120_000 # $0.12 / GB egress (>= $0.10/GB floor)
PRICE_KMS_PER_OP_MICRO_USD = 10               # $0.01 / 1,000 KMS decrypt/wrap ops
PRICE_WORM_RECEIPT_MICRO_USD = 50_000         # $0.05 / immutable hash-only WORM receipt


class PaymentRequiredError(PermissionError):
    """HTTP 402 PAYMENT_REQUIRED hard-stop circuit breaker."""

    status_code = 402

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"402 {code}: {message}")


class QueryResponseCapError(ValueError):
    """HTTP 413 PAYLOAD_TOO_LARGE hard cap on single-query egress."""

    status_code = 413

    def __init__(self, requested_bytes: int, cap_bytes: int = MAX_QUERY_RESPONSE_BYTES) -> None:
        self.code = "QUERY_EGRESS_CAP_EXCEEDED"
        self.requested_bytes = requested_bytes
        self.cap_bytes = cap_bytes
        super().__init__(f"413 {self.code}: {requested_bytes} bytes > cap {cap_bytes} bytes")


@dataclass(frozen=True, slots=True)
class AccountBalanceSnapshot:
    account_id: str
    paid_cash_micro_usd: int
    starter_credit_micro_usd: int
    reserved_paid_micro_usd: int
    reserved_starter_micro_usd: int
    paid_through_us: int | None

    @property
    def available_paid_micro_usd(self) -> int:
        return self.paid_cash_micro_usd - self.reserved_paid_micro_usd

    @property
    def available_starter_micro_usd(self) -> int:
        return self.starter_credit_micro_usd - self.reserved_starter_micro_usd

    @property
    def available_total_micro_usd(self) -> int:
        return self.available_paid_micro_usd + self.available_starter_micro_usd


@dataclass(frozen=True, slots=True)
class CreditReservation:
    reservation_id: str
    account_id: str
    op_type: OpType
    estimated_units: int
    reserved_paid_micro_usd: int
    reserved_starter_micro_usd: int

    @property
    def total_reserved_micro_usd(self) -> int:
        return self.reserved_paid_micro_usd + self.reserved_starter_micro_usd

    @property
    def funded_by_paid_cash(self) -> bool:
        return self.reserved_paid_micro_usd > 0 and self.reserved_starter_micro_usd == 0


def calculate_cost_micro_usd(op_type: OpType, units: int) -> int:
    """Deterministic ceiling-rounded micro-USD cost for each of the 5 cost drivers."""
    if units < 0:
        raise ValueError("units must be >= 0")
    if units == 0:
        return 0
    if op_type == "INGEST_BYTES":
        return max(1, math.ceil(units * PRICE_INGEST_PER_GB_MICRO_USD / BYTES_PER_GB))
    if op_type == "STORAGE_GB_MO":
        # units = stored bytes for 1 month
        return max(1, math.ceil(units * PRICE_STORAGE_PER_GB_MO_MICRO_USD / BYTES_PER_GB))
    if op_type == "QUERY_BYTES":
        if units > MAX_QUERY_RESPONSE_BYTES:
            raise QueryResponseCapError(units)
        return max(1, math.ceil(units * PRICE_QUERY_EGRESS_PER_GB_MICRO_USD / BYTES_PER_GB))
    if op_type == "KMS_OPS":
        return units * PRICE_KMS_PER_OP_MICRO_USD
    if op_type == "WORM_RECEIPT_OPS":
        return units * PRICE_WORM_RECEIPT_MICRO_USD
    raise ValueError(f"Unknown op_type {op_type!r}")


def fund_account(
    conn: psycopg.Connection,
    *,
    account_id: str | UUID,
    paid_cash_micro_usd: int = 0,
    starter_credit_micro_usd: int = 0,
    paid_through_us: int | None = None,
    now_us: int | None = None,
) -> AccountBalanceSnapshot:
    """Create or top-up an account's prepaid balance (paid cash and starter credits kept strictly separate)."""
    ts = int(time.time() * 1_000_000) if now_us is None else now_us
    aid = str(account_id)
    with conn.transaction():
        row = conn.execute(
            """
            INSERT INTO billing.account_balances (
              account_id, paid_cash_micro_usd, starter_credit_micro_usd, paid_through_us, updated_at_us
            )
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (account_id) DO UPDATE SET
              paid_cash_micro_usd = billing.account_balances.paid_cash_micro_usd + EXCLUDED.paid_cash_micro_usd,
              starter_credit_micro_usd = billing.account_balances.starter_credit_micro_usd + EXCLUDED.starter_credit_micro_usd,
              paid_through_us = GREATEST(
                COALESCE(billing.account_balances.paid_through_us, 0),
                COALESCE(EXCLUDED.paid_through_us, 0)
              ),
              updated_at_us = EXCLUDED.updated_at_us
            RETURNING
              account_id::text, paid_cash_micro_usd, starter_credit_micro_usd,
              reserved_paid_micro_usd, reserved_starter_micro_usd, paid_through_us
            """,
            (aid, paid_cash_micro_usd, starter_credit_micro_usd, paid_through_us, ts),
        ).fetchone()
    assert row is not None
    return AccountBalanceSnapshot(*row)


def get_balance(conn: psycopg.Connection, account_id: str | UUID) -> AccountBalanceSnapshot:
    row = conn.execute(
        """
        SELECT account_id::text, paid_cash_micro_usd, starter_credit_micro_usd,
               reserved_paid_micro_usd, reserved_starter_micro_usd, paid_through_us
        FROM billing.account_balances
        WHERE account_id = %s
        """,
        (str(account_id),),
    ).fetchone()
    if row is None:
        raise PaymentRequiredError("ACCOUNT_UNFUNDED", f"No prepaid balance for account {account_id}")
    return AccountBalanceSnapshot(*row)


def reserve_credits(
    conn: psycopg.Connection,
    *,
    account_id: str | UUID,
    op_type: OpType,
    estimated_units: int,
    dataset_id: str | UUID | None = None,
    reservation_id: str | UUID | None = None,
    now_us: int | None = None,
) -> CreditReservation:
    """Atomically reserve prepaid credits with SELECT ... FOR UPDATE before running any billable op."""
    cost = calculate_cost_micro_usd(op_type, estimated_units)
    rid = str(uuid4()) if reservation_id is None else str(reservation_id)
    aid = str(account_id)
    ds_id = str(dataset_id) if dataset_id is not None else None
    ts = int(time.time() * 1_000_000) if now_us is None else now_us

    with conn.transaction():
        row = conn.execute(
            """
            SELECT paid_cash_micro_usd, starter_credit_micro_usd,
                   reserved_paid_micro_usd, reserved_starter_micro_usd
            FROM billing.account_balances
            WHERE account_id = %s
            FOR UPDATE
            """,
            (aid,),
        ).fetchone()
        if row is None:
            raise PaymentRequiredError("PAYMENT_REQUIRED", f"Account {aid} has no prepaid balance")

        paid_cash, starter_credit, res_paid, res_starter = row
        avail_paid = paid_cash - res_paid
        avail_starter = starter_credit - res_starter

        if op_type == "WORM_RECEIPT_OPS":
            # Strictly block starter/trial credits from triggering immutable WORM receipts (P0-2)
            if avail_paid < cost:
                raise PaymentRequiredError(
                    "WORM_REQUIRES_PAID_BALANCE",
                    f"WORM receipt requires {cost} micro-USD paid cash; available paid={avail_paid} (starter={avail_starter} ineligible)",
                )
            take_paid = cost
            take_starter = 0
        else:
            if avail_paid + avail_starter < cost:
                raise PaymentRequiredError(
                    "PAYMENT_REQUIRED",
                    f"Insufficient prepaid balance for {op_type}: need {cost} micro-USD, available={avail_paid + avail_starter}",
                )
            # Spend starter credits first on non-WORM ops, then paid cash
            take_starter = min(avail_starter, cost)
            take_paid = cost - take_starter

        conn.execute(
            """
            UPDATE billing.account_balances
            SET reserved_paid_micro_usd = reserved_paid_micro_usd + %s,
                reserved_starter_micro_usd = reserved_starter_micro_usd + %s,
                updated_at_us = %s
            WHERE account_id = %s
            """,
            (take_paid, take_starter, ts, aid),
        )
        conn.execute(
            """
            INSERT INTO billing.billing_reservations (
              reservation_id, account_id, dataset_id, op_type, estimated_units,
              reserved_paid_micro_usd, reserved_starter_micro_usd, state, created_at_us
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'RESERVED', %s)
            """,
            (rid, aid, ds_id, op_type, estimated_units, take_paid, take_starter, ts),
        )

    return CreditReservation(
        reservation_id=rid,
        account_id=aid,
        op_type=op_type,
        estimated_units=estimated_units,
        reserved_paid_micro_usd=take_paid,
        reserved_starter_micro_usd=take_starter,
    )


def settle_reservation(
    conn: psycopg.Connection,
    *,
    reservation_id: str | UUID,
    actual_units: int,
    now_us: int | None = None,
) -> int:
    """Atomically settle a RESERVED hold for actual_units, refunding any unused reserved balance."""
    rid = str(reservation_id)
    ts = int(time.time() * 1_000_000) if now_us is None else now_us

    with conn.transaction():
        rrow = conn.execute(
            """
            SELECT account_id::text, op_type, reserved_paid_micro_usd, reserved_starter_micro_usd, state
            FROM billing.billing_reservations
            WHERE reservation_id = %s
            FOR UPDATE
            """,
            (rid,),
        ).fetchone()
        if rrow is None:
            raise ValueError(f"Unknown reservation {rid}")
        aid, op_type, res_paid, res_starter, state = rrow
        if state != "RESERVED":
            raise ValueError(f"Reservation {rid} is already {state}")

        actual_cost = calculate_cost_micro_usd(op_type, actual_units)
        total_reserved = res_paid + res_starter
        # Never charge more than reserved in settlement (fail closed if actual > reserved)
        if actual_cost > total_reserved:
            raise PaymentRequiredError(
                "SETTLEMENT_EXCEEDS_RESERVATION",
                f"Actual cost {actual_cost} > reserved {total_reserved} micro-USD",
            )

        # Charge starter portion first, then paid cash
        charge_starter = min(res_starter, actual_cost)
        charge_paid = actual_cost - charge_starter

        # Lock account balance and apply atomic debit + reservation release
        conn.execute(
            "SELECT 1 FROM billing.account_balances WHERE account_id = %s FOR UPDATE",
            (aid,),
        )
        conn.execute(
            """
            UPDATE billing.account_balances
            SET paid_cash_micro_usd = paid_cash_micro_usd - %s,
                starter_credit_micro_usd = starter_credit_micro_usd - %s,
                reserved_paid_micro_usd = reserved_paid_micro_usd - %s,
                reserved_starter_micro_usd = reserved_starter_micro_usd - %s,
                updated_at_us = %s
            WHERE account_id = %s
            """,
            (charge_paid, charge_starter, res_paid, res_starter, ts, aid),
        )
        conn.execute(
            """
            UPDATE billing.billing_reservations
            SET actual_units = %s,
                settled_micro_usd = %s,
                state = 'SETTLED',
                settled_at_us = %s
            WHERE reservation_id = %s
            """,
            (actual_units, actual_cost, ts, rid),
        )
    return actual_cost


def release_reservation(
    conn: psycopg.Connection,
    *,
    reservation_id: str | UUID,
    now_us: int | None = None,
) -> None:
    """Release an unused reservation back to available balance on failed/aborted ops."""
    rid = str(reservation_id)
    ts = int(time.time() * 1_000_000) if now_us is None else now_us

    with conn.transaction():
        rrow = conn.execute(
            """
            SELECT account_id::text, reserved_paid_micro_usd, reserved_starter_micro_usd, state
            FROM billing.billing_reservations
            WHERE reservation_id = %s
            FOR UPDATE
            """,
            (rid,),
        ).fetchone()
        if rrow is None:
            raise ValueError(f"Unknown reservation {rid}")
        aid, res_paid, res_starter, state = rrow
        if state != "RESERVED":
            return

        conn.execute(
            "SELECT 1 FROM billing.account_balances WHERE account_id = %s FOR UPDATE",
            (aid,),
        )
        conn.execute(
            """
            UPDATE billing.account_balances
            SET reserved_paid_micro_usd = reserved_paid_micro_usd - %s,
                reserved_starter_micro_usd = reserved_starter_micro_usd - %s,
                updated_at_us = %s
            WHERE account_id = %s
            """,
            (res_paid, res_starter, ts, aid),
        )
        conn.execute(
            """
            UPDATE billing.billing_reservations
            SET state = 'RELEASED', settled_at_us = %s
            WHERE reservation_id = %s
            """,
            (ts, rid),
        )
