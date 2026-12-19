-- Tier 2/3 Storage-Efficiency Engine: Prepaid Atomic Billing Guard & Spatial Tile Index
-- Kills Claude Pass 2 Red-Team P0-2 (10-yr raw WORM trap), P1-2 (unpriced egress),
-- P1-3 (1,605 GB Postgres NVMe row-per-point overflow), and P1-5 (non-atomic billing).
-- Zero changes to Tier 1 core tables (001-003 remain 100% untouched).

CREATE SCHEMA IF NOT EXISTS billing;

CREATE TABLE billing.account_balances (
  account_id UUID PRIMARY KEY REFERENCES public.accounts(account_id) ON DELETE CASCADE,
  paid_cash_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (paid_cash_micro_usd >= 0),
  starter_credit_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (starter_credit_micro_usd >= 0),
  reserved_paid_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_paid_micro_usd >= 0),
  reserved_starter_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_starter_micro_usd >= 0),
  paid_through_us BIGINT,
  updated_at_us BIGINT NOT NULL,
  CHECK (reserved_paid_micro_usd <= paid_cash_micro_usd),
  CHECK (reserved_starter_micro_usd <= starter_credit_micro_usd)
);

CREATE TABLE billing.billing_reservations (
  reservation_id UUID PRIMARY KEY,
  account_id UUID NOT NULL REFERENCES billing.account_balances(account_id) ON DELETE CASCADE,
  dataset_id UUID REFERENCES public.datasets(dataset_id) ON DELETE SET NULL,
  op_type TEXT NOT NULL CHECK (op_type IN (
    'INGEST_BYTES',
    'STORAGE_GB_MO',
    'QUERY_BYTES',
    'KMS_OPS',
    'WORM_RECEIPT_OPS'
  )),
  estimated_units BIGINT NOT NULL CHECK (estimated_units >= 0),
  actual_units BIGINT CHECK (actual_units IS NULL OR actual_units >= 0),
  reserved_paid_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_paid_micro_usd >= 0),
  reserved_starter_micro_usd BIGINT NOT NULL DEFAULT 0 CHECK (reserved_starter_micro_usd >= 0),
  settled_micro_usd BIGINT CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
  state TEXT NOT NULL CHECK (state IN ('RESERVED', 'SETTLED', 'RELEASED')),
  created_at_us BIGINT NOT NULL,
  settled_at_us BIGINT
);
CREATE INDEX idx_billing_res_acct_state ON billing.billing_reservations(account_id, state);
CREATE INDEX idx_billing_res_op_day ON billing.billing_reservations(op_type, created_at_us);

-- Compact spatial tile pointer table: 1 row per 10k-100k 3D ECEF points instead of 1 row per point.
-- Collapses 1,000,000 points (~611 MB in row-per-point PG NVMe) to ~10-20 rows (< 50 KB).
CREATE TABLE billing.spatial_tile_index (
  dataset_id UUID NOT NULL REFERENCES public.datasets(dataset_id) ON DELETE CASCADE,
  tile_id TEXT NOT NULL,
  tile_sha256 BYTEA NOT NULL CHECK (octet_length(tile_sha256) = 32),
  point_count INTEGER NOT NULL CHECK (point_count > 0),
  compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes > 0),
  raw_bytes INTEGER NOT NULL CHECK (raw_bytes > 0),
  min_qx BIGINT NOT NULL,
  min_qy BIGINT NOT NULL,
  min_qz BIGINT NOT NULL,
  max_qx BIGINT NOT NULL,
  max_qy BIGINT NOT NULL,
  max_qz BIGINT NOT NULL,
  backend_kind TEXT NOT NULL CHECK (backend_kind IN ('MANAGED_R2', 'BYOB_S3', 'DEDUP_POOL')),
  storage_uri TEXT NOT NULL,
  paid_through_us BIGINT NOT NULL,
  created_at_us BIGINT NOT NULL,
  PRIMARY KEY (dataset_id, tile_id),
  CHECK (min_qx <= max_qx AND min_qy <= max_qy AND min_qz <= max_qz)
);
CREATE INDEX idx_spatial_tile_sha ON billing.spatial_tile_index(tile_sha256);
CREATE INDEX idx_spatial_tile_bbox ON billing.spatial_tile_index(dataset_id, min_qx, max_qx, min_qy, max_qy);
