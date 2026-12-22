"""Revocation witness: current portable-share revocation held outside the owner's reach.

Why this exists
---------------
A reader that only sees the published files cannot tell a current "active" status from a
saved one. The owner-run revocation service answers with current state, but its state lives
in files the owner's own user can rewrite on a host where append-only flags are not
available, and a reader on another computer cannot reach the owner's loopback.

The witness is a separate process that runs as a different unprivileged user (default
"nobody"), keeps its own copy of every export's revocation state in a directory only that
user can read or write, and answers readers with a fresh owner-signed answer (the owner
status-signing key is handed to it once, over loopback, at export). Revocation in the
witness is sticky. It accepts writes (register, revoke, key deposit) only from loopback
connections, and it has no operation that sets a channel back to active, deletes a channel,
or replaces a key.

An owner-user writer can rewrite every owner file, including the local revocation logs, but
cannot write, delete or replace the witness state, cannot signal the witness process, and
cannot make the witness answer "active" for a revoked channel. Root can; that is outside
what file permissions can stop.

Readers use the witness as the authority for "active":
  * a reader with no local owner service state (another computer, or the owner state moved
    away) asks the witness at the URL in the owner-signed status, or at the built-in default;
  * a reader on the owner host asks its local service first; a local "revoked" is final, and
    a local "active" is confirmed with the witness before the share opens.
If the witness cannot be reached or does not know the channel, the open fails closed.

Local stand-in: the witness listens on 127.0.0.1 (owner writes and host readers) and on
10.203.1.1 (the veth address the simulated remote computer can reach). In production the
same protocol belongs on the already public Tilbit Worker as a durable, append-only store.
It is not deployed by this change.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tilbit_v9.local_store import LocalStoreError
from tilbit_v9.tier1.crypto import jcs_dumps

LIVE_FORMAT = "tilbit-v9-portable-live-revocation-v1"
_LIVE_SIG_CONTEXT = b"tilbit-v9-portable-live-revocation-v1|"
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX_RE = re.compile(r"^[0-9a-f]{16,128}$")

WITNESS_PORT = int(os.environ.get("TILBIT_REVOCATION_WITNESS_PORT", "18787"))
WITNESS_USER = os.environ.get("TILBIT_REVOCATION_WITNESS_USER", "nobody")
DEFAULT_WITNESS_URL = f"http://10.203.1.1:{WITNESS_PORT}"
LOCAL_WITNESS_URL = f"http://127.0.0.1:{WITNESS_PORT}"
WITNESS_REMOTE_BINDS = [a for a in os.environ.get("TILBIT_REVOCATION_WITNESS_BINDS", "10.203.1.1").split(",") if a.strip()]

_NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def state_dir() -> Path:
    return Path(os.environ.get("TILBIT_REVOCATION_WITNESS_STATE", "/var/lib/tilbit-revocation-witness"))


def witness_url_default() -> str:
    return os.environ.get("TILBIT_REVOCATION_WITNESS_URL", DEFAULT_WITNESS_URL).strip().rstrip("/")


# ---------------------------------------------------------------------- client (owner side)
def healthy() -> bool:
    try:
        with _NOPROXY.open(LOCAL_WITNESS_URL + "/health", timeout=2) as resp:
            return json.loads(resp.read().decode()).get("witness") == "tilbit-v9"
    except Exception:  # noqa: BLE001
        return False


def ensure_witness() -> None:
    """Start the witness as its separate user if it is not answering."""
    if healthy():
        return
    sd = state_dir()
    subprocess.run(["sudo", "-n", "mkdir", "-p", str(sd)], capture_output=True, timeout=20)
    subprocess.run(["sudo", "-n", "chown", WITNESS_USER, str(sd)], capture_output=True, timeout=20)
    subprocess.run(["sudo", "-n", "chmod", "700", str(sd)], capture_output=True, timeout=20)
    src = str(Path(__file__).resolve().parents[1])
    log = open(os.devnull, "wb")
    subprocess.Popen(
        ["sudo", "-n", "-u", WITNESS_USER, "env", f"PYTHONPATH={src}",
         f"TILBIT_REVOCATION_WITNESS_STATE={sd}", f"TILBIT_REVOCATION_WITNESS_PORT={WITNESS_PORT}",
         f"TILBIT_REVOCATION_WITNESS_BINDS={','.join(WITNESS_REMOTE_BINDS)}",
         sys.executable, "-m", "tilbit_v9.revocation_witness"],
        stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        if healthy():
            return
        time.sleep(0.05)
    raise LocalStoreError("LIVE_STATUS_UNAVAILABLE: revocation witness did not start")


WRITE_SIG_CONTEXT = b"tilbit-v9-revocation-witness-write-v1|"
_WRITE_OPS = {"/v1/witness/key": "key", "/v1/witness/register": "register", "/v1/witness/revoke": "revoke"}


def write_base() -> str:
    """Where the owner sends witness writes. Default: the local witness on loopback.

    Set TILBIT_REVOCATION_WITNESS_WRITE_URL to a remote witness (for example the prepared public
    Worker). Remote writes carry an owner signature, because a public host has no loopback to trust.
    """
    return os.environ.get("TILBIT_REVOCATION_WITNESS_WRITE_URL", LOCAL_WITNESS_URL).strip().rstrip("/")


def sign_write(path: str, doc: dict[str, Any], seed: bytes) -> dict[str, Any]:
    """Add op, a fresh nonce and an Ed25519 signature by the service status key to a write."""
    body = dict(doc)
    body["op"] = _WRITE_OPS[path]
    body["nonce"] = os.urandom(16).hex()
    key = Ed25519PrivateKey.from_private_bytes(seed)
    body["signature_b64"] = _b64e(key.sign(WRITE_SIG_CONTEXT + jcs_dumps(body)))
    return body


def _service_seed(sid: str) -> bytes | None:
    try:
        from tilbit_v9 import revocation_service as rs

        return (rs._service_dir(sid) / "signing.ed25519").read_bytes()
    except Exception:  # noqa: BLE001
        return None


def _post(path: str, doc: dict[str, Any], seed: bytes | None = None) -> dict[str, Any]:
    base = write_base()
    if not base.startswith(("http://127.0.0.1:", "http://localhost:")):
        seed = seed or _service_seed(str(doc.get("service_id", "")))
        if seed is None:
            raise LocalStoreError("WITNESS_REFUSED: no service signing key to sign a remote witness write")
        doc = sign_write(path, doc, seed)
    data = json.dumps(doc).encode()
    req = urllib.request.Request(base + path, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "tilbit-v9"})
    with _NOPROXY.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def _ensure_local_if_local() -> None:
    if write_base().startswith(("http://127.0.0.1:", "http://localhost:")):
        ensure_witness()


def _mirror_to_local_witness() -> bool:
    """When writes go to the prepared Worker running locally (plain http, not this local witness),
    also record them in the local separate-user witness. Its state is not writable by the owner user,
    while the local Worker Durable Object file is. Readers of the local stand-in require both."""
    base = write_base()
    if not base.startswith("http://"):
        return False
    return not base.startswith(("http://127.0.0.1:", "http://localhost:"))


def _post_local_mirror(path: str, doc: dict[str, Any]) -> dict[str, Any]:
    ensure_witness()
    data = json.dumps(doc).encode()
    req = urllib.request.Request(LOCAL_WITNESS_URL + path, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "tilbit-v9"})
    with _NOPROXY.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def deposit_key(service_id: str, seed: bytes) -> None:
    _ensure_local_if_local()
    r = _post("/v1/witness/key", {"service_id": service_id, "seed_b64": _b64e(seed)}, seed)
    if not r.get("ok"):
        raise LocalStoreError(f"WITNESS_REFUSED: key deposit refused: {r}")
    if _mirror_to_local_witness():
        try:
            m = _post_local_mirror("/v1/witness/key", {"service_id": service_id, "seed_b64": _b64e(seed)})
        except Exception as exc:  # noqa: BLE001
            raise LocalStoreError(f"WITNESS_REFUSED: local witness mirror key deposit failed: {exc}") from exc
        if not m.get("ok"):
            raise LocalStoreError(f"WITNESS_REFUSED: local witness mirror key deposit refused: {m}")


def register(service_id: str, channel_id: str, grant_id: str, revoked: bool, key_mask: bytes | None = None,
             masked_kek_sha256: str | None = None) -> None:
    _ensure_local_if_local()
    body: dict[str, Any] = {"service_id": service_id, "channel_id": channel_id,
                            "grant_id": str(grant_id), "revoked": bool(revoked)}
    if key_mask is not None:
        body["key_mask_b64"] = _b64e(key_mask)
    if masked_kek_sha256 is not None:
        body["masked_kek_sha256"] = masked_kek_sha256
    r = _post("/v1/witness/register", body)
    if not r.get("ok"):
        raise LocalStoreError(f"WITNESS_REFUSED: channel registration refused: {r}")
    if _mirror_to_local_witness():
        try:
            m = _post_local_mirror("/v1/witness/register", body)
        except Exception as exc:  # noqa: BLE001
            raise LocalStoreError(f"WITNESS_REFUSED: local witness mirror registration failed: {exc}") from exc
        if not m.get("ok"):
            raise LocalStoreError(f"WITNESS_REFUSED: local witness mirror registration refused: {m}")


def revoke(service_id: str, channel_id: str, grant_id: str) -> None:
    _ensure_local_if_local()
    last: Exception | None = None
    for _ in range(3):
        try:
            r = _post("/v1/witness/revoke", {"service_id": service_id, "channel_id": channel_id,
                                             "grant_id": str(grant_id)})
            if r.get("ok") and r.get("revoked") is True:
                if _mirror_to_local_witness():
                    _revoke_local_mirror(service_id, channel_id, grant_id)
                return
            last = LocalStoreError(f"WITNESS_REFUSED: {r}")
        except LocalStoreError as exc:
            if str(exc).startswith("REVOCATION_WITNESS_UNAVAILABLE: revocation not recorded by the local"):
                raise
            last = exc
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(0.1)
    raise LocalStoreError(f"REVOCATION_WITNESS_UNAVAILABLE: revocation not recorded by the witness: {last}")


def _revoke_local_mirror(service_id: str, channel_id: str, grant_id: str) -> None:
    last: Exception | None = None
    for _ in range(3):
        try:
            r = _post_local_mirror("/v1/witness/revoke", {"service_id": service_id, "channel_id": channel_id,
                                                          "grant_id": str(grant_id)})
            if r.get("ok") and r.get("revoked") is True:
                return
            last = LocalStoreError(f"WITNESS_REFUSED: {r}")
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(0.1)
    raise LocalStoreError(f"REVOCATION_WITNESS_UNAVAILABLE: revocation not recorded by the local witness mirror: {last}")


# ---------------------------------------------------------------------- reader side
def query(base: str, sid: str, chan: str, grant_id: str, nonce: str) -> dict[str, Any]:
    q = urllib.parse.urlencode({"service": sid, "grant_id": grant_id, "channel": chan, "nonce": nonce})
    url = base.rstrip("/") + "/v1/revocation?" + q
    with _NOPROXY.open(urllib.request.Request(url, headers={"User-Agent": "tilbit-v9"}), timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------------- server
# ---------------------------------------------------------------------- stored-record integrity
# Every stored channel record, sticky revoked marker and revocation-log line is signed by a
# witness record key kept in the state dir. An unsigned, badly signed, or misplaced stored item
# is never read as "active": the answer fails closed (or stays revoked when a sticky marker or
# the log says revoked). Limits: the key sits beside the records, so root on this host can read
# it and sign forged items. The sticky marker and the append-only log mean that forging the
# channel record alone is not enough; root can still delete the marker and the log (clearing
# the append-only attribute first, which root can do).
RECORD_FORMAT = "tilbit-v9-witness-record-v1"
MARKER_FORMAT = "tilbit-v9-witness-revoked-marker-v1"
LOG_FORMAT = "tilbit-v9-witness-revocation-log-v1"
HEAD_FORMAT = "tilbit-v9-witness-revocation-log-head-v1"
_REC_CTX = b"tilbit-v9-witness-record-v1|"
_MARK_CTX = b"tilbit-v9-witness-revoked-marker-v1|"
_LOG_CTX = b"tilbit-v9-witness-revocation-log-v1|"
_HEAD_CTX = b"tilbit-v9-witness-revocation-log-head-v1|"
_GENESIS = "0" * 64
_FNAME_RE = re.compile(r"^([0-9a-f]{32})\.([0-9a-f]{32})\.(json|revoked)$")


class StoreState:
    def __init__(self, sd: Path) -> None:
        self.sd = sd
        self.key: Ed25519PrivateKey | None = None
        self.logged: set[tuple[str, str]] = set()
        self.log_ok = False
        self.log_reason = "not loaded"
        self.lines = 0
        self.head = _GENESIS


def _rkey_path(sd: Path) -> Path:
    return sd / "record-signing.ed25519"


def _marker_path(sd: Path, sid: str, chan: str) -> Path:
    return sd / "revoked" / f"{sid}.{chan}.revoked"


def _log_path(sd: Path) -> Path:
    return sd / "revocations.log"


def _head_path(sd: Path) -> Path:
    return sd / "revocations.head"


def _sign_doc(key: Ed25519PrivateKey, ctx: bytes, body: dict[str, Any]) -> dict[str, Any]:
    out = dict(body)
    out["sig_b64"] = _b64e(key.sign(ctx + jcs_dumps(body)))
    return out


def _verify_doc(key: Ed25519PrivateKey, ctx: bytes, doc: Any) -> bool:
    if not isinstance(doc, dict) or not isinstance(doc.get("sig_b64"), str):
        return False
    body = {k: v for k, v in doc.items() if k != "sig_b64"}
    try:
        key.public_key().verify(base64.b64decode(doc["sig_b64"], validate=True), ctx + jcs_dumps(body))
        return True
    except Exception:  # noqa: BLE001
        return False


def _wpriv(p: Path, data: bytes) -> None:
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, p)



def _same_revocation(a: Any, b: Any) -> bool:
    keys = ("seq", "prev", "service_id", "channel_id", "grant_id", "format")
    return isinstance(a, dict) and isinstance(b, dict) and all(a.get(k) == b.get(k) for k in keys)


def _load_log(st: StoreState) -> None:
    """Verify the whole revocation log and its signed head. Any problem sets log_ok False."""
    key = st.key
    assert key is not None
    logged: set[tuple[str, str]] = set()
    prev = _GENESIS
    n = 0
    prev_entry = None
    dups = 0
    last_dup_hash = None
    try:
        raw = _log_path(st.sd).read_bytes()
    except OSError:
        st.log_ok, st.log_reason = False, "revocation log missing"
        return
    if raw and not raw.endswith(b"\n"):
        st.log_ok, st.log_reason = False, "revocation log truncated mid-line"
        return
    try:
        for line in raw.decode("utf-8").splitlines():
            e = json.loads(line)
            if not _verify_doc(key, _LOG_CTX, e) or e.get("format") != LOG_FORMAT:
                raise ValueError("bad log line signature")
            if prev_entry is not None and _same_revocation(e, prev_entry):
                # Exact repeat of the previous entry (same seq, prev, channel), written when two witness
                # processes briefly overlapped. It adds no entry and removes none: skip it.
                dups += 1
                last_dup_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
                continue
            if e.get("seq") != n + 1 or e.get("prev") != prev:
                raise ValueError("broken log chain")
            if not _ID_RE.match(str(e.get("service_id", ""))) or not _ID_RE.match(str(e.get("channel_id", ""))):
                raise ValueError("bad log ids")
            logged.add((e["service_id"], e["channel_id"]))
            prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
            n += 1
            prev_entry = e
            last_dup_hash = None
        head = json.loads(_head_path(st.sd).read_text(encoding="utf-8"))
        if not _verify_doc(key, _HEAD_CTX, head) or head.get("format") != HEAD_FORMAT:
            raise ValueError("bad log head signature")
        if not isinstance(head.get("count"), int) or head["count"] > n + dups:
            # The log is shorter than the signed head says: an older copy of the log was restored.
            raise ValueError(f"log rollback: head count {head.get('count')} > log lines {n + dups}")
        if head["count"] in (n, n + dups) and head.get("head") != prev and not (
                last_dup_hash is not None and head.get("head") == last_dup_hash):
            raise ValueError("log head does not match log")
    except Exception as exc:  # noqa: BLE001
        st.log_ok, st.log_reason = False, f"revocation log untrusted: {exc}"
        st.logged = logged
        return
    st.logged, st.lines, st.head = logged, n, prev
    st.log_ok, st.log_reason = True, "ok"
    if head["count"] < n:
        _write_head(st)  # crash between append and head write: head catches up, never goes back


def _write_head(st: StoreState) -> None:
    assert st.key is not None
    doc = _sign_doc(st.key, _HEAD_CTX, {"format": HEAD_FORMAT, "count": st.lines, "head": st.head})
    _wpriv(_head_path(st.sd), json.dumps(doc).encode())


def _append_log(st: StoreState, sid: str, chan: str, grant_id: str) -> None:
    assert st.key is not None
    if (sid, chan) in st.logged:
        return
    e = _sign_doc(st.key, _LOG_CTX, {"format": LOG_FORMAT, "seq": st.lines + 1, "service_id": sid,
                                    "channel_id": chan, "grant_id": str(grant_id), "prev": st.head,
                                    "revoked_at_us": int(time.time() * 1e6)})
    line = json.dumps(e, sort_keys=True, separators=(",", ":"))
    fd = os.open(_log_path(st.sd), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (line + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    st.logged.add((sid, chan))
    st.lines += 1
    st.head = hashlib.sha256(line.encode("utf-8")).hexdigest()
    _write_head(st)


def _write_record(st: StoreState, sid: str, chan: str, grant_id: str, revoked: bool, revoked_at_us: int | None = None) -> None:
    assert st.key is not None
    body: dict[str, Any] = {"format": RECORD_FORMAT, "service_id": sid, "channel_id": chan,
                            "grant_id": str(grant_id), "revoked": bool(revoked)}
    if revoked_at_us is not None:
        body["revoked_at_us"] = int(revoked_at_us)
    _wpriv(st.sd / "channels" / f"{sid}.{chan}.json", json.dumps(_sign_doc(st.key, _REC_CTX, body)).encode())


def _write_marker(st: StoreState, sid: str, chan: str, grant_id: str) -> None:
    assert st.key is not None
    p = _marker_path(st.sd, sid, chan)
    if p.exists():
        return
    body = {"format": MARKER_FORMAT, "service_id": sid, "channel_id": chan, "grant_id": str(grant_id),
            "revoked_at_us": int(time.time() * 1e6)}
    data = json.dumps(_sign_doc(st.key, _MARK_CTX, body)).encode()
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _mark_revoked(st: StoreState, sid: str, chan: str, grant_id: str) -> None:
    _write_marker(st, sid, chan, grant_id)
    if st.log_ok:
        _append_log(st, sid, chan, grant_id)


def _init_store(sd: Path) -> StoreState:
    """Load or create the record key, migrate legacy unsigned records once, verify the log,
    and make sure every revoked record has its sticky marker and log line."""
    st = StoreState(sd)
    for sub in ("services", "channels", "revoked"):
        (sd / sub).mkdir(exist_ok=True)
    kp = _rkey_path(sd)
    legacy_files = []
    for p in sorted((sd / "channels").iterdir()):
        m = _FNAME_RE.match(p.name)
        if not m or m.group(3) != "json":
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            d = None
        if not (isinstance(d, dict) and d.get("format") == RECORD_FORMAT):
            legacy_files.append((p, m.group(1), m.group(2), d))
    if kp.exists():
        st.key = Ed25519PrivateKey.from_private_bytes(kp.read_bytes())
    else:
        # First start of the signed format. Only legacy unsigned records may exist.
        st.key = Ed25519PrivateKey.generate()
        _wpriv(kp, st.key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption()))
        if not _log_path(sd).exists():
            _wpriv(_log_path(sd), b"")
        st.lines, st.head = 0, _GENESIS
        _write_head(st)
    key = st.key
    for p, sid, chan, d in legacy_files:
        if isinstance(d, dict) and "sig_b64" not in d and d.get("grant_id"):
            revoked = d.get("revoked") is not False
            _write_record(st, sid, chan, str(d["grant_id"]), revoked, d.get("revoked_at_us"))
            if revoked:
                _write_marker(st, sid, chan, str(d["grant_id"]))
        # anything else is left as is; reads treat it as untrusted
    _load_log(st)
    # Repair: a signed revoked record or a marker without its log line gets one (never the reverse).
    for p in sorted((sd / "channels").iterdir()):
        m = _FNAME_RE.match(p.name)
        if not m or m.group(3) != "json":
            continue
        sid, chan = m.group(1), m.group(2)
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if _verify_doc(key, _REC_CTX, d) and d.get("service_id") == sid and d.get("channel_id") == chan \
                and d.get("revoked") is not False:
            _mark_revoked(st, sid, chan, str(d.get("grant_id", "")))
    for p in sorted((sd / "revoked").iterdir()):
        m = _FNAME_RE.match(p.name)
        if not m or m.group(3) != "revoked":
            continue
        sid, chan = m.group(1), m.group(2)
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            gid = str(d.get("grant_id", "")) if isinstance(d, dict) else ""
        except Exception:  # noqa: BLE001
            gid = ""
        _mark_revoked(st, sid, chan, gid)
    return st


def _mask_path(sd: Path, sid: str, chan: str) -> Path:
    return sd / "keymasks" / f"{sid}.{chan}.mask"


def _store_mask(sd: Path, sid: str, chan: str, mask: bytes) -> None:
    """Split-key share for one export. Written once; never replaced."""
    d = sd / "keymasks"
    d.mkdir(mode=0o700, exist_ok=True)
    p = _mask_path(sd, sid, chan)
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return
    with os.fdopen(fd, "wb") as f:
        f.write(mask)


def _read_mask(sd: Path, sid: str, chan: str) -> bytes | None:
    try:
        m = _mask_path(sd, sid, chan).read_bytes()
    except OSError:
        return None
    return m if len(m) == 32 else None


def _delete_mask(sd: Path, sid: str, chan: str) -> None:
    try:
        _mask_path(sd, sid, chan).unlink()
    except OSError:
        pass


def _mkek_path(sd: Path, sid: str, chan: str) -> Path:
    return sd / "keymasks" / f"{sid}.{chan}.mkek"


OPEN_FORMAT = "tilbit-v9-witness-open-v1"
_OPEN_SIG_CONTEXT = b"tilbit-v9-witness-open-v1|"
_OPEN_AAD = b"tilbit-v9-witness-open-v1|"


def _witness_open(st: StoreState, sd: Path, doc: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Decrypt a split-key portable export inside the witness and return the records encrypted to a fresh
    X25519 key chosen by the reader. The key mask never leaves the witness. The reader proves it holds the
    grantee private key by presenting the masked grant KEK, which only that private key can unwrap."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from tilbit_v9.local_store import LocalFileStore, LocalStoreError
    from tilbit_v9.tier1.crypto import unwrap_dek_local

    sid = str(doc.get("service_id", "")); chan = str(doc.get("channel_id", ""))
    grant_id = str(doc.get("grant_id", "")); nonce = str(doc.get("nonce", ""))
    if not _ID_RE.match(sid) or not _ID_RE.match(chan) or not _HEX_RE.match(nonce) or not grant_id or len(grant_id) > 128:
        return 400, {"error": "bad request"}
    try:
        masked = base64.b64decode(str(doc.get("masked_kek_b64", "")), validate=True)
        rpub = base64.b64decode(str(doc.get("reader_public_key_b64", "")), validate=True)
        gpub = base64.b64decode(str(doc.get("grantee_public_key_b64", "")), validate=True)
    except Exception:  # noqa: BLE001
        return 400, {"error": "bad request"}
    if len(masked) != 32 or len(rpub) != 32 or len(gpub) != 32:
        return 400, {"error": "bad request"}
    bundle = doc.get("bundle")
    if not isinstance(bundle, dict) or bundle.get("grant_id") != grant_id or not isinstance(bundle.get("grant"), dict):
        return 400, {"error": "bad bundle"}
    state, reason = _channel_state(st, sid, chan, grant_id)
    if state == "unavailable":
        return 404, {"error": "unknown channel", "reason": reason}
    if state == "revoked":
        return 403, {"error": f"GRANT_REVOKED: grant {grant_id} was revoked by the owner"}
    mask = _read_mask(sd, sid, chan)
    try:
        want = _mkek_path(sd, sid, chan).read_text(encoding="ascii").strip()
    except OSError:
        want = ""
    if mask is None or not want:
        return 409, {"error": "GRANT_KEY_SHARE_UNAVAILABLE: the witness holds no key share for this export"}
    if not secrets_compare(hashlib.sha256(masked).hexdigest(), want):
        return 403, {"error": "GRANT_KEY_INVALID: the presented grant key does not match this export"}
    kek = bytes(a ^ b for a, b in zip(masked, mask))
    grant = bundle["grant"]
    helper = LocalFileStore.__new__(LocalFileStore)
    by_id = {r.get("record_id"): r for r in bundle.get("records", []) if isinstance(r, dict)}
    out = []
    try:
        for rid in grant["record_ids"]:
            rec = by_id.get(rid)
            if rec is None:
                return 400, {"error": "BUNDLE_INVALID: missing ciphertext for record"}
            dek = unwrap_dek_local(
                kek=kek, envelope=grant["grant_dek_envelopes"][rid], expected_dataset_id=rec["dataset_id"],
                expected_dek_id=rec["dek_id"], expected_purpose="parquet_file", expected_write_fence_gen=0,
                expected_file_id=rec["file_id"])
            out.append(helper._decrypt_record(rec, dek))
    except LocalStoreError as exc:
        return 400, {"error": str(exc)}
    except Exception:  # noqa: BLE001
        return 400, {"error": "GRANT_KEY_INVALID: capability cannot unwrap this grant"}
    plain = json.dumps(out, separators=(",", ":"), default=str).encode("utf-8")
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(rpub))
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    aad = _OPEN_AAD + f"{sid}|{chan}|{grant_id}|{nonce}".encode("ascii")
    k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad).derive(shared)
    n = os.urandom(12)
    ct = AESGCM(k).encrypt(n, plain, aad)
    try:
        skey = Ed25519PrivateKey.from_private_bytes((sd / "services" / f"{sid}.ed25519").read_bytes())
    except Exception:  # noqa: BLE001
        return 404, {"error": "unknown channel"}
    pub_b64 = _b64e(skey.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    body = {
        "format": OPEN_FORMAT, "service_id": sid, "channel_id": chan, "grant_id": grant_id, "nonce": nonce,
        "reader_public_key_b64": _b64e(rpub), "ephemeral_public_key_b64": _b64e(eph_pub),
        "nonce_b64": _b64e(n), "ciphertext_b64": _b64e(ct), "record_count": len(out),
        "status_signing_public_key_b64": pub_b64, "answered_at_us": int(time.time() * 1e6),
    }
    body["signature_b64"] = _b64e(skey.sign(_OPEN_SIG_CONTEXT + jcs_dumps(body)))
    return 200, body


def secrets_compare(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a, b)


def witness_open(base: str, doc: dict[str, Any]) -> dict[str, Any]:
    data = json.dumps(doc).encode()
    req = urllib.request.Request(base.rstrip("/") + "/v1/witness/open", data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "tilbit-v9"})
    with _NOPROXY.open(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def _channel_state(st: StoreState, sid: str, chan: str, grant_id: str) -> tuple[str, str]:
    """Return ('active'|'revoked'|'unavailable', reason)."""
    key = st.key
    assert key is not None
    sticky = False
    sticky_grant: str | None = None
    untrusted: list[str] = []
    mp = _marker_path(st.sd, sid, chan)
    if mp.exists() or mp.is_symlink():
        sticky = True  # a marker that exists but does not verify still means revoked
        try:
            md = json.loads(mp.read_text(encoding="utf-8"))
            if _verify_doc(key, _MARK_CTX, md) and md.get("service_id") == sid and md.get("channel_id") == chan:
                sticky_grant = str(md.get("grant_id", ""))
        except Exception:  # noqa: BLE001
            pass
    if not st.log_ok:
        untrusted.append(st.log_reason)
    elif (sid, chan) in st.logged:
        sticky = True
    rec_grant: str | None = None
    rec_revoked: bool | None = None
    cp = st.sd / "channels" / f"{sid}.{chan}.json"
    if cp.exists():
        try:
            cd = json.loads(cp.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            cd = None
        if not _verify_doc(key, _REC_CTX, cd) or cd.get("format") != RECORD_FORMAT \
                or cd.get("service_id") != sid or cd.get("channel_id") != chan:
            untrusted.append("channel record unsigned, badly signed, or for another channel")
        else:
            rec_grant = str(cd.get("grant_id", ""))
            rec_revoked = cd.get("revoked") is not False
    if sticky:
        if rec_grant is not None and rec_grant != grant_id and sticky_grant not in (None, grant_id):
            return "unavailable", "unknown channel"
        if rec_grant is None and sticky_grant is not None and sticky_grant != grant_id:
            return "unavailable", "unknown channel"
        return "revoked", "sticky revocation"
    if untrusted:
        return "unavailable", "; ".join(untrusted)
    if rec_revoked is None:
        return "unavailable", "unknown channel"
    if rec_grant != grant_id:
        return "unavailable", "unknown channel"
    return ("revoked" if rec_revoked else "active"), "record"


def serve() -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    sd = state_dir()
    sd.mkdir(parents=True, exist_ok=True)
    os.chmod(sd, 0o700)
    # Only one witness process may hold a state dir. A second instance (for example one the supervisor
    # started while the first was slow to answer) would keep its own copy of the log position in memory
    # and could append a duplicate entry. Exit instead; the running instance keeps serving.
    import fcntl
    global _INSTANCE_LOCK_FD
    _INSTANCE_LOCK_FD = os.open(sd / "witness.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(_INSTANCE_LOCK_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another revocation witness already holds this state dir; exiting", file=sys.stderr)
        sys.exit(3)
    st = _init_store(sd)
    lock = threading.Lock()

    def kpath(sid: str) -> Path:
        return sd / "services" / f"{sid}.ed25519"

    def cpath(sid: str, chan: str) -> Path:
        return sd / "channels" / f"{sid}.{chan}.json"

    def read_record(sid: str, chan: str) -> dict[str, Any] | None:
        """Verified stored record, or None if missing/untrusted."""
        try:
            d = json.loads(cpath(sid, chan).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return None
        if _verify_doc(st.key, _REC_CTX, d) and d.get("service_id") == sid and d.get("channel_id") == chan:
            return d
        return None

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, doc: dict[str, Any]) -> None:
            data = json.dumps(doc).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _loopback(self) -> bool:
            return self.client_address[0] in ("127.0.0.1", "::1")

        def do_GET(self) -> None:  # noqa: N802
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/health":
                self._send(200, {"witness": "tilbit-v9"})
                return
            if u.path != "/v1/revocation":
                self._send(404, {"error": "not found"})
                return
            q = urllib.parse.parse_qs(u.query)
            sid = (q.get("service") or [""])[0]
            grant_id = (q.get("grant_id") or [""])[0]
            chan = (q.get("channel") or [""])[0]
            nonce = (q.get("nonce") or [""])[0]
            if not _ID_RE.match(sid) or not _ID_RE.match(chan) or not _HEX_RE.match(nonce) or not grant_id or len(grant_id) > 128:
                self._send(400, {"error": "bad query"})
                return
            with lock:
                _load_log(st)  # re-verify the stored log on every answer, so a disk edit is seen
                state, reason = _channel_state(st, sid, chan, grant_id)
            if state == "unavailable":
                self._send(404, {"error": "unknown channel", "reason": reason})
                return
            try:
                key = Ed25519PrivateKey.from_private_bytes(kpath(sid).read_bytes())
            except Exception:  # noqa: BLE001
                self._send(404, {"error": "unknown channel"})
                return
            pub_b64 = _b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            body = {
                "format": LIVE_FORMAT,
                "service_id": sid,
                "channel_id": chan,
                "grant_id": grant_id,
                "nonce": nonce,
                "revoked": state == "revoked",
                "answered_at_us": int(time.time() * 1e6),
                "status_signing_public_key_b64": pub_b64,
                "witness": True,
            }
            # Split key: the key mask is never released. Split exports are decrypted here, by
            # POST /v1/witness/open, only while the channel is active.
            body["signature_b64"] = _b64e(key.sign(_LIVE_SIG_CONTEXT + jcs_dumps(body)))
            self._send(200, body)

        def do_POST(self) -> None:  # noqa: N802
            if urllib.parse.urlsplit(self.path).path == "/v1/witness/open":
                # Reader request, not an owner write: allowed from remote readers. Reads state, never writes.
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                    if n > 64 * 1024 * 1024:
                        self._send(413, {"error": "too large"})
                        return
                    odoc = json.loads(self.rfile.read(n).decode("utf-8"))
                    if not isinstance(odoc, dict):
                        raise ValueError("bad body")
                except Exception:  # noqa: BLE001
                    self._send(400, {"error": "bad body"})
                    return
                with lock:
                    _load_log(st)
                    code, ans = _witness_open(st, sd, odoc)
                self._send(code, ans)
                return
            if not self._loopback():
                self._send(403, {"error": "writes only from the owner host loopback"})
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
                doc = json.loads(self.rfile.read(min(n, 65536)).decode("utf-8"))
            except Exception:  # noqa: BLE001
                self._send(400, {"error": "bad body"})
                return
            u = urllib.parse.urlsplit(self.path)
            sid = str(doc.get("service_id", ""))
            if not _ID_RE.match(sid):
                self._send(400, {"error": "bad service"})
                return
            with lock:
                if u.path == "/v1/witness/key":
                    try:
                        seed = base64.b64decode(str(doc.get("seed_b64", "")), validate=True)
                        Ed25519PrivateKey.from_private_bytes(seed)
                    except Exception:  # noqa: BLE001
                        self._send(400, {"error": "bad key"})
                        return
                    p = kpath(sid)
                    if p.exists() and p.read_bytes() != seed:
                        self._send(409, {"ok": False, "error": "service key already deposited; not replaced"})
                        return
                    if not p.exists():
                        _wpriv(p, seed)
                    self._send(200, {"ok": True})
                    return
                chan = str(doc.get("channel_id", ""))
                grant_id = str(doc.get("grant_id", ""))
                if not _ID_RE.match(chan) or not grant_id:
                    self._send(400, {"error": "bad channel"})
                    return
                p = cpath(sid, chan)
                _load_log(st)
                exists = p.exists()
                old = read_record(sid, chan)
                sticky_now = _marker_path(sd, sid, chan).exists() or (sid, chan) in st.logged
                if u.path == "/v1/witness/register":
                    mask = None
                    if doc.get("key_mask_b64") is not None:
                        try:
                            mask = base64.b64decode(str(doc.get("key_mask_b64")), validate=True)
                        except Exception:  # noqa: BLE001
                            mask = b""
                        if len(mask) != 32:
                            self._send(400, {"ok": False, "error": "bad key mask"})
                            return
                    if not exists and not sticky_now:
                        revoked = doc.get("revoked") is not False
                        _write_record(st, sid, chan, grant_id, revoked)
                        if revoked:
                            _mark_revoked(st, sid, chan, grant_id)
                        elif mask is not None:
                            _store_mask(sd, sid, chan, mask)
                            mh = doc.get("masked_kek_sha256")
                            if isinstance(mh, str) and len(mh) == 64 and all(c in "0123456789abcdef" for c in mh):
                                _wpriv(_mkek_path(sd, sid, chan), mh.encode("ascii"))
                    # existing record is never changed by register (sticky)
                    self._send(200, {"ok": True})
                    return
                if u.path == "/v1/witness/revoke":
                    # Revoke before register still leaves a revoked tombstone.
                    keep = str(old.get("grant_id", grant_id)) if old else grant_id
                    _write_record(st, sid, chan, keep, True, int(time.time() * 1e6))
                    _mark_revoked(st, sid, chan, keep)
                    _delete_mask(sd, sid, chan)
                    try:
                        _mkek_path(sd, sid, chan).unlink()
                    except OSError:
                        pass
                    self._send(200, {"ok": True, "revoked": True})
                    return
            self._send(404, {"error": "not found"})

    servers = []
    local = ThreadingHTTPServer(("127.0.0.1", WITNESS_PORT), H)
    servers.append(local)
    for addr in WITNESS_REMOTE_BINDS:
        try:
            servers.append(ThreadingHTTPServer((addr.strip(), WITNESS_PORT), H))
        except OSError:
            pass
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    local.serve_forever()


if __name__ == "__main__":
    serve()
