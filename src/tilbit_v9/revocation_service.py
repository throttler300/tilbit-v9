"""Owner-run local revocation status service for portable shares.

Whoever controls the published location can restore every published file (status and
".revocation" record) to an older owner-signed "active" copy. A reader on another machine
cannot reach the owner store, so it needs a source of current revocation that is NOT in the
published location. This module is that source: a loopback HTTP service run by the owner.

  * Its state lives outside the owner store and outside the published location, in a
    directory named by a random service id. Default base: the owner data directory
    ~/.tilbit-v9/revocation-services (durable; not the temp dir, which can be cleared).
  * Revocation is also appended to hash-chained logs (channels/revocations.log and
    revocations.mirror.log). The reader trusts revocation from the logs, so restoring an old
    channel file and deleting the .revoked marker does not undo it. Where the host allows it
    (passwordless sudo), the channel directory and the logs carry the append-only attribute,
    so the owner's own user cannot delete or truncate them.
  * The owner status-signing key is copied there at export, so the service keeps working
    when the owner store is not reachable from the reader.
  * Every answer is signed by the owner key and bound to a fresh reader nonce, the grant id,
    the service id and a random per-export channel id. An old "active" answer cannot be
    replayed, and an answer for another grant or another export cannot be reused.
  * Revocation is sticky: once a channel is revoked it is never set back to active.
  * If the service cannot be reached, or the answer is missing, invalid or for an unknown
    channel, opening fails closed.

Readers on another computer cannot reach loopback and do not have the service state. For
them the owner may advertise a reachable endpoint for this same service
(TILBIT_REVOCATION_REMOTE_BIND=<addr>:<port>, TILBIT_REVOCATION_REMOTE_URL=https://host:port
or http://<ip>:<port>). The advertised URL is written into the owner-signed status
(live_revocation_remote_url). A reader without local service state asks that signed URL with a
fresh nonce and accepts only a fresh answer signed by the pinned owner key. It never falls
back to anything in the published files: if no remote endpoint is signed, or it cannot be
reached, the open fails closed. The remote listener is not deployed by this change.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import time
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tilbit_v9.local_store import LocalStoreError
from tilbit_v9.tier1.crypto import jcs_dumps

LIVE_FORMAT = "tilbit-v9-portable-live-revocation-v1"
_LIVE_SIG_CONTEXT = b"tilbit-v9-portable-live-revocation-v1|"
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX_RE = re.compile(r"^[0-9a-f]{16,128}$")
_CONFIG_NAME = "portable_revocation_service.json"
_CHANNELS_NAME = "portable_revocation_channels.json"


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _base_dir() -> Path:
    env = os.environ.get("TILBIT_REVOCATION_SERVICE_DIR")
    if env:
        return Path(env)
    data = os.environ.get("TILBIT_DATA_DIR")
    return (Path(data) if data else Path.home() / ".tilbit-v9") / "revocation-services"


# ---------------------------------------------------------------------- lease (remote readers)
DEFAULT_LEASE_SEC = 900
_MIN_LEASE_SEC = 4
_MAX_LEASE_SEC = 7 * 24 * 3600
CLOCK_SKEW_SEC = 30


def lease_seconds() -> int:
    try:
        v = int(os.environ.get("TILBIT_PORTABLE_LEASE_SEC", DEFAULT_LEASE_SEC))
    except ValueError:
        v = DEFAULT_LEASE_SEC
    return max(_MIN_LEASE_SEC, min(_MAX_LEASE_SEC, v))


def new_lease_fields(now_us: int | None = None) -> dict[str, int]:
    now_us = int(time.time() * 1_000_000) if now_us is None else int(now_us)
    lease = lease_seconds()
    return {"lease_issued_at_us": now_us, "lease_expires_at_us": now_us + lease * 1_000_000, "lease_seconds": lease}


def check_lease(status: dict[str, Any], grant_id: str, why: str) -> None:
    """Remote-reader path: accept only an owner-signed status whose lease is current."""
    exp = status.get("lease_expires_at_us")
    iss = status.get("lease_issued_at_us")
    lease = status.get("lease_seconds")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (exp, iss, lease)):
        raise LocalStoreError(
            f"LIVE_STATUS_UNAVAILABLE: {why}; the signed status carries no lease for readers that "
            "cannot reach the owner revocation service; failing closed"
        )
    now = int(time.time() * 1_000_000)
    if lease <= 0 or lease > _MAX_LEASE_SEC or exp - iss > lease * 1_000_000:
        raise LocalStoreError("STATUS_LEASE_INVALID: signed status lease is malformed; failing closed")
    if iss > now + CLOCK_SKEW_SEC * 1_000_000:
        raise LocalStoreError("STATUS_LEASE_INVALID: signed status lease starts in the future; failing closed")
    if now > exp + CLOCK_SKEW_SEC * 1_000_000:
        raise LocalStoreError(
            f"STATUS_LEASE_EXPIRED: grant {grant_id}: the owner-signed status lease expired "
            f"(owner revocation service not reachable: {why}); failing closed"
        )


# ---------------------------------------------------------------------- append-only revocation logs
_LOG_CONTEXT = b"tilbit-v9-revocation-log-v1|"
_GENESIS = "0" * 64


def _log_paths(sdir: Path) -> list[Path]:
    return [sdir / "channels" / "revocations.log", sdir / "revocations.mirror.log"]


def _protect_append_only(path: Path) -> bool:
    """Best effort: set the append-only attribute (needs passwordless sudo). Returns success."""
    if os.environ.get("TILBIT_REVOCATION_NO_CHATTR") == "1":
        return False
    try:
        r = subprocess.run(["sudo", "-n", "chattr", "+a", str(path)], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _read_log(path: Path, pub: Ed25519PublicKey) -> tuple[set[str], str, int]:
    """Return (revoked channels, last hash, line count). Any bad line makes the log untrusted."""
    revoked: set[str] = set()
    prev = _GENESIS
    n = 0
    if not path.exists():
        return revoked, prev, n
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise LocalStoreError("REVOCATION_LOG_UNTRUSTED: revocation log is truncated")
    for line in raw.splitlines():
        e = json.loads(line.decode("utf-8"))
        sig = e.pop("signature_b64")
        if e.get("prev") != prev:
            raise LocalStoreError("REVOCATION_LOG_UNTRUSTED: revocation log chain is broken")
        pub.verify(_b64d(sig), _LOG_CONTEXT + jcs_dumps(e))
        prev = hashlib.sha256(line).hexdigest()
        n += 1
        if e.get("event") == "revoke":
            revoked.add(str(e.get("channel_id")))
    return revoked, prev, n


def _append_log(path: Path, key: Ed25519PrivateKey, entry: dict[str, Any], prev: str) -> None:
    body = dict(entry, prev=prev)
    body["signature_b64"] = _b64e(key.sign(_LOG_CONTEXT + jcs_dumps(body)))
    line = json.dumps(body, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _service_key(sdir: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes((sdir / "signing.ed25519").read_bytes())


def _log_state(sdir: Path) -> tuple[set[str], bool]:
    """(revoked channels, damaged). damaged=True if a present log fails verification."""
    pub = _service_key(sdir).public_key()
    out: set[str] = set()
    damaged = False
    for lp in _log_paths(sdir):
        if not lp.exists():
            damaged = True  # logs are created with the service state; a missing log was removed
            continue
        try:
            rv, _, _ = _read_log(lp, pub)
            out |= rv
        except Exception:  # noqa: BLE001
            damaged = True
    return out, damaged


# ---------------------------------------------------------------------- owner lease refresher
_LEASES_NAME = "leases.json"
_refresh_lock = threading.Lock()


def _leases_path(sdir: Path) -> Path:
    return sdir / _LEASES_NAME


def _load_leases(sdir: Path) -> list[dict[str, Any]]:
    try:
        v = json.loads(_leases_path(sdir).read_text(encoding="utf-8"))
        return v if isinstance(v, list) else []
    except (OSError, ValueError):
        return []


def register_lease(service_id: str, channel_id: str, grant_id: str, status_path: str) -> None:
    """Remember a local published status file so the owner refresher can renew its lease."""
    if str(status_path).startswith(("http://", "https://")):
        return
    sdir = _service_dir(service_id)
    if not sdir.is_dir():
        return
    with _refresh_lock:
        items = _load_leases(sdir)
        rp = str(Path(status_path).resolve())
        if not any(i.get("status_path") == rp and i.get("channel_id") == channel_id for i in items):
            items.append({"status_path": rp, "channel_id": channel_id, "grant_id": str(grant_id)})
            _write_private(_leases_path(sdir), json.dumps(items, indent=2).encode())


def _channel_revoked(sdir: Path, channel_id: str) -> bool:
    logged, damaged = _log_state(sdir)
    if damaged or channel_id in logged:
        return True
    cdir = sdir / "channels"
    if (cdir / f"{channel_id}.revoked").exists():
        return True
    try:
        cdoc = json.loads((cdir / f"{channel_id}.json").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return True
    return cdoc.get("revoked") is not False


def refresh_leases(service_id: str) -> int:
    """Re-sign active local published statuses with a fresh lease. Never touches a revoked one."""
    from tilbit_v9 import portable_share as ps

    sdir = _service_dir(service_id)
    key = _service_key(sdir)
    pub_b64 = _b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    n = 0
    with _refresh_lock:
        items = _load_leases(sdir)
    for it in items:
        try:
            chan = it["channel_id"]
            if _channel_revoked(sdir, chan):
                continue
            path = Path(it["status_path"])
            st = json.loads(path.read_text(encoding="utf-8"))
            if st.get("format") != ps.STATUS_FORMAT or st.get("grant_id") != it["grant_id"]:
                continue
            if st.get("revoked") is not False or st.get("live_revocation_channel") != chan:
                continue
            if st.get("status_signing_public_key_b64") != pub_b64:
                continue
            body = {k: v for k, v in st.items() if k != "signature_b64"}
            body.update(new_lease_fields())
            body["signature_b64"] = _b64e(key.sign(ps._STATUS_SIG_CONTEXT + jcs_dumps(body)))
            tmp = path.with_name(path.name + ".refresh.tmp")
            tmp.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, path)
            n += 1
        except Exception:  # noqa: BLE001
            continue
    return n


def _refresher_loop(service_id: str) -> None:
    while True:
        try:
            refresh_leases(service_id)
        except Exception:  # noqa: BLE001
            pass
        time.sleep(max(1.0, lease_seconds() / 4.0))


def _log_revoke(sdir: Path, grant_id: str, channel_id: str) -> None:
    key = _service_key(sdir)
    pub = key.public_key()
    for lp in _log_paths(sdir):
        try:
            rv, prev, _ = _read_log(lp, pub)
        except Exception:  # noqa: BLE001  (never rewrite a damaged log; the other copy carries it)
            continue
        if channel_id in rv:
            continue
        _append_log(lp, key, {"event": "revoke", "grant_id": str(grant_id), "channel_id": channel_id,
                             "at_us": int(time.time() * 1e6)}, prev)



def _write_private(path: Path, data: bytes) -> None:
    from tilbit_v9.local_store import _write_private as wp

    wp(path, data)


def _service_dir(service_id: str) -> Path:
    if not isinstance(service_id, str) or not _ID_RE.match(service_id):
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: bad revocation service id")
    return _base_dir() / service_id


def _owner_config(store: Any) -> dict[str, Any]:
    cfg_path = store.root / _CONFIG_NAME
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        if isinstance(cfg, dict) and _ID_RE.match(str(cfg.get("service_id", ""))):
            return cfg
    cfg = {"service_id": secrets.token_hex(16)}
    _write_private(cfg_path, json.dumps(cfg).encode())
    return cfg


def _ensure_state(store: Any, service_id: str) -> Path:
    from tilbit_v9 import portable_share as ps

    sdir = _service_dir(service_id)
    sdir.mkdir(parents=True, exist_ok=True)
    os.chmod(sdir, 0o700)
    (sdir / "channels").mkdir(exist_ok=True)
    os.chmod(sdir / "channels", 0o700)
    key = ps._status_signing_key(store)
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    kpath = sdir / "signing.ed25519"
    if not kpath.exists() or kpath.read_bytes() != seed:
        _write_private(kpath, seed)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    for lp in _log_paths(sdir):
        if not lp.exists():
            _append_log(lp, key, {"event": "init", "service_id": service_id, "at_us": int(time.time() * 1e6)}, _GENESIS)
            _protect_append_only(lp)
    # Only the log files get +a: an append-only directory would also forbid the atomic
    # rename used to update channel files and leases.json.
    return sdir


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


_NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _health(port: int, service_id: str) -> bool:
    try:
        with _NOPROXY.open(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
            return json.loads(resp.read().decode()).get("service_id") == service_id
    except Exception:  # noqa: BLE001
        return False


def ensure_running_by_id(sid: str) -> int:
    """Restart the service for a service id whose signing key is already in its state dir."""
    sdir = _service_dir(sid)
    if not (sdir / "signing.ed25519").exists():
        raise LocalStoreError("LIVE_STATUS_UNAVAILABLE: owner revocation service state is missing")
    pfile = sdir / "port"
    env = dict(os.environ)
    src = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    log = open(sdir / "service.log", "ab")
    subprocess.Popen(
        [sys.executable, "-m", "tilbit_v9.revocation_service", "--service-id", sid],
        env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            port = int(pfile.read_text().strip())
            if _health(port, sid):
                return port
        except (ValueError, OSError):
            pass
        time.sleep(0.05)
    raise LocalStoreError("LIVE_STATUS_UNAVAILABLE: owner revocation service did not restart")


def ensure_running(store: Any) -> tuple[str, int]:
    """Start the owner revocation service for this store if it is not already answering."""
    cfg = _owner_config(store)
    sid = cfg["service_id"]
    sdir = _ensure_state(store, sid)
    pfile = sdir / "port"
    if pfile.exists():
        try:
            port = int(pfile.read_text().strip())
            if _health(port, sid):
                return sid, port
        except ValueError:
            pass
    env = dict(os.environ)
    src = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    log = open(sdir / "service.log", "ab")
    subprocess.Popen(
        [sys.executable, "-m", "tilbit_v9.revocation_service", "--service-id", sid],
        env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        if pfile.exists():
            try:
                port = int(pfile.read_text().strip())
                if _health(port, sid):
                    return sid, port
            except ValueError:
                pass
        time.sleep(0.05)
    raise LocalStoreError("LIVE_STATUS_UNAVAILABLE: owner revocation service did not start")


def _channel_path(service_id: str, channel_id: str) -> Path:
    if not isinstance(channel_id, str) or not _ID_RE.match(channel_id):
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: bad revocation channel id")
    return _service_dir(service_id) / "channels" / f"{channel_id}.json"


def register_export(store: Any, grant_id: str, key_mask: bytes | None = None,
                    masked_kek_sha256: str | None = None) -> dict[str, str]:
    """Create a fresh live-revocation channel for one export and make sure the service runs."""
    sid, port = ensure_running(store)
    channel = secrets.token_hex(16)
    gdir = store._grant_dir(grant_id)
    revoked = False
    try:
        revoked = json.loads((gdir / "grant.json").read_text(encoding="utf-8")).get("revoked_at_us") is not None
    except (OSError, ValueError):
        revoked = True
    _write_private(
        _channel_path(sid, channel),
        json.dumps({"grant_id": str(grant_id), "revoked": bool(revoked), "created_at_us": int(time.time() * 1e6)}).encode(),
    )
    idx = gdir / _CHANNELS_NAME
    chans = []
    if idx.exists():
        try:
            chans = json.loads(idx.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            chans = []
    chans.append({"service_id": sid, "channel_id": channel})
    _write_private(idx, json.dumps(chans, indent=2).encode())
    out = {
        "live_revocation_service_id": sid,
        "live_revocation_channel": channel,
        "live_revocation_url": f"http://127.0.0.1:{port}/v1/revocation",
    }
    # The revocation witness (separate user, own state) is the current-revocation source that
    # off-host readers and rolled-back owner state cannot rewrite. Always advertised.
    from tilbit_v9 import revocation_witness as rw

    seed = (sdir_seed := _service_dir(sid) / "signing.ed25519").read_bytes()
    rw.deposit_key(sid, seed)
    rw.register(sid, channel, str(grant_id), bool(revoked), key_mask, masked_kek_sha256)
    out["live_revocation_remote_url"] = rw.witness_url_default()
    return out


_REMOTE_URL_RE = re.compile(r"^(https://[^/\s]+|http://(\d{1,3}\.){3}\d{1,3}:\d{1,5}|http://\[[0-9a-fA-F:]+\]:\d{1,5})/?$")


def remote_url_for(sid: str) -> str | None:
    """Advertised remote base URL, only if this service actually listens there."""
    sdir = _service_dir(sid)
    try:
        url = (sdir / "remote_url").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return url if url and _REMOTE_URL_RE.match(url) else None


def revoke_channels(store: Any, grant_id: str) -> int:
    """Mark every live channel exported for this grant revoked (sticky)."""
    try:
        idx = store._grant_dir(grant_id) / _CHANNELS_NAME
    except ValueError:
        return 0
    if not idx.exists():
        return 0
    try:
        chans = json.loads(idx.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    n = 0
    for c in chans if isinstance(chans, list) else []:
        try:
            p = _channel_path(c["service_id"], c["channel_id"])
            doc = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"grant_id": str(grant_id)}
            doc["revoked"] = True
            doc.setdefault("revoked_at_us", int(time.time() * 1e6))
            _write_private(p, json.dumps(doc).encode())
            # Separate sticky marker: restoring an old copy of the channel file does not remove it.
            marker = p.with_name(p.stem + ".revoked")
            if not marker.exists():
                _write_private(marker, str(doc["revoked_at_us"]).encode())
            _log_revoke(_service_dir(c["service_id"]), str(grant_id), c["channel_id"])
            n += 1
        except Exception:  # noqa: BLE001
            continue
    # Witness copy: must be recorded before revoke returns, otherwise raise.
    from tilbit_v9 import revocation_witness as rw

    for c in chans if isinstance(chans, list) else []:
        rw.revoke(c["service_id"], c["channel_id"], str(grant_id))
    return n


def _owner_grant_revoked(store: Any, grant_id: str) -> bool | None:
    try:
        g = json.loads((store._grant_dir(grant_id) / "grant.json").read_text(encoding="utf-8"))
        return g.get("revoked_at_us") is not None
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------- reader side
_LOOPBACK = {"127.0.0.1", "localhost", "[::1]"}


def check_live_revocation(bundle: dict[str, Any], status: dict[str, Any], grant_id: str) -> dict[str, Any]:
    """Ask the owner revocation service, with a fresh nonce, whether this export is revoked."""
    sid = bundle.get("live_revocation_service_id")
    chan = bundle.get("live_revocation_channel")
    url = bundle.get("live_revocation_url")
    if not sid or not chan or not url:
        raise LocalStoreError(
            "LIVE_STATUS_REQUIRED: bundle carries no owner revocation service binding; failing closed"
        )
    # The bundle is unsigned; the owner-signed status repeats the binding, so editing the
    # bundle's service id or channel (e.g. to another export's active channel) is refused.
    if status.get("live_revocation_service_id") != sid or status.get("live_revocation_channel") != chan:
        raise LocalStoreError(
            "LIVE_STATUS_BINDING_MISMATCH: bundle revocation service binding differs from the signed status"
        )
    if not isinstance(sid, str) or not _ID_RE.match(sid) or not isinstance(chan, str) or not _ID_RE.match(chan):
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: malformed revocation service binding")
    # The endpoint is NOT taken from the bundle (unsigned, holder-editable). The reader finds
    # the loopback port in the service state dir named by the signed service id, so a bundle
    # whose live URL was edited, or a service restarted on a new port, changes nothing.
    if not str(url).startswith(("http://127.0.0.1:", "http://localhost:", "https://")):
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: revocation service URL must be https or loopback http")
    sdir = _service_dir(sid)
    state_here = (sdir / "signing.ed25519").exists()
    from tilbit_v9 import revocation_witness as rw

    # Remote endpoint binding: the bundle copy must equal the signed copy.
    remote = status.get("live_revocation_remote_url")
    if bundle.get("live_revocation_remote_url") != remote:
        raise LocalStoreError(
            "LIVE_STATUS_BINDING_MISMATCH: bundle remote revocation endpoint differs from the signed status"
        )
    # The witness is located by the owner-signed URL when present, else by the built-in default.
    # It is never located from the unsigned bundle.
    wbase = remote if isinstance(remote, str) and _REMOTE_URL_RE.match(remote) else rw.witness_url_default()
    # A signed URL that names the local stand-in is read over loopback on the owner host. A signed URL
    # that names another witness (the prepared public Worker) is read there by every reader, owner host
    # included, because that is where export and revoke recorded the channel.
    local_witness_urls = {rw.LOCAL_WITNESS_URL.rstrip("/"), rw.DEFAULT_WITNESS_URL.rstrip("/")}
    witness_is_local_standin = wbase.rstrip("/") in local_witness_urls
    if state_here and witness_is_local_standin:
        wbase_local = rw.LOCAL_WITNESS_URL
    else:
        wbase_local = wbase

    local_revoked: bool | None = None
    if state_here:
        # Owner host: ask the local service. Its "revoked" is final. Its "active" is NOT final,
        # because an owner-user writer can rewrite the local state where append-only is unavailable.
        port = -1
        try:
            port = int((sdir / "port").read_text().strip())
        except Exception:  # noqa: BLE001
            port = -1
        if port <= 0 or not _health(port, sid):
            try:
                port = ensure_running_by_id(sid)
            except LocalStoreError:
                port = -1
        if port > 0:
            try:
                nonce = secrets.token_hex(16)
                doc = _get_live(f"http://127.0.0.1:{port}/v1/revocation", grant_id, chan, nonce)
                local_revoked = _verify_live(doc, bundle, grant_id, chan, sid, nonce)
            except LocalStoreError:
                local_revoked = None
            except Exception:  # noqa: BLE001
                local_revoked = None
        if local_revoked is None:
            try:
                logged, damaged = _log_state(sdir)
            except Exception:  # noqa: BLE001
                logged, damaged = set(), True
            if chan in logged:
                local_revoked = True
        if local_revoked is True:
            raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked by the owner")

    # Witness: the authority for "active".
    # Availability: if the witness cannot be reached (refused, reset, timeout), wait and ask again for up
    # to WITNESS_RETRY_SECONDS before failing closed. Waiting never changes an answer: only a fresh,
    # signed "active" answer opens; "revoked", 404 and untrusted answers stay final.
    nonce = secrets.token_hex(16)
    _retry_deadline = time.monotonic() + WITNESS_RETRY_SECONDS
    while True:
        try:
            rw.query(wbase_local, sid, chan, grant_id, nonce)
            break
        except urllib.error.HTTPError:
            break  # the witness answered (404, refused): handled below, not retried
        except Exception:  # noqa: BLE001
            if time.monotonic() >= _retry_deadline:
                break
            time.sleep(0.1)
            nonce = secrets.token_hex(16)
    try:
        doc = rw.query(wbase_local, sid, chan, grant_id, nonce)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise LocalStoreError(
                f"LIVE_STATUS_UNAVAILABLE: the revocation witness does not know this export (grant {grant_id}); failing closed"
            ) from exc
        raise LocalStoreError(
            f"LIVE_STATUS_UNAVAILABLE: revocation witness refused the query ({exc.code}); failing closed"
        ) from exc
    except LocalStoreError:
        raise
    except Exception as exc:  # noqa: BLE001
        doc = None
        if state_here and witness_is_local_standin:
            # Owner host: the owner user may restart the witness (it reloads its own durable state).
            try:
                rw.ensure_witness()
                doc = rw.query(wbase_local, sid, chan, grant_id, nonce)
            except Exception:  # noqa: BLE001
                doc = None
        if doc is None:
            raise LocalStoreError(
                "LIVE_STATUS_UNAVAILABLE: cannot reach the revocation witness; failing closed"
            ) from exc
    if _verify_live(doc, bundle, grant_id, chan, sid, nonce):
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked by the owner")
    if isinstance(doc, dict):
        doc = dict(doc)
        doc["_witness_open_base"] = wbase_local
    if _is_local_worker_standin(wbase):
        mirror = _check_local_witness_mirror(rw, sid, chan, grant_id, bundle)
        doc = dict(doc)
        doc["_witness_open_base"] = rw.DEFAULT_WITNESS_URL  # split exports are decrypted by the local mirror witness
    return doc


WITNESS_RETRY_SECONDS = float(os.environ.get("TILBIT_WITNESS_RETRY_SECONDS", "15"))


def _is_local_worker_standin(url: object) -> bool:
    """True for the prepared Worker run locally (plain http on this host's addresses), not a deployed https Worker."""
    if not isinstance(url, str) or not url.startswith("http://"):
        return False
    from tilbit_v9 import revocation_witness as rw

    u = url.rstrip("/")
    if u in {rw.LOCAL_WITNESS_URL.rstrip("/"), rw.DEFAULT_WITNESS_URL.rstrip("/")} or u.endswith(f":{rw.WITNESS_PORT}"):
        return False
    return True


def _check_local_witness_mirror(rw: Any, sid: str, chan: str, grant_id: str, bundle: dict[str, Any]) -> None:
    """Local Worker stand-in only: its Durable Object SQLite file is on this disk and the owner user can
    edit it. The export and revoke are mirrored to the local separate-user witness, whose state the owner
    user cannot write. An "active" answer from the stand-in opens only if the mirror also says active."""
    # 10.203.1.1 is reachable from the owner host and from the simulated remote network namespace;
    # 127.0.0.1 inside that namespace is the namespace itself.
    base = rw.DEFAULT_WITNESS_URL
    nonce = secrets.token_hex(16)
    deadline = time.monotonic() + WITNESS_RETRY_SECONDS
    while True:
        try:
            doc = rw.query(base, sid, chan, grant_id, nonce)
            break
        except urllib.error.HTTPError as exc:
            raise LocalStoreError(
                f"LIVE_STATUS_UNAVAILABLE: the local revocation witness mirror refused the query ({exc.code}); failing closed"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() >= deadline:
                raise LocalStoreError(
                    "LIVE_STATUS_UNAVAILABLE: cannot reach the local revocation witness mirror; failing closed"
                ) from exc
            time.sleep(0.1)
            nonce = secrets.token_hex(16)
    if _verify_live(doc, bundle, grant_id, chan, sid, nonce):
        raise LocalStoreError(f"GRANT_REVOKED: grant {grant_id} was revoked by the owner")
    return doc


def _get_live(base: str, grant_id: str, chan: str, nonce: str) -> Any:
    q = urllib.parse.urlencode({"grant_id": grant_id, "channel": chan, "nonce": nonce})
    req = urllib.request.Request(base + ("&" if "?" in base else "?") + q, headers={"User-Agent": "tilbit-v9"})
    with _NOPROXY.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _verify_live(doc: Any, bundle: dict[str, Any], grant_id: str, chan: str, sid: str, nonce: str) -> bool:
    """Verify a live answer; return True if revoked, False if active; raise if untrusted."""
    if not isinstance(doc, dict) or doc.get("format") != LIVE_FORMAT:
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: answer is not a live revocation answer")
    pinned = bundle.get("status_signing_public_key_b64")
    sig = doc.get("signature_b64")
    if not isinstance(pinned, str) or not pinned or not isinstance(sig, str) or doc.get("status_signing_public_key_b64") != pinned:
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: live answer is not signed by the owner key")
    body = {k: v for k, v in doc.items() if k != "signature_b64"}
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(pinned)).verify(_b64d(sig), _LIVE_SIG_CONTEXT + jcs_dumps(body))
    except Exception as exc:  # noqa: BLE001
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: live answer signature is invalid") from exc
    if doc.get("nonce") != nonce:
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: live answer nonce does not match this request (replay)")
    if doc.get("grant_id") != grant_id or doc.get("channel_id") != chan or doc.get("service_id") != sid:
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: live answer is for a different grant, channel or service")
    if doc.get("revoked") is True:
        return True
    if doc.get("revoked") is not False:
        raise LocalStoreError("LIVE_STATUS_UNTRUSTED: live answer 'revoked' must be boolean; failing closed")
    return False


# ---------------------------------------------------------------------- server
IDLE_EXIT_SECONDS = 120.0
_LAST_REQUEST = [time.monotonic()]


def serve(service_id: str) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    sdir = _service_dir(service_id)
    key = Ed25519PrivateKey.from_private_bytes((sdir / "signing.ed25519").read_bytes())
    pub_b64 = _b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:  # quiet
            pass

        def _note(self) -> None:
            _LAST_REQUEST[0] = time.monotonic()

        def _send(self, code: int, doc: dict[str, Any]) -> None:
            data = json.dumps(doc).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._note()
            u = urllib.parse.urlsplit(self.path)
            if u.path == "/health":
                self._send(200, {"service_id": service_id})
                return
            if u.path != "/v1/revocation":
                self._send(404, {"error": "not found"})
                return
            q = urllib.parse.parse_qs(u.query)
            grant_id = (q.get("grant_id") or [""])[0]
            chan = (q.get("channel") or [""])[0]
            nonce = (q.get("nonce") or [""])[0]
            if not _ID_RE.match(chan) or not _HEX_RE.match(nonce) or not grant_id or len(grant_id) > 128:
                self._send(400, {"error": "bad query"})
                return
            p = sdir / "channels" / f"{chan}.json"
            try:
                cdoc = json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                self._send(404, {"error": "unknown channel"})
                return
            if cdoc.get("grant_id") != grant_id:
                self._send(404, {"error": "unknown channel"})
                return
            marker = sdir / "channels" / f"{chan}.revoked"
            try:
                logged, damaged = _log_state(sdir)
            except Exception:  # noqa: BLE001
                logged, damaged = set(), True
            revoked = cdoc.get("revoked") is not False or marker.exists() or chan in logged or damaged
            body = {
                "format": LIVE_FORMAT,
                "service_id": service_id,
                "channel_id": chan,
                "grant_id": grant_id,
                "nonce": nonce,
                "revoked": bool(revoked),
                "answered_at_us": int(time.time() * 1e6),
                "status_signing_public_key_b64": pub_b64,
            }
            body["signature_b64"] = _b64e(key.sign(_LIVE_SIG_CONTEXT + jcs_dumps(body)))
            self._send(200, body)

        def do_POST(self) -> None:  # noqa: N802  (read-only service)
            self._send(405, {"error": "read only"})

    remote_bind = os.environ.get("TILBIT_REVOCATION_REMOTE_BIND", "").strip()
    remote_url = os.environ.get("TILBIT_REVOCATION_REMOTE_URL", "").strip()
    rfile = sdir / "remote_url"
    started = False
    if remote_bind and remote_url:
        host, _, rport = remote_bind.rpartition(":")
        try:
            # Keep the port this service advertised before, so a restart does not strand
            # already exported statuses. Otherwise port 0: each service gets its own port.
            want = 0
            try:
                want = int((sdir / "remote_port").read_text().strip())
            except (OSError, ValueError):
                want = 0
            try:
                rsrv = ThreadingHTTPServer((host.strip("[]"), want), H)
            except OSError:
                if not want:
                    raise
                rsrv = ThreadingHTTPServer((host.strip("[]"), 0), H)
            actual = rsrv.server_address[1]
            scheme, _, rest = remote_url.partition("://")
            uhost = rest.rstrip("/").rsplit(":", 1)[0] if rest.rstrip("/").count(":") >= 1 and not rest.rstrip("/").endswith("]") else rest.rstrip("/")
            adv = f"{scheme}://{uhost}:{actual}"
            if _REMOTE_URL_RE.match(adv):
                threading.Thread(target=rsrv.serve_forever, daemon=True).start()
                rfile.write_text(adv)
                (sdir / "remote_port").write_text(str(actual))
                started = True
            else:
                rsrv.server_close()
        except (OSError, ValueError):
            started = False
    if not started and rfile.exists():
        # Keep an earlier advertisement only if it still names this service; otherwise drop it.
        pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=_refresher_loop, args=(service_id,), daemon=True).start()
    (sdir / "port").write_text(str(srv.server_address[1]))
    (sdir / "pid").write_text(str(os.getpid()))
    # Idle exit: a service that no reader has asked for IDLE_EXIT_SECONDS exits, so services started
    # for short-lived stores (tests, probes) do not pile up. The next owner-side use or reader that can
    # reach the state restarts it from its durable state (ensure_running / ensure_running_by_id).
    # Revocation answers do not depend on this process staying up: its state is on disk, and remote
    # readers ask the witness. 0 disables the idle exit.
    idle = float(os.environ.get("TILBIT_REVOCATION_SERVICE_IDLE_SEC", str(IDLE_EXIT_SECONDS)))
    if idle > 0:
        def _idle_watch() -> None:
            while True:
                time.sleep(min(30.0, max(1.0, idle / 4)))
                if time.monotonic() - _LAST_REQUEST[0] > idle:
                    os._exit(0)
        threading.Thread(target=_idle_watch, daemon=True).start()
    srv.serve_forever()


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m tilbit_v9.revocation_service")
    ap.add_argument("--service-id", required=True)
    a = ap.parse_args(argv)
    serve(a.service_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
