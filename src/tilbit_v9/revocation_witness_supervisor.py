"""Local supervisor for the revocation witness.

Runs as root. Every CHECK_INTERVAL seconds it asks the witness /health on loopback. If the
witness does not answer, it starts it again as the separate unprivileged user (default
"nobody"). The restarted witness reloads its own durable state, so a revoked channel stays
revoked across a restart. The supervisor never writes witness state.

Why: a reader on another computer cannot restart the witness, and cannot safely treat an
unreachable witness as "active". Without a supervisor, a crashed or killed witness denies
legitimate remote opens until someone restarts it by hand. With it, that denial lasts only
until the next restart (measured in the step 78 evidence).

Limits: root can stop the supervisor and the witness together. The supervisor is a local
process; it is not a system service and does not survive a reboot of this machine unless it
is started again. Start it with:
  sudo -n env PYTHONPATH=<tree>/src <python> -m tilbit_v9.revocation_witness_supervisor
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from tilbit_v9 import revocation_witness as rw

CHECK_INTERVAL = float(os.environ.get("TILBIT_WITNESS_SUPERVISOR_INTERVAL", "0.25"))
RUN_DIR = Path(os.environ.get("TILBIT_WITNESS_SUPERVISOR_DIR", "/run/tilbit-witness-supervisor"))


def log(msg: str) -> None:
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {time.time():.3f} {msg}\n"
    try:
        with open(RUN_DIR / "supervisor.log", "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def start_witness() -> None:
    sd = rw.state_dir()
    sd.mkdir(parents=True, exist_ok=True)
    subprocess.run(["chown", rw.WITNESS_USER, str(sd)], capture_output=True, timeout=20)
    os.chmod(sd, 0o700)
    src = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ, PYTHONPATH=src, TILBIT_REVOCATION_WITNESS_STATE=str(sd),
               TILBIT_REVOCATION_WITNESS_PORT=str(rw.WITNESS_PORT),
               TILBIT_REVOCATION_WITNESS_BINDS=",".join(rw.WITNESS_REMOTE_BINDS))
    subprocess.Popen(
        ["setpriv", f"--reuid={rw.WITNESS_USER}", f"--regid={os.environ.get("TILBIT_REVOCATION_WITNESS_GROUP", "nogroup" if rw.WITNESS_USER == "nobody" else rw.WITNESS_USER)}", "--clear-groups",
         sys.executable, "-m", "tilbit_v9.revocation_witness"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True, close_fds=True, env=env,
    )


HARDEN_EVERY = float(os.environ.get("TILBIT_WITNESS_SUPERVISOR_HARDEN_INTERVAL", "5"))


def harden() -> None:
    """Keep the sticky revoked markers, the revocation log and the record key append-only.

    With the append-only attribute, the marker directory accepts new markers but no marker can be
    deleted or renamed, the log can only be appended to, and the record key cannot be replaced.
    Only root can clear the attribute, so this stops the owner user, not root.
    """
    sd = rw.state_dir()
    targets = [(sd / "revoked", "+a"), (sd / "revocations.log", "+a"), (sd / "record-signing.ed25519", "+i")]
    for path, flag in targets:
        try:
            if not path.exists():
                continue
            out = subprocess.run(["lsattr", "-d", str(path)], capture_output=True, text=True, timeout=10).stdout
            attrs = out.split()[0] if out.split() else ""
            if flag[1] not in attrs:
                subprocess.run(["chattr", flag, str(path)], capture_output=True, timeout=10)
        except Exception as exc:  # noqa: BLE001
            log(f"harden failed for {path}: {exc}")


def main() -> None:
    if os.geteuid() != 0:
        print("supervisor must run as root", file=sys.stderr)
        sys.exit(2)
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(RUN_DIR, 0o755)
    (RUN_DIR / "pid").write_text(str(os.getpid()))
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    log(f"supervisor start pid={os.getpid()} interval={CHECK_INTERVAL}")
    misses = 0
    last_harden = 0.0
    while True:
        if time.time() - last_harden >= HARDEN_EVERY:
            harden()
            last_harden = time.time()
        if rw.healthy():
            misses = 0
        else:
            misses += 1
            # Two misses in a row before restarting, so a slow answer is not mistaken for a dead witness.
            if misses >= 2:
                log("witness not answering; restarting")
                try:
                    start_witness()
                except Exception as exc:  # noqa: BLE001
                    log(f"restart failed: {exc}")
                deadline = time.time() + 10
                while time.time() < deadline and not rw.healthy():
                    time.sleep(0.05)
                log(f"restart done healthy={rw.healthy()}")
                misses = 0
        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    main()
