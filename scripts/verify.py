#!/usr/bin/env python3
"""One-command before/after verification for the OWASP Top 10:2025 lab.

Runs the static scans, then boots the lab in vulnerable mode and secure mode.
In each mode it runs the smoke test, benign traffic (through the WAF), attack
traffic through the WAF, the exploit suite, the ZAP baseline scan and the
detection rules over the phase-specific log snapshots. The collected artifacts
feed `scripts/report.py`, which writes the before/after matrix.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "runtime"
VERIFY = RUNTIME / "verify"
REPORTS = RUNTIME / "reports"

MODES = ("vulnerable", "secure")
LOG_FILES = {
    "waf_access": RUNTIME / "waf" / "access.jsonl",
    "waf_modsec": RUNTIME / "waf" / "modsecurity.json",
    "app_audit": RUNTIME / "audit" / "app.jsonl",
}


class VerifyError(RuntimeError):
    """A verification step failed."""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    full_env = os.environ.copy()
    full_env.update(env or {})
    proc = subprocess.run(cmd, cwd=ROOT, env=full_env, text=True, capture_output=True)
    if proc.returncode != 0:
        output = (proc.stdout + proc.stderr).strip()[-4000:]
        raise VerifyError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{output}")
    return proc


def last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def detect_line(proc: subprocess.CompletedProcess) -> str:
    return last_line(proc.stdout).split("; report:", 1)[0]


class Steps:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def record(self, name: str, detail: str, stdout: str = "") -> None:
        print(f"  {detail}")
        entry = {"name": name, "detail": detail, "status": "pass"}
        if stdout:
            entry["output_tail"] = "\n".join(stdout.strip().splitlines()[-25:])
        self.items.append(entry)


def log_sizes() -> dict[str, int]:
    return {key: path.stat().st_size if path.exists() else 0 for key, path in LOG_FILES.items()}


def snapshot_logs(start: dict[str, int], dest_dir: Path) -> dict[str, Path]:
    """Copy only the bytes appended to the lab logs since `start`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied: dict[str, Path] = {}
    for key, path in LOG_FILES.items():
        offset = start.get(key, 0)
        data = b""
        if path.exists() and path.stat().st_size >= offset:
            with path.open("rb") as fh:
                fh.seek(offset)
                data = fh.read()
        target = dest_dir / path.name
        target.write_bytes(data)
        copied[key] = target
    return copied


def run_detect(files: dict[str, Path], expect: str, out: Path) -> subprocess.CompletedProcess:
    return run([
        sys.executable, "detections/detect.py",
        "--waf-access", str(files["waf_access"]),
        "--waf-modsec", str(files["waf_modsec"]),
        "--app-audit", str(files["app_audit"]),
        "--out", str(out),
        "--expect", expect,
    ])


def static_scans(steps: Steps) -> None:
    print("== static scans ==")
    scan = run(["make", "scan"])
    for line in scan.stdout.splitlines():
        if line.startswith("== ") and line.endswith(" =="):
            current = line.strip("= ")
        if line.startswith("RESULT: "):
            steps.record(f"scan.{current}", line.strip(), scan.stdout)


def verify_mode(mode: str, steps: Steps) -> None:
    print(f"== {mode} mode ==")
    mode_dir = VERIFY / mode
    for phase in ("logs-benign", "logs-attack"):
        shutil.rmtree(mode_dir / phase, ignore_errors=True)
    mode_dir.mkdir(parents=True, exist_ok=True)

    run(["make", "reset"])
    run(["make", "up"], env={"APP_MODE": mode})

    smoke = run(["make", "smoke"], env={"APP_MODE": mode})
    steps.record(f"{mode}.smoke", last_line(smoke.stdout), smoke.stdout)

    start = log_sizes()
    benign = run(["make", "benign-waf"], env={"APP_MODE": mode})
    steps.record(f"{mode}.benign", last_line(benign.stdout), benign.stdout)
    time.sleep(1)
    benign_files = snapshot_logs(start, mode_dir / "logs-benign")
    benign_detect = run_detect(benign_files, "clean", mode_dir / "alerts-benign.json")
    steps.record(f"{mode}.detect-benign", detect_line(benign_detect), benign_detect.stdout)

    start = log_sizes()
    attack = run(["make", "attack-waf"], env={"APP_MODE": mode})
    steps.record(f"{mode}.attack", last_line(attack.stdout), attack.stdout)
    time.sleep(1)
    attack_files = snapshot_logs(start, mode_dir / "logs-attack")
    attack_detect = run_detect(attack_files, "alerts", mode_dir / "alerts-attack.json")
    steps.record(f"{mode}.detect-attack", detect_line(attack_detect), attack_detect.stdout)

    expect = "exploited" if mode == "vulnerable" else "blocked"
    exploit = run(
        ["./scripts/attacks.sh", "exploit", "--expect", expect,
         "--out", f"/verify/{mode}/exploit.json"],
        env={"APP_MODE": mode},
    )
    if not (mode_dir / "exploit.json").exists():
        raise VerifyError(f"exploit suite did not write {mode_dir / 'exploit.json'}")
    steps.record(f"{mode}.exploit", last_line(exploit.stdout), exploit.stdout)

    dast = run(["make", "scan-dast"], env={"APP_MODE": mode})
    steps.record(f"{mode}.dast", last_line(dast.stdout), dast.stdout)


def main() -> int:
    started = datetime.now(timezone.utc).isoformat()
    steps = Steps()
    try:
        shutil.rmtree(VERIFY, ignore_errors=True)
        VERIFY.mkdir(parents=True, exist_ok=True)
        static_scans(steps)
        for mode in MODES:
            verify_mode(mode, steps)
        run(["make", "reset"])

        run_payload = {
            "generated_at": started,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "modes": list(MODES),
            "steps": steps.items,
        }
        (VERIFY / "run.json").write_text(json.dumps(run_payload, indent=2) + "\n", encoding="utf-8")

        print("== report ==")
        report = run([sys.executable, "scripts/report.py"])
        print(report.stdout.rstrip())
    except VerifyError as exc:
        print(f"VERIFY FAIL: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
