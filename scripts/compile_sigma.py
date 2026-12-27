"""Compile Sigma rules into target SIEM queries (Splunk SPL and Microsoft Sentinel KQL)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = REPO_ROOT / "rules" / "sigma"
COMPILED_DIR = REPO_ROOT / "compiled"
SIGMA_BIN = Path(sys.executable).parent / ("sigma.exe" if sys.platform == "win32" else "sigma")


def run_sigma_convert(rule_path: Path, target: str, pipelines: list[str], without_pipeline: bool = False) -> str:
    cmd = [str(SIGMA_BIN), "convert", "-t", target]
    if without_pipeline:
        cmd.append("--without-pipeline")
    else:
        for pipe in pipelines:
            cmd.extend(["-p", pipe])
    cmd.append(str(rule_path))

    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"sigma convert failed for {rule_path.name} ({target}):\n{result.stderr.strip()}")
    return result.stdout.strip()


def main() -> int:
    if not SIGMA_BIN.exists():
        print(f"ERROR: Could not find sigma CLI at {SIGMA_BIN}. Activate your .venv first.", file=sys.stderr)
        return 1

    rule_files = sorted(SIGMA_DIR.rglob("*.yml"))
    if not rule_files:
        print("No Sigma rules found to compile.")
        return 0

    splunk_dir = COMPILED_DIR / "splunk"
    sentinel_dir = COMPILED_DIR / "sentinel_kql"
    splunk_dir.mkdir(parents=True, exist_ok=True)
    sentinel_dir.mkdir(parents=True, exist_ok=True)

    failures: list[str] = []
    for rule_path in rule_files:
        is_windows = "windows" in rule_path.parts
        stem = rule_path.stem

        # 1. Splunk SPL
        try:
            if is_windows:
                spl_query = run_sigma_convert(rule_path, "splunk", ["sysmon", "splunk_windows"])
            else:
                spl_query = run_sigma_convert(rule_path, "splunk", [], without_pipeline=True)
            (splunk_dir / f"{stem}.spl").write_text(spl_query + "\n", encoding="utf-8")
        except RuntimeError as exc:
            failures.append(str(exc))

        # 2. Microsoft Sentinel / Defender XDR KQL
        try:
            kql_query = run_sigma_convert(rule_path, "kusto", ["microsoft_xdr"])
            (sentinel_dir / f"{stem}.kql").write_text(kql_query + "\n", encoding="utf-8")
        except RuntimeError as exc:
            failures.append(str(exc))

    if failures:
        print("Compilation FAILED:", file=sys.stderr)
        for err in failures:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"Compiled {len(rule_files)} Sigma rule(s) into:")
    print(f"  - {splunk_dir.relative_to(REPO_ROOT)}/ ({len(rule_files)} .spl files)")
    print(f"  - {sentinel_dir.relative_to(REPO_ROOT)}/ ({len(rule_files)} .kql files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
