"""Validate Sigma and YARA detection rules against repository standards."""

from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path

import yaml
import yara

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = REPO_ROOT / "rules" / "sigma"
YARA_DIR = REPO_ROOT / "rules" / "yara"

REQUIRED_SIGMA_FIELDS = {
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "references",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
}
VALID_STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
MITRE_TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")

REQUIRED_YARA_META = {"description", "author", "date", "reference", "mitre_attack", "severity"}


def validate_sigma_rules() -> tuple[int, list[str]]:
    errors: list[str] = []
    seen_ids: dict[str, Path] = {}
    rule_files = sorted(SIGMA_DIR.rglob("*.yml"))

    for rule_path in rule_files:
        rel = rule_path.relative_to(REPO_ROOT)
        try:
            data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"[SIGMA] {rel}: Invalid YAML - {exc}")
            continue

        if not isinstance(data, dict):
            errors.append(f"[SIGMA] {rel}: Rule file must be a YAML mapping")
            continue

        missing = REQUIRED_SIGMA_FIELDS - set(data.keys())
        if missing:
            errors.append(f"[SIGMA] {rel}: Missing required fields: {', '.join(sorted(missing))}")

        rule_id = str(data.get("id", ""))
        try:
            parsed_uuid = uuid.UUID(rule_id)
            if parsed_uuid.version != 4:
                errors.append(f"[SIGMA] {rel}: 'id' must be a valid UUID v4 (got v{parsed_uuid.version})")
        except ValueError:
            errors.append(f"[SIGMA] {rel}: 'id' is not a valid UUID ({rule_id!r})")
        else:
            if rule_id in seen_ids:
                errors.append(f"[SIGMA] {rel}: Duplicate rule id '{rule_id}' (also in {seen_ids[rule_id]})")
            seen_ids[rule_id] = rel

        status = data.get("status")
        if status and status not in VALID_STATUSES:
            errors.append(f"[SIGMA] {rel}: Invalid status '{status}'")

        level = data.get("level")
        if level and level not in VALID_LEVELS:
            errors.append(f"[SIGMA] {rel}: Invalid level '{level}'")

        tags = data.get("tags") or []
        if not isinstance(tags, list) or not any(MITRE_TECHNIQUE_RE.match(str(t)) for t in tags):
            errors.append(f"[SIGMA] {rel}: Must include at least one MITRE ATT&CK technique tag (e.g., attack.t1059.001)")

        refs = data.get("references") or []
        if not isinstance(refs, list) or len(refs) == 0:
            errors.append(f"[SIGMA] {rel}: Must include at least one reference URL")

        fps = data.get("falsepositives") or []
        if not isinstance(fps, list) or len(fps) == 0:
            errors.append(f"[SIGMA] {rel}: Must document at least one false positive consideration")

    return len(rule_files), errors


def validate_yara_rules() -> tuple[int, list[str]]:
    errors: list[str] = []
    rule_files = sorted(YARA_DIR.rglob("*.yar"))

    for rule_path in rule_files:
        rel = rule_path.relative_to(REPO_ROOT)
        try:
            compiled = yara.compile(filepath=str(rule_path))
        except yara.Error as exc:
            errors.append(f"[YARA] {rel}: Compilation error - {exc}")
            continue

        rules = list(compiled)
        if not rules:
            errors.append(f"[YARA] {rel}: File contains no YARA rules")
            continue

        for rule in rules:
            meta_keys = set(rule.meta.keys())
            missing_meta = REQUIRED_YARA_META - meta_keys
            if missing_meta:
                errors.append(
                    f"[YARA] {rel} ({rule.identifier}): Missing required meta fields: {', '.join(sorted(missing_meta))}"
                )

    return len(rule_files), errors


def main() -> int:
    sigma_count, sigma_errors = validate_sigma_rules()
    yara_count, yara_errors = validate_yara_rules()
    all_errors = sigma_errors + yara_errors

    print(f"Checked {sigma_count} Sigma rule(s) and {yara_count} YARA rule(s).")
    if all_errors:
        print("\nValidation FAILED:")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    print("Validation PASSED: All Sigma and YARA rules meet repository standards.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
