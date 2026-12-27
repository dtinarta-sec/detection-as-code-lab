# Contributing & Detection-as-Code Workflow

This repository follows **Detection-as-Code (DaC)** practices: every rule change is version-controlled, peer-reviewed via Pull Request, and automatically validated before merging to `main`.

---

## 1. Branching Strategy

Never commit directly to `main`. Always work on a short-lived feature branch:

| Change Type | Branch Naming Pattern | Example |
| :--- | :--- | :--- |
| New detection rule | `rule/<short-name>` | `rule/win-powershell-download-cradle` |
| False-positive tuning | `tune/<rule-name>` | `tune/win-schtask-creation` |
| CI/CD or Python scripts | `ci/<short-name>` | `ci/add-sigma-linter` |
| Docs / templates | `docs/<short-name>` | `docs/update-readme` |

### Standard Flow
```powershell
git checkout main
git pull
git checkout -b rule/my-new-detection
# ...make changes, run local tests...
git add .
git commit -m "rule(sigma): detect suspicious encoded PowerShell execution"
git push -u origin rule/my-new-detection
```
Then open a Pull Request on GitHub using the PR template.

---

## 2. Rule Naming Conventions

- **Sigma rules:** `<os>_<category>_<behavior>.yml` (lowercase, underscores)
  - Examples: `win_proc_creation_powershell_download.yml`, `lnx_auditd_reverse_shell.yml`
- **YARA rules:** `<family_or_behavior>.yar` (lowercase, underscores)
  - Examples: `suspicious_pe_upx_packed.yar`, `mal_generic_powershell_loader.yar`

---

## 3. Required Metadata Standards

### Sigma Rules
Every Sigma rule **must** include:
- `title`: Clear, concise description of the detected behavior
- `id`: Unique UUID v4 (never reuse an ID across rules)
- `status`: `experimental`, `test`, or `stable`
- `description`: What attacker behavior is detected and why it matters
- `author`: Handle (`dtinarta-sec`)
- `date`: Creation date (`YYYY-MM-DD`)
- `references`: At least one threat intel report, MITRE page, or LOLBAS/GTFOBins link
- `tags`: At least one tactic and technique tag (e.g., `attack.execution`, `attack.t1059.001`)
- `logsource`: Accurate `category` / `product` / `service`
- `falsepositives`: Realistic benign triggers to watch for during SIEM tuning
- `level`: `informational`, `low`, `medium`, `high`, or `critical`

### YARA Rules
Every YARA rule **must** include a `meta:` block with:
- `description`
- `author`
- `date`
- `reference`
- `mitre_attack` (e.g., `T1059.001`)
- `severity`

Starter templates live in `docs/templates/`.
