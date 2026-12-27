# Detection-as-Code Lab

A Detection-as-Code (DaC) CI/CD repository for authoring, validating, testing, and translating **Sigma** and **YARA** detection rules across multiple SIEM platforms, paired with automated **MITRE ATT&CK** coverage mapping.

Built alongside the **Centri Certified Detection Engineering Associate (CDEA)** certification track.

---

## Architecture Overview

```mermaid
flowchart LR
    A[Author Sigma / YARA Rule] --> B[Feature Branch & PR]
    B --> C{GitHub Actions CI}
    C --> D[Metadata & Schema Linting]
    C --> E[Multi-SIEM Compilation\nSplunk / Elastic / Sentinel / SecOps]
    C --> F[TP & FP Telemetry Testing\nMalicious vs. Benign Logs]
    D & E & F --> G{All Checks Pass?}
    G -- No --> B
    G -- Yes --> H[Merge to main]
    H --> I[Update MITRE ATT&CK Coverage Layer]
```

---

## Repository Structure

```text
detection-as-code-lab/
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md   # Detection review & tuning checklist
│   └── workflows/                 # GitHub Actions CI/CD pipelines (Phase 3+)
├── rules/
│   ├── sigma/
│   │   ├── windows/               # Windows & Sysmon Sigma detections
│   │   └── linux/                 # Linux / auditd Sigma detections
│   └── yara/                      # File & malware artifact YARA rules
├── tests/
│   ├── malicious/                 # Attack telemetry fixtures (True Positive tests)
│   └── benign/                    # Clean baseline logs/files (False Positive tests)
├── scripts/                       # Python linters, test runners & ATT&CK map generator
├── compiled/                      # Generated SIEM queries (Splunk, Elastic, Sentinel, SecOps)
├── coverage/                      # Generated MITRE ATT&CK Navigator JSON layers
├── docs/
│   └── templates/                 # Starter templates for Sigma & YARA rules
├── CONTRIBUTING.md                # Branching, naming, and rule-quality standards
└── README.md
```

---

## Roadmap & Progress

- [x] **Phase 1:** Repository foundation, folder architecture, PR checklist, and Git workflow
- [x] **Phase 2:** First Sigma & YARA rules + local validation and multi-SIEM compilation (Splunk SPL & Sentinel KQL)
- [ ] **Phase 3:** Automated GitHub Actions CI/CD quality gates (+ Elastic & Google SecOps YARA-L)
- [ ] **Phase 4:** Automated True Positive / False Positive testing + SIEM tuning case study
- [ ] **Phase 5:** Automated MITRE ATT&CK Navigator coverage map + upstream SigmaHQ contribution

---

## Local Usage

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install Detection-as-Code dependencies
pip install -r requirements.txt

# 3. Validate all Sigma & YARA rules against repository standards
python scripts/validate_rules.py

# 4. Compile Sigma rules into Splunk SPL and Microsoft Sentinel KQL
python scripts/compile_sigma.py
```

---

## Contributing & Workflow

All detection changes follow a strict Pull Request workflow—no direct commits to `main`. See [CONTRIBUTING.md](CONTRIBUTING.md) for rule standards, naming conventions, and branch guidelines.
