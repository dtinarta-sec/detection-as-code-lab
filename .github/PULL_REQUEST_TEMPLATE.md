## Summary
<!-- Briefly describe what this PR adds, modifies, or tunes -->

## Change Type
- [ ] New Sigma Rule
- [ ] New YARA Rule
- [ ] Rule Tuning / False-Positive Reduction
- [ ] Test Data / Telemetry Fixture
- [ ] CI/CD Pipeline / Script
- [ ] Documentation

## Threat Context
- **MITRE ATT&CK Technique(s):** <!-- e.g., T1059.001 (PowerShell) -->
- **Telemetry / Log Source Required:** <!-- e.g., Windows Sysmon Event ID 1 -->
- **Reference(s):** <!-- Link to DFIR report, LOLBAS, MITRE, etc. -->

## Validation & Tuning Checklist
- [ ] Rule follows naming and metadata standards (`id`, `tags`, `falsepositives`, `level`)
- [ ] Syntax validated locally (`sigma-cli` / `yara`)
- [ ] True Positive tested against malicious sample/log
- [ ] False Positive checked against benign baseline
- [ ] Tuning rationale documented below (if modifying filters)

## Tuning Notes (if applicable)
<!-- Explain what caused false positives and why the new exclusion is safe -->
