# GRC Access Review & Segregation of Duties (SoD) Auditor

<img width="2157" height="1327" alt="UAR and SoD Report Sample" src="https://github.com/user-attachments/assets/215d448f-06fb-4de5-92db-def8bbd7c246" />

---

A zero-dependency Python CLI tool that automates **User Access Reviews (UAR)** and **Segregation of Duties (SoD)** auditing by reconciling an HR source-of-truth roster against IAM entitlement exports and a configurable SoD conflict matrix.

Designed for Cybersecurity, IAM, and Governance, Risk & Compliance (GRC) teams who need repeatable, auditable evidence without relying on fragile spreadsheets.

---

## Why This Project Exists

Periodic User Access Reviews and SoD checks are core requirements across **SOX ITGC, SOC 2, ISO 27001, NIST 800-53, and CIS Controls**, yet many teams still reconcile HR and IAM exports manually in Excel. Manual reviews are slow, error-prone, and difficult to reproduce during external audits.

This tool automates six high-priority access governance checks and outputs audit-ready deliverables in **HTML, Markdown, CSV, and JSON**.

---

## Automated Checks & Framework Alignment

| Check Code | Category | What It Detects | Severity | Framework Alignment |
| --- | --- | --- | --- | --- |
| `UAR-TERM-001` | Terminated User Access | Active system entitlements belonging to terminated employees | Critical | SOC 2 CC6.2, NIST 800-53 AC-2(3), ISO 27001 A.5.18, SOX ITGC |
| `UAR-ORPHAN-001` | Orphaned Account | Active IAM accounts with no matching HR record (ghost/undocumented accounts) | Critical / High | NIST 800-53 AC-2, CIS Control 5.3, ISO 27001 A.5.16 |
| `SOD-001`..`SOD-005` | Segregation of Duties | Users holding toxic role combinations defined in `sod_rules.json` | Critical / High | SOX ITGC, NIST 800-53 AC-5, ISO 27001 A.5.3, SOC 2 CC8.1 |
| `UAR-MFA-001` | Privileged MFA Gap | Active privileged accounts where MFA is not enforced | Critical | NIST 800-53 IA-2(1), CIS Control 6.5, SOC 2 CC6.1, ISO 27001 A.8.5 |
| `UAR-CONTRACT-001` | Expired Contractor Access | Contractors retaining active access past their contract end date | High | NIST 800-53 AC-2(2), ISO 27001 A.5.18, SOC 2 CC6.2 |
| `UAR-STALE-001` | Stale Account | Active accounts exceeding the inactivity threshold (default: 90 days) | High / Medium | NIST 800-53 AC-2(3), CIS Control 5.3, ISO 27001 A.5.18 |

---

## Project Structure

```text
grc-access-auditor/
├── data/
│   ├── hr_roster.csv          # Synthetic HR directory (FTEs, contractors, terminations)
│   ├── iam_entitlements.csv   # Synthetic IAM/app access export (roles, MFA, last login)
│   └── sod_rules.json         # Configurable SoD toxic role combinations
├── src/grc_access_auditor/
│   ├── models.py              # Typed dataclasses for HR, IAM, SoD rules, and findings
│   ├── loaders.py             # CSV & JSON ingestion and normalization
│   ├── checks.py              # Core UAR and SoD audit engine
│   ├── reporters.py           # HTML dashboard, Markdown, CSV, and JSON report writers
│   └── cli.py                 # Command-line interface
├── tests/
│   └── test_auditor.py        # Unit tests covering all checks and CLI report generation
├── output/                    # Generated sample reports
├── run_audit.py               # Convenience entry point
└── pyproject.toml             # Package metadata
```

---

## Quick Start

Requires **Python 3.10+** (no third-party packages required).

### 1. Run the sample audit

```bash
python run_audit.py --as-of 2026-12-08
```

Example terminal output:

```text
=== GRC Access Review & SoD Audit Complete ===
As-Of Date          : 2026-12-08
HR Records          : 12
Active Entitlements : 19
Total Findings      : 15
Severity Breakdown  : Critical=7, High=6, Medium=2, Low=0
Generated Reports:
  - output/audit_report.html
  - output/audit_report.md
  - output/audit_findings.csv
  - output/audit_findings.json
```

### 2. Run with custom inputs or policies

```bash
python run_audit.py \
  --hr path/to/hr_roster.csv \
  --iam path/to/iam_entitlements.csv \
  --sod path/to/sod_rules.json \
  --stale-days 60 \
  --output-dir quarterly_review_q4 \
  --formats html csv
```

### 3. Run the unit tests

```bash
python -m unittest discover -s tests -v
```

---

## Generated Reports

- **`output/audit_report.html`** — Standalone, interactive executive dashboard with KPI summary cards and live filtering by severity, category, or search term.
- **`output/audit_report.md`** — Clean Markdown report ready for GitHub, Jira, or Confluence.
- **`output/audit_findings.csv`** — Flat table ready for Excel pivot tables or GRC ticketing imports.
- **`output/audit_findings.json`** — Structured JSON output for SIEM or SOAR automation pipelines.

---

## Customizing SoD Rules

Add or edit rules in `data/sod_rules.json` without changing any Python code:

```json
{
  "rule_id": "SOD-006",
  "name": "Example Toxic Pair",
  "description": "Explain the business and compliance risk here.",
  "severity": "High",
  "framework_refs": ["SOX ITGC", "NIST 800-53 AC-5"],
  "conflicting_roles": ["Role_A", "Role_B"]
}
```

---

## Disclaimer

All HR records, emails, and IAM entitlements in `data/` are 100% synthetic sample data created for demonstration and testing purposes.

---

## Author & Portfolio

Built by **Jonathan Médor** — explore more about my background and cybersecurity/GRC projects on [my GitHub profile](https://github.com/jonathanmedor) or connect on [LinkedIn](https://www.linkedin.com/in/jonathan-medor).
