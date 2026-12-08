"""Unit tests for the GRC Access Review & SoD Auditor."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from grc_access_auditor.checks import run_audit
from grc_access_auditor.cli import main as cli_main
from grc_access_auditor.loaders import (
    load_hr_roster,
    load_iam_entitlements,
    load_sod_rules,
)
from grc_access_auditor.models import Employee, Entitlement, SoDRule


class TestAccessAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.as_of = date(2026, 12, 8)
        self.hr = {
            "active@corp.example": Employee(
                employee_id="E1",
                email="active@corp.example",
                full_name="Active User",
                department="Finance",
                title="Analyst",
                manager_email="mgr@corp.example",
                employment_type="FTE",
                status="Active",
                start_date=date(2023, 1, 1),
            ),
            "term@corp.example": Employee(
                employee_id="E2",
                email="term@corp.example",
                full_name="Terminated User",
                department="Finance",
                title="Analyst",
                manager_email="mgr@corp.example",
                employment_type="FTE",
                status="Terminated",
                start_date=date(2022, 1, 1),
                termination_date=date(2026, 11, 1),
            ),
            "contractor@corp.example": Employee(
                employee_id="E3",
                email="contractor@corp.example",
                full_name="Expired Contractor",
                department="IT",
                title="Consultant",
                manager_email="mgr@corp.example",
                employment_type="Contractor",
                status="Active",
                start_date=date(2026, 1, 1),
                contract_end_date=date(2026, 11, 15),
            ),
        }
        self.sod_rules = [
            SoDRule(
                rule_id="SOD-001",
                name="Create vs Approve",
                description="Cannot both create and approve.",
                severity="Critical",
                framework_refs=("SOX ITGC",),
                conflicting_roles=("Role_Create", "Role_Approve"),
            )
        ]

    def test_detects_terminated_active_account_and_ignores_disabled(self) -> None:
        entitlements = [
            Entitlement(
                account_id="A1",
                email="term@corp.example",
                system="ERP",
                role="Viewer",
                is_privileged=False,
                account_status="Active",
                mfa_enabled=True,
                last_login_date=date(2026, 10, 31),
            ),
            Entitlement(
                account_id="A2",
                email="term@corp.example",
                system="SSO",
                role="User",
                is_privileged=False,
                account_status="Disabled",
                mfa_enabled=True,
                last_login_date=date(2026, 10, 31),
            ),
        ]
        summary, findings = run_audit(
            self.hr, entitlements, self.sod_rules, self.as_of
        )
        self.assertEqual(summary.active_entitlements, 1)
        codes = [f.check_code for f in findings]
        self.assertEqual(codes, ["UAR-TERM-001"])
        self.assertEqual(findings[0].severity, "Critical")

    def test_detects_orphaned_account(self) -> None:
        entitlements = [
            Entitlement(
                account_id="A3",
                email="ghost@external.example",
                system="AWS",
                role="Admin",
                is_privileged=True,
                account_status="Active",
                mfa_enabled=True,
                last_login_date=date(2026, 12, 1),
            )
        ]
        _, findings = run_audit(self.hr, entitlements, self.sod_rules, self.as_of)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_code, "UAR-ORPHAN-001")
        self.assertEqual(findings[0].severity, "Critical")

    def test_detects_sod_conflict(self) -> None:
        entitlements = [
            Entitlement(
                account_id="A4",
                email="active@corp.example",
                system="ERP",
                role="Role_Create",
                is_privileged=False,
                account_status="Active",
                mfa_enabled=True,
                last_login_date=date(2026, 12, 5),
            ),
            Entitlement(
                account_id="A5",
                email="active@corp.example",
                system="ERP",
                role="Role_Approve",
                is_privileged=True,
                account_status="Active",
                mfa_enabled=True,
                last_login_date=date(2026, 12, 5),
            ),
        ]
        _, findings = run_audit(self.hr, entitlements, self.sod_rules, self.as_of)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_code, "SOD-001")
        self.assertEqual(findings[0].category, "Segregation of Duties")

    def test_detects_expired_contractor_mfa_gap_and_stale_account(self) -> None:
        entitlements = [
            Entitlement(
                account_id="A6",
                email="contractor@corp.example",
                system="AWS",
                role="Cloud_Admin",
                is_privileged=True,
                account_status="Active",
                mfa_enabled=False,
                last_login_date=date(2026, 7, 1),
            )
        ]
        _, findings = run_audit(
            self.hr, entitlements, self.sod_rules, self.as_of, stale_days=90
        )
        codes = {f.check_code for f in findings}
        self.assertEqual(
            codes, {"UAR-CONTRACT-001", "UAR-MFA-001", "UAR-STALE-001"}
        )

    def test_sample_dataset_and_cli_reports(self) -> None:
        hr = load_hr_roster(ROOT / "data" / "hr_roster.csv")
        iam = load_iam_entitlements(ROOT / "data" / "iam_entitlements.csv")
        sod = load_sod_rules(ROOT / "data" / "sod_rules.json")
        summary, findings = run_audit(hr, iam, sod, date(2026, 12, 8))
        self.assertGreater(summary.total_findings, 0)
        self.assertEqual(summary.total_findings, len(findings))

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            rc = cli_main(
                [
                    "--hr",
                    str(ROOT / "data" / "hr_roster.csv"),
                    "--iam",
                    str(ROOT / "data" / "iam_entitlements.csv"),
                    "--sod",
                    str(ROOT / "data" / "sod_rules.json"),
                    "--as-of",
                    "2026-12-08",
                    "--output-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            for fname in (
                "audit_report.html",
                "audit_report.md",
                "audit_findings.csv",
                "audit_findings.json",
            ):
                self.assertTrue((out_dir / fname).exists(), f"Missing {fname}")

            parsed = json.loads((out_dir / "audit_findings.json").read_text("utf-8"))
            self.assertEqual(parsed["summary"]["total_findings"], len(findings))


if __name__ == "__main__":
    unittest.main()
