"""Input loaders for HR roster CSV, IAM entitlement CSV, and SoD rules JSON."""

from __future__ import annotations

import csv
import json
from datetime import date
from pathlib import Path

from .models import Employee, Entitlement, SoDRule


def _parse_date(value: str | None) -> date | None:
    if not value or not value.strip():
        return None
    return date.fromisoformat(value.strip())


def _parse_bool(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"true", "yes", "1", "y"}


def load_hr_roster(path: Path) -> dict[str, Employee]:
    """Load HR roster CSV and index employees by normalized lowercase email."""
    employees: dict[str, Employee] = {}
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            email = row["email"].strip().lower()
            employees[email] = Employee(
                employee_id=row["employee_id"].strip(),
                email=email,
                full_name=row["full_name"].strip(),
                department=row["department"].strip(),
                title=row["title"].strip(),
                manager_email=row["manager_email"].strip().lower(),
                employment_type=row["employment_type"].strip(),
                status=row["status"].strip(),
                start_date=_parse_date(row.get("start_date")),
                termination_date=_parse_date(row.get("termination_date")),
                contract_end_date=_parse_date(row.get("contract_end_date")),
            )
    return employees


def load_iam_entitlements(path: Path) -> list[Entitlement]:
    """Load IAM entitlements from a CSV export."""
    entitlements: list[Entitlement] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            entitlements.append(
                Entitlement(
                    account_id=row["account_id"].strip(),
                    email=row["email"].strip().lower(),
                    system=row["system"].strip(),
                    role=row["role"].strip(),
                    is_privileged=_parse_bool(row.get("is_privileged")),
                    account_status=row["account_status"].strip(),
                    mfa_enabled=_parse_bool(row.get("mfa_enabled")),
                    last_login_date=_parse_date(row.get("last_login_date")),
                    granted_date=_parse_date(row.get("granted_date")),
                )
            )
    return entitlements


def load_sod_rules(path: Path) -> list[SoDRule]:
    """Load Segregation of Duties rules from a JSON rule matrix."""
    with path.open("r", encoding="utf-8") as handle:
        raw_rules = json.load(handle)

    rules: list[SoDRule] = []
    for item in raw_rules:
        rules.append(
            SoDRule(
                rule_id=item["rule_id"].strip(),
                name=item["name"].strip(),
                description=item["description"].strip(),
                severity=item["severity"].strip(),
                framework_refs=tuple(item.get("framework_refs", [])),
                conflicting_roles=tuple(item["conflicting_roles"]),
            )
        )
    return rules
