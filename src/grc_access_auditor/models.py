"""Data models for the GRC Access Review & SoD Auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}


@dataclass(frozen=True)
class Employee:
    """Represents an employee or contractor record from the HR source of truth."""

    employee_id: str
    email: str
    full_name: str
    department: str
    title: str
    manager_email: str
    employment_type: str  # e.g., FTE, Contractor
    status: str  # e.g., Active, Terminated
    start_date: date | None = None
    termination_date: date | None = None
    contract_end_date: date | None = None


@dataclass(frozen=True)
class Entitlement:
    """Represents a single system/role entitlement from an IAM export."""

    account_id: str
    email: str
    system: str
    role: str
    is_privileged: bool
    account_status: str  # e.g., Active, Disabled
    mfa_enabled: bool
    last_login_date: date | None = None
    granted_date: date | None = None


@dataclass(frozen=True)
class SoDRule:
    """Defines a Segregation of Duties (SoD) toxic role combination."""

    rule_id: str
    name: str
    description: str
    severity: str
    framework_refs: tuple[str, ...]
    conflicting_roles: tuple[str, ...]


@dataclass
class Finding:
    """Represents a single audit finding produced by the GRC engine."""

    finding_id: str
    check_code: str
    category: str
    severity: str
    email: str
    full_name: str
    department: str
    manager_email: str
    systems: list[str]
    roles: list[str]
    summary: str
    details: str
    framework_refs: list[str]
    recommended_action: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditSummary:
    """High-level metrics for an audit run."""

    as_of_date: str
    stale_threshold_days: int
    total_hr_records: int
    total_entitlements: int
    active_entitlements: int
    total_findings: int
    by_severity: dict[str, int] = field(default_factory=dict)
    by_category: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
