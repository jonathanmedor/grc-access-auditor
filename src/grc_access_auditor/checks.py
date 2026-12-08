"""Core User Access Review (UAR) and Segregation of Duties (SoD) audit engine."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date

from .models import (
    SEVERITY_ORDER,
    AuditSummary,
    Employee,
    Entitlement,
    Finding,
    SoDRule,
)


def run_audit(
    hr_roster: dict[str, Employee],
    entitlements: list[Entitlement],
    sod_rules: list[SoDRule],
    as_of_date: date,
    stale_days: int = 90,
) -> tuple[AuditSummary, list[Finding]]:
    """Execute all UAR and SoD checks and return summary metrics plus sorted findings."""
    findings: list[Finding] = []
    active_entitlements = [
        ent for ent in entitlements if ent.account_status.lower() == "active"
    ]

    # Group active entitlements by user email for user-level checks (e.g., SoD)
    active_by_email: dict[str, list[Entitlement]] = defaultdict(list)
    for ent in active_entitlements:
        active_by_email[ent.email].append(ent)

    def _user_meta(email: str) -> tuple[str, str, str]:
        emp = hr_roster.get(email)
        if emp:
            return emp.full_name, emp.department, emp.manager_email
        return "Unmatched / External", "Unknown", "security-ops@acmecorp.example"

    # 1. Terminated employees with active access
    for ent in active_entitlements:
        emp = hr_roster.get(ent.email)
        if emp and emp.status.lower() == "terminated":
            days_past = (
                (as_of_date - emp.termination_date).days
                if emp.termination_date
                else None
            )
            term_note = (
                f"Terminated on {emp.termination_date.isoformat()} ({days_past} days ago)."
                if emp.termination_date
                else "Marked as Terminated in HR roster."
            )
            findings.append(
                Finding(
                    finding_id="",
                    check_code="UAR-TERM-001",
                    category="Terminated User Access",
                    severity="Critical",
                    email=ent.email,
                    full_name=emp.full_name,
                    department=emp.department,
                    manager_email=emp.manager_email,
                    systems=[ent.system],
                    roles=[ent.role],
                    summary=f"Terminated user retains active access to {ent.system}",
                    details=(
                        f"Account {ent.account_id} ({ent.role}) in {ent.system} is still Active. "
                        f"{term_note}"
                    ),
                    framework_refs=[
                        "SOC 2 CC6.2",
                        "NIST 800-53 AC-2(3)",
                        "ISO 27001 A.5.18",
                        "SOX ITGC",
                    ],
                    recommended_action=(
                        "Revoke account immediately (SLA: 24 hours) and audit activity "
                        "since termination date."
                    ),
                )
            )

    # 2. Orphaned / ghost accounts not found in HR roster
    for ent in active_entitlements:
        if ent.email not in hr_roster:
            full_name, dept, mgr = _user_meta(ent.email)
            severity = "Critical" if ent.is_privileged else "High"
            findings.append(
                Finding(
                    finding_id="",
                    check_code="UAR-ORPHAN-001",
                    category="Orphaned Account",
                    severity=severity,
                    email=ent.email,
                    full_name=full_name,
                    department=dept,
                    manager_email=mgr,
                    systems=[ent.system],
                    roles=[ent.role],
                    summary=f"Active account not matched to HR roster in {ent.system}",
                    details=(
                        f"Account {ent.account_id} ({ent.role}, privileged={ent.is_privileged}) "
                        f"has no corresponding record in the HR directory. Verify whether this is "
                        f"an undocumented service account, vendor account, or unauthorized identity."
                    ),
                    framework_refs=[
                        "NIST 800-53 AC-2",
                        "CIS Control 5.3",
                        "ISO 27001 A.5.16",
                    ],
                    recommended_action=(
                        "Identify business owner and register in IAM inventory, or disable "
                        "account within 5 business days."
                    ),
                )
            )

    # 3. Expired contractor access
    for ent in active_entitlements:
        emp = hr_roster.get(ent.email)
        if (
            emp
            and emp.employment_type.lower() == "contractor"
            and emp.status.lower() == "active"
            and emp.contract_end_date is not None
            and emp.contract_end_date < as_of_date
        ):
            days_overdue = (as_of_date - emp.contract_end_date).days
            findings.append(
                Finding(
                    finding_id="",
                    check_code="UAR-CONTRACT-001",
                    category="Expired Contractor Access",
                    severity="High",
                    email=ent.email,
                    full_name=emp.full_name,
                    department=emp.department,
                    manager_email=emp.manager_email,
                    systems=[ent.system],
                    roles=[ent.role],
                    summary=f"Contractor retains active {ent.system} access past contract end date",
                    details=(
                        f"Account {ent.account_id} ({ent.role}) remains Active even though "
                        f"contract ended on {emp.contract_end_date.isoformat()} "
                        f"({days_overdue} days overdue)."
                    ),
                    framework_refs=[
                        "NIST 800-53 AC-2(2)",
                        "ISO 27001 A.5.18",
                        "SOC 2 CC6.2",
                    ],
                    recommended_action=(
                        "Confirm contract extension with manager or revoke access within "
                        "48 hours."
                    ),
                )
            )

    # 4. Segregation of Duties (SoD) conflicts
    for email, user_ents in active_by_email.items():
        user_roles = {ent.role for ent in user_ents}
        full_name, dept, mgr = _user_meta(email)
        for rule in sod_rules:
            required_conflict = set(rule.conflicting_roles)
            if required_conflict.issubset(user_roles):
                involved_ents = [
                    ent for ent in user_ents if ent.role in required_conflict
                ]
                systems = sorted({ent.system for ent in involved_ents})
                roles = sorted(required_conflict)
                findings.append(
                    Finding(
                        finding_id="",
                        check_code=rule.rule_id,
                        category="Segregation of Duties",
                        severity=rule.severity,
                        email=email,
                        full_name=full_name,
                        department=dept,
                        manager_email=mgr,
                        systems=systems,
                        roles=roles,
                        summary=f"SoD conflict: {rule.name}",
                        details=(
                            f"User holds conflicting active roles ({', '.join(roles)}) "
                            f"across {', '.join(systems)}. {rule.description}"
                        ),
                        framework_refs=list(rule.framework_refs),
                        recommended_action=(
                            "Remove one of the conflicting roles or document an approved "
                            "compensating control with GRC sign-off."
                        ),
                    )
                )

    # 5. Privileged accounts without MFA
    for ent in active_entitlements:
        if ent.is_privileged and not ent.mfa_enabled:
            full_name, dept, mgr = _user_meta(ent.email)
            findings.append(
                Finding(
                    finding_id="",
                    check_code="UAR-MFA-001",
                    category="Privileged MFA Gap",
                    severity="Critical",
                    email=ent.email,
                    full_name=full_name,
                    department=dept,
                    manager_email=mgr,
                    systems=[ent.system],
                    roles=[ent.role],
                    summary=f"Privileged account in {ent.system} does not enforce MFA",
                    details=(
                        f"Account {ent.account_id} holds privileged role '{ent.role}' in "
                        f"{ent.system} with mfa_enabled=False."
                    ),
                    framework_refs=[
                        "NIST 800-53 IA-2(1)",
                        "CIS Control 6.5",
                        "SOC 2 CC6.1",
                        "ISO 27001 A.8.5",
                    ],
                    recommended_action=(
                        "Enforce phishing-resistant MFA immediately or migrate to a "
                        "managed secret/workload identity if this is a service account."
                    ),
                )
            )

    # 6. Stale / inactive accounts
    for ent in active_entitlements:
        if ent.last_login_date is None:
            continue
        inactive_days = (as_of_date - ent.last_login_date).days
        if inactive_days > stale_days:
            full_name, dept, mgr = _user_meta(ent.email)
            severity = "High" if ent.is_privileged else "Medium"
            findings.append(
                Finding(
                    finding_id="",
                    check_code="UAR-STALE-001",
                    category="Stale Account",
                    severity=severity,
                    email=ent.email,
                    full_name=full_name,
                    department=dept,
                    manager_email=mgr,
                    systems=[ent.system],
                    roles=[ent.role],
                    summary=f"Inactive account in {ent.system} ({inactive_days} days since last login)",
                    details=(
                        f"Account {ent.account_id} ({ent.role}, privileged={ent.is_privileged}) "
                        f"last logged in on {ent.last_login_date.isoformat()} "
                        f"({inactive_days} days ago, exceeding {stale_days}-day policy)."
                    ),
                    framework_refs=[
                        "NIST 800-53 AC-2(3)",
                        "CIS Control 5.3",
                        "ISO 27001 A.5.18",
                    ],
                    recommended_action=(
                        "Disable inactive entitlement and require manager re-approval "
                        "if access is still needed."
                    ),
                )
            )

    # Sort findings by severity, then category, then email for deterministic output
    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.category,
            f.email,
            f.check_code,
        )
    )
    for idx, finding in enumerate(findings, start=1):
        finding.finding_id = f"FND-{idx:03d}"

    sev_counts = Counter(f.severity for f in findings)
    cat_counts = Counter(f.category for f in findings)
    summary = AuditSummary(
        as_of_date=as_of_date.isoformat(),
        stale_threshold_days=stale_days,
        total_hr_records=len(hr_roster),
        total_entitlements=len(entitlements),
        active_entitlements=len(active_entitlements),
        total_findings=len(findings),
        by_severity={
            sev: sev_counts.get(sev, 0)
            for sev in ("Critical", "High", "Medium", "Low")
        },
        by_category=dict(sorted(cat_counts.items())),
    )
    return summary, findings
