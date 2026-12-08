# User Access Review & Segregation of Duties (SoD) Audit Report

- **As-Of Date:** `2026-12-08`
- **Stale Account Policy:** `>90 days`
- **HR Records Reviewed:** `12`
- **Active Entitlements Audited:** `19` (of `20` total)
- **Total Findings:** `15`

## Severity Breakdown

| Severity | Count |
| --- | ---: |
| Critical | 7 |
| High | 6 |
| Medium | 2 |
| Low | 0 |

## Findings by Category

| Category | Count |
| --- | ---: |
| Expired Contractor Access | 1 |
| Orphaned Account | 2 |
| Privileged MFA Gap | 2 |
| Segregation of Duties | 5 |
| Stale Account | 3 |
| Terminated User Access | 2 |

## Detailed Findings

| ID | Severity | Category | User | System(s) | Role(s) | Frameworks | Recommended Action |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FND-001 | **Critical** | Orphaned Account | Unmatched / External (`svc.legacy.sync@acmecorp.example`) | AWS-Prod | S3_Full_Admin | NIST 800-53 AC-2, CIS Control 5.3, ISO 27001 A.5.16 | Identify business owner and register in IAM inventory, or disable account within 5 business days. |
| FND-002 | **Critical** | Privileged MFA Gap | David Kim (`david.kim@acmecorp.example`) | AWS-Prod | IAM_Admin | NIST 800-53 IA-2(1), CIS Control 6.5, SOC 2 CC6.1, ISO 27001 A.8.5 | Enforce phishing-resistant MFA immediately or migrate to a managed secret/workload identity if this is a service account. |
| FND-003 | **Critical** | Privileged MFA Gap | Unmatched / External (`svc.legacy.sync@acmecorp.example`) | AWS-Prod | S3_Full_Admin | NIST 800-53 IA-2(1), CIS Control 6.5, SOC 2 CC6.1, ISO 27001 A.8.5 | Enforce phishing-resistant MFA immediately or migrate to a managed secret/workload identity if this is a service account. |
| FND-004 | **Critical** | Segregation of Duties | Alice Chen (`alice.chen@acmecorp.example`) | ERP-Finance | AP_Payment_Approve, AP_Vendor_Create | SOX ITGC, ISO 27001 A.5.3, NIST 800-53 AC-5 | Remove one of the conflicting roles or document an approved compensating control with GRC sign-off. |
| FND-005 | **Critical** | Segregation of Duties | David Kim (`david.kim@acmecorp.example`) | AWS-Prod, SIEM-Audit | Audit_Log_Admin, IAM_Admin | NIST 800-53 AC-5, NIST 800-53 AU-9, SOC 2 CC6.1 | Remove one of the conflicting roles or document an approved compensating control with GRC sign-off. |
| FND-006 | **Critical** | Terminated User Access | Priya Nair (`priya.nair@acmecorp.example`) | ERP-Finance | Treasury_Wire_Init | SOC 2 CC6.2, NIST 800-53 AC-2(3), ISO 27001 A.5.18, SOX ITGC | Revoke account immediately (SLA: 24 hours) and audit activity since termination date. |
| FND-007 | **Critical** | Terminated User Access | Sofia Mendez (`sofia.mendez@acmecorp.example`) | Workday-HR | HR_Payroll_Admin | SOC 2 CC6.2, NIST 800-53 AC-2(3), ISO 27001 A.5.18, SOX ITGC | Revoke account immediately (SLA: 24 hours) and audit activity since termination date. |
| FND-008 | **High** | Expired Contractor Access | Tomas Silva (`tomas.silva@acmecorp.example`) | AWS-Prod | Cloud_Engineer | NIST 800-53 AC-2(2), ISO 27001 A.5.18, SOC 2 CC6.2 | Confirm contract extension with manager or revoke access within 48 hours. |
| FND-009 | **High** | Orphaned Account | Unmatched / External (`unknown.vendor@external.example`) | ERP-Finance | AP_ReadOnly | NIST 800-53 AC-2, CIS Control 5.3, ISO 27001 A.5.16 | Identify business owner and register in IAM inventory, or disable account within 5 business days. |
| FND-010 | **High** | Segregation of Duties | Elena Rostova (`elena.rostova@acmecorp.example`) | ERP-Procurement | PO_Approver, PO_Creator | SOX ITGC, ISO 27001 A.5.3 | Remove one of the conflicting roles or document an approved compensating control with GRC sign-off. |
| FND-011 | **High** | Segregation of Duties | Jordan Ellis (`jordan.ellis@acmecorp.example`) | Okta-SSO | Access_Review_Approver, IAM_User_Provisioner | SOC 2 CC6.2, NIST 800-53 AC-2, ISO 27001 A.5.18 | Remove one of the conflicting roles or document an approved compensating control with GRC sign-off. |
| FND-012 | **High** | Segregation of Duties | Marcus Vance (`marcus.vance@acmecorp.example`) | AWS-Prod, GitHub-Enterprise | Code_Committer, Prod_Deploy_Admin | SOC 2 CC8.1, NIST 800-53 AC-5, ISO 27001 A.8.32 | Remove one of the conflicting roles or document an approved compensating control with GRC sign-off. |
| FND-013 | **High** | Stale Account | Unmatched / External (`svc.legacy.sync@acmecorp.example`) | AWS-Prod | S3_Full_Admin | NIST 800-53 AC-2(3), CIS Control 5.3, ISO 27001 A.5.18 | Disable inactive entitlement and require manager re-approval if access is still needed. |
| FND-014 | **Medium** | Stale Account | Kevin Brooks (`kevin.brooks@acmecorp.example`) | CRM-Sales | Sales_Rep | NIST 800-53 AC-2(3), CIS Control 5.3, ISO 27001 A.5.18 | Disable inactive entitlement and require manager re-approval if access is still needed. |
| FND-015 | **Medium** | Stale Account | Unmatched / External (`unknown.vendor@external.example`) | ERP-Finance | AP_ReadOnly | NIST 800-53 AC-2(3), CIS Control 5.3, ISO 27001 A.5.18 | Disable inactive entitlement and require manager re-approval if access is still needed. |
