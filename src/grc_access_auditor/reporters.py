"""Report generators (HTML dashboard, Markdown, CSV, JSON) for audit findings."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path

from .models import AuditSummary, Finding


def write_json_report(
    summary: AuditSummary, findings: list[Finding], output_path: Path
) -> Path:
    payload = {
        "summary": summary.to_dict(),
        "findings": [f.to_dict() for f in findings],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def write_csv_report(findings: list[Finding], output_path: Path) -> Path:
    fieldnames = [
        "finding_id",
        "check_code",
        "severity",
        "category",
        "email",
        "full_name",
        "department",
        "manager_email",
        "systems",
        "roles",
        "summary",
        "details",
        "framework_refs",
        "recommended_action",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            writer.writerow(
                {
                    "finding_id": f.finding_id,
                    "check_code": f.check_code,
                    "severity": f.severity,
                    "category": f.category,
                    "email": f.email,
                    "full_name": f.full_name,
                    "department": f.department,
                    "manager_email": f.manager_email,
                    "systems": "; ".join(f.systems),
                    "roles": "; ".join(f.roles),
                    "summary": f.summary,
                    "details": f.details,
                    "framework_refs": "; ".join(f.framework_refs),
                    "recommended_action": f.recommended_action,
                }
            )
    return output_path


def write_markdown_report(
    summary: AuditSummary, findings: list[Finding], output_path: Path
) -> Path:
    lines: list[str] = [
        "# User Access Review & Segregation of Duties (SoD) Audit Report",
        "",
        f"- **As-Of Date:** `{summary.as_of_date}`",
        f"- **Stale Account Policy:** `>{summary.stale_threshold_days} days`",
        f"- **HR Records Reviewed:** `{summary.total_hr_records}`",
        f"- **Active Entitlements Audited:** `{summary.active_entitlements}` (of `{summary.total_entitlements}` total)",
        f"- **Total Findings:** `{summary.total_findings}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev, count in summary.by_severity.items():
        lines.append(f"| {sev} | {count} |")

    lines.extend(
        [
            "",
            "## Findings by Category",
            "",
            "| Category | Count |",
            "| --- | ---: |",
        ]
    )
    for cat, count in summary.by_category.items():
        lines.append(f"| {cat} | {count} |")

    lines.extend(
        [
            "",
            "## Detailed Findings",
            "",
            "| ID | Severity | Category | User | System(s) | Role(s) | Frameworks | Recommended Action |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for f in findings:
        lines.append(
            f"| {f.finding_id} | **{f.severity}** | {f.category} | "
            f"{f.full_name} (`{f.email}`) | {', '.join(f.systems)} | "
            f"{', '.join(f.roles)} | {', '.join(f.framework_refs)} | "
            f"{f.recommended_action} |"
        )

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def write_html_report(
    summary: AuditSummary, findings: list[Finding], output_path: Path
) -> Path:
    """Generate a self-contained, filterable HTML executive audit dashboard."""
    sev_badges = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#ca8a04",
        "Low": "#2563eb",
    }

    rows_html: list[str] = []
    for f in findings:
        color = sev_badges.get(f.severity, "#475569")
        rows_html.append(
            f"""
            <tr data-severity="{html.escape(f.severity)}" data-category="{html.escape(f.category)}">
              <td><code>{html.escape(f.finding_id)}</code><br><small>{html.escape(f.check_code)}</small></td>
              <td><span class="badge" style="background:{color}">{html.escape(f.severity)}</span></td>
              <td>{html.escape(f.category)}</td>
              <td><strong>{html.escape(f.full_name)}</strong><br><small>{html.escape(f.email)}</small><br><small>{html.escape(f.department)}</small></td>
              <td>{html.escape(', '.join(f.systems))}<br><small>{html.escape(', '.join(f.roles))}</small></td>
              <td><strong>{html.escape(f.summary)}</strong><br><small>{html.escape(f.details)}</small></td>
              <td><small>{html.escape(', '.join(f.framework_refs))}</small></td>
              <td><small>{html.escape(f.recommended_action)}</small></td>
            </tr>
            """
        )

    categories = sorted(summary.by_category.keys())
    cat_options = "\n".join(
        f'<option value="{html.escape(c)}">{html.escape(c)} ({summary.by_category[c]})</option>'
        for c in categories
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>GRC Access Review &amp; SoD Audit Report</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 2rem;
      line-height: 1.45;
    }}
    .container {{ max-width: 1400px; margin: 0 auto; }}
    h1 {{ margin: 0 0 0.25rem 0; font-size: 1.75rem; }}
    .subtitle {{ color: var(--muted); margin-bottom: 1.5rem; font-size: 0.95rem; }}
    .cards {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .card .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .card .value {{ font-size: 1.9rem; font-weight: 700; margin-top: 0.25rem; }}
    .controls {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 1rem;
      align-items: center;
    }}
    select, input {{
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.5rem 0.75rem;
      font-size: 0.9rem;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--card);
      border-radius: 10px;
      overflow: hidden;
      border: 1px solid var(--border);
    }}
    th, td {{
      padding: 0.75rem;
      text-align: left;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      font-size: 0.88rem;
    }}
    th {{
      background: #0b1220;
      color: var(--muted);
      font-weight: 600;
      text-transform: uppercase;
      font-size: 0.75rem;
      letter-spacing: 0.04em;
    }}
    small {{ color: var(--muted); }}
    code {{ color: #38bdf8; }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      color: #fff;
      font-weight: 600;
      font-size: 0.75rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <h1>User Access Review &amp; Segregation of Duties (SoD) Report</h1>
    <div class="subtitle">
      As-of Date: <strong>{html.escape(summary.as_of_date)}</strong> &middot;
      Stale Policy: <strong>&gt;{summary.stale_threshold_days} days</strong> &middot;
      HR Records: <strong>{summary.total_hr_records}</strong> &middot;
      Active Entitlements Audited: <strong>{summary.active_entitlements}</strong>
    </div>

    <div class="cards">
      <div class="card"><div class="label">Total Findings</div><div class="value">{summary.total_findings}</div></div>
      <div class="card"><div class="label">Critical</div><div class="value" style="color:#f87171">{summary.by_severity.get("Critical", 0)}</div></div>
      <div class="card"><div class="label">High</div><div class="value" style="color:#fb923c">{summary.by_severity.get("High", 0)}</div></div>
      <div class="card"><div class="label">Medium</div><div class="value" style="color:#facc15">{summary.by_severity.get("Medium", 0)}</div></div>
      <div class="card"><div class="label">Low</div><div class="value" style="color:#60a5fa">{summary.by_severity.get("Low", 0)}</div></div>
    </div>

    <div class="controls">
      <select id="sevFilter">
        <option value="">All Severities</option>
        <option value="Critical">Critical</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
      </select>
      <select id="catFilter">
        <option value="">All Categories</option>
        {cat_options}
      </select>
      <input id="searchBox" type="text" placeholder="Search user, system, role, framework..." />
    </div>

    <table id="findingsTable">
      <thead>
        <tr>
          <th>ID / Check</th>
          <th>Severity</th>
          <th>Category</th>
          <th>Identity</th>
          <th>System &amp; Role</th>
          <th>Finding Details</th>
          <th>Frameworks</th>
          <th>Recommended Action</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>
  </div>
  <script>
    const sevFilter = document.getElementById('sevFilter');
    const catFilter = document.getElementById('catFilter');
    const searchBox = document.getElementById('searchBox');
    const rows = Array.from(document.querySelectorAll('#findingsTable tbody tr'));

    function applyFilters() {{
      const sev = sevFilter.value;
      const cat = catFilter.value;
      const q = searchBox.value.toLowerCase();
      rows.forEach(row => {{
        const matchSev = !sev || row.dataset.severity === sev;
        const matchCat = !cat || row.dataset.category === cat;
        const matchQ = !q || row.textContent.toLowerCase().includes(q);
        row.style.display = (matchSev && matchCat && matchQ) ? '' : 'none';
      }});
    }}

    sevFilter.addEventListener('change', applyFilters);
    catFilter.addEventListener('change', applyFilters);
    searchBox.addEventListener('input', applyFilters);
  </script>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    return output_path
