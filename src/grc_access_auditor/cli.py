"""Command-line interface for the GRC Access Review & SoD Auditor."""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path

from .checks import run_audit
from .loaders import load_hr_roster, load_iam_entitlements, load_sod_rules
from .reporters import (
    write_csv_report,
    write_html_report,
    write_json_report,
    write_markdown_report,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grc-access-auditor",
        description=(
            "Run automated User Access Review (UAR) and Segregation of Duties (SoD) "
            "checks against HR and IAM exports."
        ),
    )
    parser.add_argument(
        "--hr",
        type=Path,
        default=Path("data/hr_roster.csv"),
        help="Path to HR roster CSV (default: data/hr_roster.csv)",
    )
    parser.add_argument(
        "--iam",
        type=Path,
        default=Path("data/iam_entitlements.csv"),
        help="Path to IAM entitlements CSV (default: data/iam_entitlements.csv)",
    )
    parser.add_argument(
        "--sod",
        type=Path,
        default=Path("data/sod_rules.json"),
        help="Path to SoD conflict rules JSON (default: data/sod_rules.json)",
    )
    parser.add_argument(
        "--as-of",
        type=str,
        default=date.today().isoformat(),
        help="Audit reference date in YYYY-MM-DD format (default: today)",
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=90,
        help="Inactivity threshold in days for stale account detection (default: 90)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="Directory where audit reports will be written (default: output)",
    )
    parser.add_argument(
        "--formats",
        nargs="+",
        choices=["html", "md", "csv", "json"],
        default=["html", "md", "csv", "json"],
        help="Report formats to generate (default: html md csv json)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    as_of_date = date.fromisoformat(args.as_of)
    hr_roster = load_hr_roster(args.hr)
    entitlements = load_iam_entitlements(args.iam)
    sod_rules = load_sod_rules(args.sod)

    summary, findings = run_audit(
        hr_roster=hr_roster,
        entitlements=entitlements,
        sod_rules=sod_rules,
        as_of_date=as_of_date,
        stale_days=args.stale_days,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    if "html" in args.formats:
        generated.append(
            write_html_report(summary, findings, args.output_dir / "audit_report.html")
        )
    if "md" in args.formats:
        generated.append(
            write_markdown_report(summary, findings, args.output_dir / "audit_report.md")
        )
    if "csv" in args.formats:
        generated.append(
            write_csv_report(findings, args.output_dir / "audit_findings.csv")
        )
    if "json" in args.formats:
        generated.append(
            write_json_report(summary, findings, args.output_dir / "audit_findings.json")
        )

    print("=== GRC Access Review & SoD Audit Complete ===")
    print(f"As-Of Date          : {summary.as_of_date}")
    print(f"HR Records          : {summary.total_hr_records}")
    print(f"Active Entitlements : {summary.active_entitlements}")
    print(f"Total Findings      : {summary.total_findings}")
    print(
        "Severity Breakdown  : "
        + ", ".join(f"{k}={v}" for k, v in summary.by_severity.items())
    )
    print("Generated Reports:")
    for report_path in generated:
        print(f"  - {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
