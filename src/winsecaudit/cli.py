"""Command-line interface.

Examples:
    python -m winsecaudit analyze examples/sample_audit.json --db data/winsecaudit.db \
        --report-md reports/sample.md --report-html reports/sample.html
    python -m winsecaudit history --db data/winsecaudit.db
    python -m winsecaudit validate audit.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .findings import build_findings
from .report import render_html, render_markdown
from .scoring import score_audit
from .storage import list_runs, store_run
from .validation import AuditValidationError, load_audit


def _cmd_analyze(args: argparse.Namespace) -> int:
    audit = load_audit(args.audit_file)
    result = score_audit(audit)
    findings = build_findings(audit)
    sample = " [SAMPLE DATA]" if audit.get("is_sample") else ""
    print(f"Host: {audit['hostname']}{sample}")
    print(f"Score: {result.score:.1f}/100 (grade {result.grade}, coverage {result.coverage_percent:.0f}%)")
    for c in result.controls:
        print(f"  {c.status:>7}  {c.title} ({c.points:.1f}/{c.weight})")
    print(f"Findings: {len(findings)}")
    for f in findings:
        print(f"  [{f.severity.upper()}] {f.title}: {f.summary}")
    if args.db:
        Path(args.db).parent.mkdir(parents=True, exist_ok=True)
        store_run(args.db, audit)
        print(f"Stored run {audit['audit_id']} in {args.db}")
    if args.report_md:
        p = Path(args.report_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_markdown(audit), encoding="utf-8")
        print(f"Wrote Markdown report: {p}")
    if args.report_html:
        p = Path(args.report_html)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_html(audit), encoding="utf-8")
        print(f"Wrote HTML report: {p}")
    if args.json:
        print(json.dumps({"score": result.to_dict(),
                            "findings": [f.to_dict() for f in findings]}, indent=2))
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    runs = list_runs(args.db, hostname=args.hostname)
    if not runs:
        print("No stored runs.")
        return 0
    for r in runs:
        sample = " [sample]" if r["is_sample"] else ""
        print(f"{r['collected_at']}  {r['hostname']}{sample}  "
              f"{r['score']:.1f}/100 ({r['grade']})  {r['audit_id']}")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    audit = load_audit(args.audit_file)
    print(f"Valid audit: {audit['audit_id']} from {audit['hostname']} at {audit['collected_at']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="winsecaudit", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="Score an audit JSON, optionally store it and write reports")
    p.add_argument("audit_file")
    p.add_argument("--db", help="SQLite database path for run history")
    p.add_argument("--report-md", help="Write a Markdown report to this path")
    p.add_argument("--report-html", help="Write an HTML report to this path")
    p.add_argument("--json", action="store_true", help="Also print score/findings as JSON")
    p.set_defaults(func=_cmd_analyze)

    p = sub.add_parser("history", help="List stored audit runs")
    p.add_argument("--db", required=True)
    p.add_argument("--hostname")
    p.set_defaults(func=_cmd_history)

    p = sub.add_parser("validate", help="Validate an audit JSON against schema v1")
    p.add_argument("audit_file")
    p.set_defaults(func=_cmd_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except AuditValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
