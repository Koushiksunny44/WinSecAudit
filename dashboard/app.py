"""WinSecAudit Streamlit dashboard.

Run from the repository root:
    streamlit run dashboard/app.py

Works without a Windows machine: pick a bundled sample audit (clearly
labelled as sample data), upload an audit JSON produced by
scripts/Collect-WinSecAudit.ps1, or browse runs stored in SQLite.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from winsecaudit.findings import build_findings  # noqa: E402
from winsecaudit.report import render_html, render_markdown  # noqa: E402
from winsecaudit.scoring import score_audit  # noqa: E402
from winsecaudit.storage import get_run, list_runs, store_run  # noqa: E402
from winsecaudit.validation import AuditValidationError, load_audit, validate_audit  # noqa: E402

EXAMPLES = {
    "Sample: after remediation (Dec, sample data)": REPO_ROOT / "examples" / "sample_audit.json",
    "Sample: before remediation (Nov, sample data)": REPO_ROOT / "examples" / "sample_audit_earlier.json",
}
DEFAULT_DB = REPO_ROOT / "data" / "winsecaudit.db"
STATUS_COLORS = {"pass": "#137333", "warn": "#f9ab00", "fail": "#b3261e", "unknown": "#80868b"}


def score_gauge(score: float, grade: str) -> go.Figure:
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100"},
            title={"text": f"Security score (grade {grade})"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#1a73e8"},
                "steps": [
                    {"range": [0, 55], "color": "#f6c9c6"},
                    {"range": [55, 80], "color": "#fde7b8"},
                    {"range": [80, 100], "color": "#c6e7cd"},
                ],
            },
        )
    )
    fig.update_layout(height=300, margin=dict(t=60, b=10, l=30, r=30))
    return fig


def load_selected_audit() -> dict | None:
    st.sidebar.header("Audit source")
    source = st.sidebar.radio(
        "Choose data",
        ["Bundled sample", "Upload audit JSON", "Stored runs (SQLite)"],
    )
    if source == "Bundled sample":
        label = st.sidebar.selectbox("Sample audit", list(EXAMPLES))
        return load_audit(EXAMPLES[label])
    if source == "Upload audit JSON":
        uploaded = st.sidebar.file_uploader("Audit JSON from Collect-WinSecAudit.ps1", type="json")
        if uploaded is None:
            st.info("Upload an audit JSON, or switch to a bundled sample in the sidebar.")
            return None
        try:
            return validate_audit(json.loads(uploaded.read().decode("utf-8-sig")))
        except (AuditValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            st.error(f"That file is not a valid WinSecAudit audit: {exc}")
            return None
    # Stored runs
    db_path = Path(st.sidebar.text_input("SQLite database", str(DEFAULT_DB)))
    runs = list_runs(db_path)
    if not runs:
        st.info(f"No stored runs in {db_path}. Analyse an audit with the CLI first, "
                "or use a bundled sample.")
        return None
    labels = {
        f"{r['collected_at']} — {r['hostname']} — {r['score']:.1f}/100": r["audit_id"]
        for r in runs
    }
    chosen = st.sidebar.selectbox("Stored run", list(labels))
    return get_run(db_path, labels[chosen])


def main() -> None:
    st.set_page_config(page_title="WinSecAudit Dashboard", page_icon="🛡️", layout="wide")
    st.title("🛡️ WinSecAudit Dashboard")
    st.caption("Windows endpoint security auditing — read-only assessment, transparent scoring.")

    try:
        audit = load_selected_audit()
    except AuditValidationError as exc:
        st.error(str(exc))
        return
    if audit is None:
        return

    if audit.get("is_sample"):
        st.warning("You are viewing SAMPLE DATA — this is not a real machine.")
    result = score_audit(audit)
    findings = build_findings(audit)

    left, right = st.columns([1, 2])
    with left:
        st.plotly_chart(score_gauge(result.score, result.grade), use_container_width=True)
        st.metric("Coverage", f"{result.coverage_percent:.0f}%",
                  help="Share of weighted controls that could be assessed.")
        st.write(f"**Host:** {audit['hostname']}")
        st.write(f"**Collected:** {audit['collected_at']}")
        if st.button("Store this run in SQLite"):
            DEFAULT_DB.parent.mkdir(parents=True, exist_ok=True)
            store_run(DEFAULT_DB, audit)
            st.success(f"Stored in {DEFAULT_DB}")
    with right:
        st.subheader("Control status")
        for c in result.controls:
            summary = audit["controls"].get(c.key, {}).get("summary", "")
            st.markdown(
                f"<span style='color:{STATUS_COLORS[c.status]}'>●</span> "
                f"**{c.title}** — {c.status} ({c.points:.1f}/{c.weight} pts)  \n{summary}",
                unsafe_allow_html=True,
            )

    st.subheader("Findings & remediation")
    severities = st.multiselect(
        "Filter by severity",
        ["critical", "high", "medium", "low", "info"],
        default=["critical", "high", "medium", "low"],
    )
    shown = [f for f in findings if f.severity in severities]
    if shown:
        st.dataframe(
            [
                {"Severity": f.severity, "Control": f.title, "Status": f.status,
                 "Finding": f.summary, "Remediation": f.remediation}
                for f in shown
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.success("No findings at the selected severities.")

    st.subheader("Score history")
    runs = list_runs(DEFAULT_DB)
    # Always show the two bundled samples as a labelled demo trend when the
    # database has fewer than two runs, so the chart is never empty in a demo.
    if len(runs) < 2:
        demo = []
        for path in EXAMPLES.values():
            sample = load_audit(path)
            demo.append({"collected_at": sample["collected_at"],
                         "score": score_audit(sample).score,
                         "hostname": "SAMPLE"})
        runs = sorted(demo, key=lambda r: r["collected_at"])
        st.caption("Demo trend from the two bundled sample audits (sample data). "
                   "Store real runs to replace this with your own history.")
    fig = go.Figure(go.Scatter(
        x=[r["collected_at"] for r in runs],
        y=[r["score"] for r in runs],
        mode="lines+markers",
        name="Score",
    ))
    fig.update_yaxes(range=[0, 100], title="Score / 100")
    fig.update_layout(height=320, margin=dict(t=30, b=10, l=40, r=20))
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Download report")
    col_md, col_html = st.columns(2)
    col_md.download_button("Markdown report", render_markdown(audit),
                           file_name="winsecaudit-report.md", mime="text/markdown")
    col_html.download_button("HTML report", render_html(audit),
                             file_name="winsecaudit-report.html", mime="text/html")


if __name__ == "__main__":
    main()
