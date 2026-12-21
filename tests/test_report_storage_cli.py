from winsecaudit.cli import main
from winsecaudit.report import render_html, render_markdown
from winsecaudit.storage import get_run, list_runs, store_run


def test_markdown_report(sample_audit):
    md = render_markdown(sample_audit)
    assert "87.5 / 100" in md
    assert "SAMPLE DATA" in md
    assert "Microsoft Defender" in md
    assert "Remediation" in md


def test_html_report_escapes_and_is_standalone(sample_audit):
    sample_audit["hostname"] = "<script>alert(1)</script>"
    page = render_html(sample_audit)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert page.startswith("<!DOCTYPE html>")


def test_sqlite_round_trip(tmp_path, sample_audit, earlier_audit):
    db = tmp_path / "audit.db"
    store_run(db, earlier_audit)
    store_run(db, sample_audit)
    store_run(db, sample_audit)  # replace, not duplicate
    runs = list_runs(db)
    assert [r["audit_id"] for r in runs] == [
        earlier_audit["audit_id"], sample_audit["audit_id"]
    ]
    assert runs[-1]["score"] == 87.5
    assert get_run(db, sample_audit["audit_id"])["hostname"] == sample_audit["hostname"]
    assert get_run(db, "nope") is None


def test_cli_end_to_end(tmp_path, capsys):
    from pathlib import Path
    sample = Path(__file__).resolve().parents[1] / "examples" / "sample_audit.json"
    db = tmp_path / "cli.db"
    md = tmp_path / "reports" / "sample.md"
    html_file = tmp_path / "reports" / "sample.html"
    rc = main(["analyze", str(sample), "--db", str(db),
               "--report-md", str(md), "--report-html", str(html_file)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "87.5/100" in out
    assert md.exists() and html_file.exists()
    assert main(["history", "--db", str(db)]) == 0
    assert "DEMO-LAPTOP" in capsys.readouterr().out
    assert main(["validate", str(sample)]) == 0


def test_cli_rejects_invalid_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert main(["validate", str(bad)]) == 2
    assert "Error" in capsys.readouterr().err
