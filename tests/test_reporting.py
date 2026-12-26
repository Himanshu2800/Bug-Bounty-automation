import json

import pytest

from bug_bounty.models import Finding, SEVERITIES, cvss_like_score
from bug_bounty.pdf_export import PdfExportError, available, render_pdf
from bug_bounty.pipeline import Pipeline
from bug_bounty.scope import Policy
from bug_bounty.triage import build_groups, render_json, render_markdown, submission_draft


def test_cvss_like_score_is_monotonic_across_severities():
    worst = {sev: max(cvss_like_score(sev, conf, low) for conf in ("low", "medium", "high") for low in (True, False))
            for sev in SEVERITIES}
    best = {sev: min(cvss_like_score(sev, conf, low) for conf in ("low", "medium", "high") for low in (True, False))
           for sev in SEVERITIES}
    ordered = SEVERITIES
    for a, b in zip(ordered, ordered[1:]):
        assert best[b] > worst[a], f"{b}'s lowest score should still exceed {a}'s highest"


def test_cvss_like_score_bounds_and_adjustments():
    assert 0.0 <= cvss_like_score("info", "low", True) <= 10.0
    assert 0.0 <= cvss_like_score("critical", "high", False) <= 10.0
    assert cvss_like_score("high", "high", False) > cvss_like_score("high", "low", False)
    assert cvss_like_score("high", "medium", False) > cvss_like_score("high", "medium", True)


def test_finding_to_dict_includes_score():
    f = Finding(category="cve.known-version", title="x", severity="high", confidence="high", host="h",
               asset="https://h/", detail="d", key_detail="k")
    d = f.to_dict()
    assert d["score"] == cvss_like_score("high", "high", False)


def test_submission_draft_has_no_placeholder_from_detail_and_includes_repro():
    g = {"title": "Open redirect via 'url'", "category": "redirect.open", "detail": "details here",
        "severity": "low", "confidence": "medium", "score": 3.1, "affected": ["https://h/x"],
        "reproduction": ["curl -s https://h/x"], "evidence_ids": [1, 2], "verify": "verify this by hand"}
    draft = submission_draft(g)
    assert "Open redirect via 'url'" in draft and "curl -s https://h/x" in draft
    assert "fill in" in draft.lower()                     # impact section is an explicit placeholder, not fabricated
    assert "Evidence IDs: 1, 2" in draft


def test_submission_draft_handles_no_reproduction():
    g = {"title": "t", "category": "c", "detail": "d", "severity": "info", "confidence": "low", "score": 1.0,
        "affected": [], "reproduction": [], "evidence_ids": [], "verify": "v"}
    draft = submission_draft(g)
    assert "no automated reproduction" in draft


def _pipeline_with_one_finding(tmp_path):
    pol = Policy.from_dict({"program": "p", "in_scope": ["example.com"],
                           "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000}})
    pl = Pipeline(pol, tmp_path / "work")
    pl.run_id = pl.store.start_run(pol.program, pol.digest)
    from bug_bounty.models import Finding
    f = Finding(category="headers.missing", title="Missing security headers", severity="low", confidence="high",
               host="example.com", asset="https://example.com/", detail="missing stuff", key_detail="x")
    pl.store.upsert_finding(f, pl.run_id)
    return pl


def test_render_json_includes_score_and_submission_draft(tmp_path):
    pl = _pipeline_with_one_finding(tmp_path)
    groups = build_groups(pl.store, run_id=pl.run_id)
    doc = json.loads(render_json(pl.store, pl.policy, groups))
    item = doc["findings"][0]
    assert "score" in item and isinstance(item["score"], float)
    assert "submission_draft" in item and "Missing security headers" in item["submission_draft"]
    pl.close()


def test_render_markdown_includes_score_and_submission_draft(tmp_path):
    pl = _pipeline_with_one_finding(tmp_path)
    groups = build_groups(pl.store, run_id=pl.run_id)
    text = render_markdown(pl.store, pl.policy, groups)
    assert "**Score:**" in text and "Submission draft" in text
    pl.close()


# -- PDF export ---------------------------------------------------------------------------

def test_pdf_export_unavailable_raises_clear_error(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert available() is False
    with pytest.raises(PdfExportError, match="pandoc or wkhtmltopdf"):
        render_pdf("# hi", "/tmp/should-not-be-created.pdf")


@pytest.mark.skipif(not available(), reason="pandoc/wkhtmltopdf not installed in this environment")
def test_pdf_export_produces_a_real_pdf(tmp_path):
    out = tmp_path / "report.pdf"
    render_pdf("# Bug bounty leads\n\nSome **bold** text and a list:\n\n- a\n- b\n", out, title="Test Report")
    assert out.exists() and out.stat().st_size > 200
    assert out.read_bytes()[:5] == b"%PDF-"


@pytest.mark.skipif(not available(), reason="pandoc/wkhtmltopdf not installed in this environment")
def test_pipeline_make_report_pdf(tmp_path):
    pl = _pipeline_with_one_finding(tmp_path)
    path, _ = pl.make_report("pdf")
    assert path.suffix == ".pdf" and path.read_bytes()[:5] == b"%PDF-"
    pl.close()
