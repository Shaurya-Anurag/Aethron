import json

from app.reporting import build_report


def test_report_separates_research_references_from_findings():
    assessment = {
        "name": "Evidence boundary test", "status": "complete",
        "id": "report-1", "objective": "Check evidence labelling",
        "scope_text": "127.0.0.1",
    }
    events = [{
        "at": "2026-01-01T00:00:00+00:00", "kind": "research",
        "title": "Tavily research · nginx",
        "detail": json.dumps({
            "note": "Unverified references only.",
            "references": [{
                "title": "Generic guidance", "url": "https://example.test",
                "verification_status": "unverified_reference",
                "product_term_match": False, "exact_version_mentioned": False,
            }],
        }),
    }]
    report = build_report(assessment, [], [], events)

    assert "No validated findings have been recorded." in report
    assert "Retrieved defensive references" in report
    assert "not verified vulnerabilities" in report
    assert "exact version mentioned: False" in report
    assert "Activity record" in report
