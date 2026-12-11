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


def test_report_distinguishes_all_finding_review_states():
    assessment = {"name": "Finding state report", "status": "complete",
                  "id": "report-state", "objective": "Check review state labelling",
                  "scope_text": "127.0.0.1"}
    findings = [
        {"id": "f-1", "title": "Pending", "severity": "low", "host": "127.0.0.1",
         "service": "TCP/80", "confidence": "low", "status": "needs_validation",
         "evidence": "Observed service.", "remediation": "Review."},
        {"id": "f-2", "title": "Accepted", "severity": "medium", "host": "127.0.0.1",
         "service": "TCP/443", "confidence": "medium", "status": "validated",
         "evidence": "Observed service.", "remediation": "Review."},
    ]
    report = build_report(assessment, [], findings, [])
    assert "needs_validation: 1" in report
    assert "validated: 1" in report
