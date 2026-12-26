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

    assert "No findings have been recorded." in report
    assert "Retrieved defensive references" in report
    assert "not verified vulnerabilities" in report
    assert "version in returned excerpt: False" in report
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


def test_report_includes_immutable_observation_details_for_findings():
    assessment = {"name": "Evidence report", "status": "complete", "id": "evidence-report",
                  "objective": "Show evidence provenance", "scope_text": "127.0.0.1"}
    observations = [{"id": "obs-123", "host": "127.0.0.1", "port": 443, "protocol": "tcp",
                     "state": "open", "service": "https", "product": "ExampleTLS",
                     "version": "2.4", "observed_at": "2026-12-11T00:00:00+00:00"}]
    findings = [{"id": "f-123", "title": "TLS review", "severity": "low", "host": "127.0.0.1",
                 "service": "TCP/443", "confidence": "low", "status": "needs_validation",
                 "observation_id": "obs-123", "evidence": "Captured service evidence.",
                 "remediation": "Review configuration."}]
    report = build_report(assessment, [], findings, [], observations)
    assert "## Immutable service evidence" in report
    assert "Observation `obs-123`" in report
    assert "ExampleTLS 2.4" in report
    assert "Source observation detail: 127.0.0.1 TCP/443" in report

def test_report_explains_research_classification_and_excerpt_limits():
    assessment = {"name": "Research provenance", "status": "complete", "id": "research-1",
                  "objective": "Review reference metadata", "scope_text": "127.0.0.1"}
    events = [{
        "at": "2026-12-12T00:00:00+00:00", "kind": "research",
        "title": "Research", "detail": json.dumps({"references": [{
            "title": "CVE entry", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
            "verification_status": "unverified_reference",
            "source_category": "known_security_database_location",
            "source_host": "nvd.nist.gov",
            "product_term_match": True, "service_term_match": False,
            "exact_version_in_returned_excerpt": True,
            "relevance_status": "product_and_version_in_excerpt",
        }]})
    }]
    report = build_report(assessment, [], [], events)
    assert "first 700 characters" in report
    assert "URL-pattern hints" in report
    assert "known_security_database_location (nvd.nist.gov)" in report
    assert "version in returned excerpt: True" in report
    assert "not verified vulnerabilities" in report


def test_report_escapes_untrusted_reference_markdown_and_rejects_unsafe_links():
    assessment = {"name": "Markdown safety", "status": "complete", "id": "md-safe",
                  "objective": "Check report escaping", "scope_text": "127.0.0.1"}
    events = [{
        "kind": "research", "title": "Research", "at": "2026-12-12T00:00:00+00:00",
        "detail": json.dumps({"references": [
            {"title": "Bad ](https://evil.test) title", "url": "https://good.test/path_(x)"},
            {"title": "Unsafe scheme", "url": "javascript:alert(1)"},
            {"title": "Credential URL", "url": "https://user:pass@example.test/a"},
        ]})
    }]
    report = build_report(assessment, [], [], events)
    assert r"Bad \](https://evil.test) title" in report
    assert "https://good.test/path_%28x%29" in report
    assert "[Unsafe scheme](javascript:" not in report
    assert "[Credential URL](https://user:pass@" not in report


def test_report_flags_missing_terminal_event_without_inventing_outcome():
    assessment = {"name": "Missing event", "status": "complete", "id": "missing-event",
                  "objective": "Check lifecycle integrity", "scope_text": "127.0.0.1"}
    report = build_report(assessment, [], [], [])
    assert "## Lifecycle consistency" in report
    assert "**WARNING:** Stored assessment status does not match the latest terminal lifecycle event." in report
    assert "does not repair or infer a different outcome" in report


def test_report_flags_terminal_event_that_disagrees_with_status():
    assessment = {"name": "Mismatched event", "status": "cancelled", "id": "mismatch",
                  "objective": "Check lifecycle integrity", "scope_text": "127.0.0.1"}
    events = [
        {"id": 1, "at": "2026-01-01T00:00:00+00:00", "kind": "warning",
         "title": "Execution halted", "detail": "Worker failed."},
    ]
    report = build_report(assessment, [], [], events)
    assert "Lifecycle consistency" in report
    assert "Activity record" in report
    assert "Execution halted" in report


def test_report_accepts_latest_matching_terminal_event_and_preserves_event_order():
    assessment = {"name": "Ordered history", "status": "complete", "id": "ordered",
                  "objective": "Check event ordering", "scope_text": "127.0.0.1"}
    events = [
        {"id": 1, "at": "2026-01-01T00:00:00+00:00", "kind": "system",
         "title": "Execution queued", "detail": "Accepted."},
        {"id": 2, "at": "2026-01-01T00:00:01+00:00", "kind": "tool",
         "title": "Discovery complete", "detail": "One host."},
        {"id": 3, "at": "2026-01-01T00:00:02+00:00", "kind": "system",
         "title": "Assessment completed", "detail": "Finished."},
    ]
    report = build_report(assessment, [], [], events)
    assert "Lifecycle consistency" not in report
    activity = report.split("## Activity record", 1)[1]
    assert activity.index("Execution queued") < activity.index("Discovery complete")
    assert activity.index("Discovery complete") < activity.index("Assessment completed")



def test_report_escapes_markdown_injection_in_untrusted_metadata():
    assessment = {
        "name": "# forged heading",
        "status": "complete",
        "id": "markdown-injection",
        "objective": "# injected section\n<script>alert(1)</script>",
        "scope_text": "127.0.0.1",
    }
    events = [{
        "kind": "system",
        "title": "### forged event",
        "at": "2026-12-26T00:00:00Z",
        "detail": "[click](javascript:alert(1))",
    }]
    report = build_report(assessment, [], [], events)

    assert r"\# forged heading" in report
    assert r"\# injected section" in report
    assert r"\<script\>" in report
    assert r"\#\#\# forged event" in report
    assert r"\[click\]" in report
    assert "[click](javascript:" not in report


def test_report_fences_evidence_that_contains_markdown_code_closers():
    assessment = {
        "name": "Fence test",
        "status": "complete",
        "id": "fence-test",
        "objective": "Check code fence integrity",
        "scope_text": "127.0.0.1\n```\n# forged scope heading",
    }
    finding = {
        "id": "fence-1",
        "title": "Fence breakout",
        "severity": "high",
        "host": "127.0.0.1",
        "service": "TCP/80",
        "confidence": "high",
        "status": "needs_validation",
        "evidence": "Observed\n```\n# forged evidence heading\n<script>alert(1)</script>",
        "remediation": "Review safely.",
    }
    report = build_report(assessment, [], [finding], [])

    assert "````text" in report
    assert "# forged scope heading" in report
    assert "# forged evidence heading" in report
    assert "Observed\n```\n# forged evidence heading" in report



def test_report_escapes_finding_and_scanner_metadata():
    assessment = {
        "name": "Metadata test",
        "status": "complete",
        "id": "id-with-*markup*",
        "objective": "Review untrusted scanner metadata",
        "scope_text": "127.0.0.1",
    }
    hosts = [{
        "address": "127.0.0.1",
        "state": "up",
        "ports_json": json.dumps([{
            "port": 80,
            "service": "[click](javascript:alert(1))",
            "product": "# forged product",
            "version": "1.0",
        }]),
    }]
    finding = {
        "id": "finding-*1*",
        "title": "[forged](javascript:alert(1))",
        "severity": "high",
        "host": "127.0.0.1",
        "service": "TCP/80",
        "confidence": "high",
        "status": "needs_validation",
        "evidence": "Evidence",
        "remediation": "Do *not* execute [this](javascript:alert(1)).",
    }
    report = build_report(assessment, hosts, [finding], [])

    assert r"id-with-\*markup\*" in report
    assert r"\[click\]" in report
    assert r"\# forged product" in report
    assert r"\[forged\]" in report
    assert r"Do \*not\* execute \[this\]" in report
    # The payload text may remain visible, but escaped link labels must not form links.
    assert r"\[click\](javascript:alert(1))" in report
    assert r"\[forged\](javascript:alert(1))" in report
    assert "[click](javascript:" not in report
    assert "[forged](javascript:" not in report
    assert "[this](javascript:" not in report


def test_reference_link_rejects_ambiguous_and_control_character_urls():
    assessment = {
        "name": "URL validation",
        "status": "complete",
        "id": "url-test",
        "objective": "Review URL handling",
        "scope_text": "127.0.0.1",
    }
    events = [{
        "kind": "research",
        "title": "Research",
        "at": "2026-12-26T00:00:00Z",
        "detail": json.dumps({"references": [
            {"title": "Bad port", "url": "https://example.test:99999/path"},
            {"title": "Newline URL", "url": "https://example.test/path\\n[click](javascript:alert(1))"},
            {"title": "Angle URL", "url": "https://example.test/<script>"},
            {"title": "Valid URL", "url": "https://example.test/a_(b)"},
        ]}),
    }]
    report = build_report(assessment, [], [], events)

    assert "[Bad port](" not in report
    assert "[Newline URL](" not in report
    assert "[Angle URL](" not in report
    assert "https://example.test/a_%28b%29" in report
