from app.main import templates


def test_dashboard_template_escapes_untrusted_assessment_and_activity_data():
    hostile = '<img src=x onerror=alert(1)>'
    template = templates.env.get_template("index.html")
    rendered = template.render(
        assessments=[],
        active={
            "id": 'assessment-"><script>alert(1)</script>',
            "name": hostile,
            "objective": hostile,
            "status": "complete",
            "mode": "demo",
        },
        hosts=[],
        findings=[{
            "severity": "high",
            "title": hostile,
            "host": "127.0.0.1",
            "service": "TCP/80",
            "status": "needs_validation",
        }],
        events=[{
            "id": 1,
            "kind": "system",
            "title": hostile,
            "detail": hostile,
            "at": "2026-12-26T00:00:00+00:00",
        }],
        bifrost=False,
        tavily=False,
    )

    assert hostile not in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "window.AETHRON_ACTIVE=" in rendered


def test_dashboard_template_environment_keeps_autoescaping_enabled():
    assert templates.env.autoescape is True
