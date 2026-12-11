from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


def test_health_and_assessment_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "test.db"))

    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        created = client.post(
            "/api/assessments",
            json={
                "name": "Local test lab",
                "objective": "Inventory the explicitly scoped test host",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        assert created.status_code == 200
        assessment_id = created.json()["id"]

        detail = client.get(f"/api/assessments/{assessment_id}")
        assert detail.status_code == 200
        assert detail.json()["assessment"]["status"] == "ready"

        events = client.get(f"/api/assessments/{assessment_id}/events")
        assert events.status_code == 200
        assert any(item["title"] == "Assessment created" for item in events.json())

        report = client.get(f"/api/assessments/{assessment_id}/report")
        assert report.status_code == 200
        assert "Local test lab" in report.text


def test_assessment_creation_rejects_invalid_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "invalid.db"))

    with TestClient(app) as client:
        response = client.post(
            "/api/assessments",
            json={
                "name": "Bad scope",
                "objective": "This should not be accepted",
                "scope_text": "not a valid target!",
                "mode": "demo",
            },
        )
        assert response.status_code == 422


def test_finding_requires_observed_host_and_service(tmp_path, monkeypatch):
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "finding-validation.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Finding validation",
                "objective": "Validate finding provenance against observations",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        assert created.status_code == 200
        aid = created.json()["id"]
        with connect() as db:
            db.execute(
                "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                (aid, "127.0.0.1", "up",
                 '[{"port":80,"protocol":"tcp","state":"open","service":"http","product":"Test","version":"1.0"}]'),
            )

        payload = {
            "title": "Potential insecure HTTP configuration",
            "severity": "medium",
            "host": "127.0.0.1",
            "service": "TCP/80",
            "evidence": "Observed TCP/80 reporting HTTP service during discovery.",
            "confidence": "medium",
            "remediation": "Review the service configuration and verify transport requirements.",
        }
        accepted = client.post(f"/api/assessments/{aid}/findings", json=payload)
        assert accepted.status_code == 200
        assert accepted.json()["status"] == "needs_validation"

        bad_host = {**payload, "host": "127.0.0.2"}
        rejected_host = client.post(f"/api/assessments/{aid}/findings", json=bad_host)
        assert rejected_host.status_code == 422

        bad_service = {**payload, "service": "ssh"}
        rejected_service = client.post(f"/api/assessments/{aid}/findings", json=bad_service)
        assert rejected_service.status_code == 422


def test_finding_rejects_invalid_confidence_and_oversized_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "finding-schema.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Finding schema",
                "objective": "Validate finding schema constraints",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]
        payload = {
            "title": "Potential issue",
            "severity": "high",
            "host": "127.0.0.1",
            "service": "TCP/80",
            "evidence": "Evidence sufficiently long.",
            "confidence": "certain",
            "remediation": "Review and validate this configuration.",
        }
        response = client.post(f"/api/assessments/{aid}/findings", json=payload)
        assert response.status_code == 422


def test_finding_rejects_observed_host_outside_declared_scope(tmp_path, monkeypatch):
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "finding-scope.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Finding scope",
                "objective": "Reject observations outside declared scope",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]
        with connect() as db:
            db.execute(
                "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                (aid, "127.0.0.2", "up",
                 '[{"port":22,"protocol":"tcp","state":"open","service":"ssh","product":"OpenSSH","version":"9.0"}]'),
            )
        response = client.post(
            f"/api/assessments/{aid}/findings",
            json={
                "title": "Out-of-scope observation",
                "severity": "low",
                "host": "127.0.0.2",
                "service": "TCP/22",
                "evidence": "An observed service record is present in the database.",
                "confidence": "low",
                "remediation": "Validate scope before accepting this record.",
            },
        )
        assert response.status_code == 422
        assert "outside" in response.json()["detail"]
