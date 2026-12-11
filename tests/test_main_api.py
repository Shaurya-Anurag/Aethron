import json

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import connect
from app.main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "api-tests.db"))
    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")
    monkeypatch.setattr(settings, "tavily_api_key", "")
    with TestClient(app) as test_client:
        yield test_client


def create_assessment(client, scope="127.0.0.1", mode="live"):
    response = client.post("/api/assessments", json={
        "name": "API boundary test",
        "objective": "Verify API boundary behavior",
        "scope_text": scope,
        "mode": mode,
    })
    assert response.status_code == 200
    return response.json()["id"]


def add_observation(aid, host="127.0.0.1", port=80, service="http"):
    with connect() as db:
        db.execute(
            """INSERT INTO service_observations
               (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("obs-api-1", aid, host, port, "tcp", "open", service,
             "ExampleServer", "1.0", "", "2026-12-12T00:00:00+00:00"),
        )


def finding_payload(**overrides):
    payload = {
        "title": "HTTP service observed",
        "severity": "informational",
        "host": "127.0.0.1",
        "service": "TCP/80",
        "evidence": "An HTTP service was observed on this port.",
        "confidence": "high",
        "remediation": "Review whether this service should remain exposed.",
    }
    payload.update(overrides)
    return payload


def test_health_and_empty_assessment_list(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {
        "status": "ok", "service": "AETHRON", "version": app.version
    }
    assert client.get("/api/assessments").json() == []


def test_create_assessment_persists_and_emits_creation_event(client):
    response = client.post("/api/assessments", json={
        "name": "  Scoped test  ",
        "objective": "  Verify scope handling  ",
        "scope_text": "127.0.0.1",
        "mode": "demo",
    })
    assert response.status_code == 200
    aid = response.json()["id"]
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["assessment"]["name"] == "Scoped test"
    assert detail["assessment"]["status"] == "ready"
    assert detail["assessment"]["mode"] == "demo"
    assert detail["events"][0]["title"] == "Assessment created"
    assert client.get("/api/assessments").json()[0]["id"] == aid


@pytest.mark.parametrize("scope", ["", "not a valid target!"])
def test_create_assessment_rejects_empty_or_invalid_scope(client, scope):
    response = client.post("/api/assessments", json={
        "name": "Invalid scope",
        "objective": "Verify invalid scope rejection",
        "scope_text": scope,
        "mode": "live",
    })
    assert response.status_code == 422


def test_create_assessment_rejects_invalid_payload(client):
    response = client.post("/api/assessments", json={
        "name": "x", "objective": "short", "scope_text": "127.0.0.1",
        "mode": "live",
    })
    assert response.status_code == 422


def test_home_renders_without_assessments_and_with_selected_assessment(client):
    empty = client.get("/")
    assert empty.status_code == 200
    assert "AETHRON" in empty.text

    aid = create_assessment(client)
    page = client.get(f"/?assessment={aid}")
    assert page.status_code == 200
    assert "API boundary test" in page.text


def test_run_assessment_success_and_conflict_states(client, monkeypatch):
    aid = create_assessment(client)
    calls = []
    monkeypatch.setattr("app.main.start_assessment", lambda assessment: calls.append(assessment["id"]))
    response = client.post(f"/api/assessments/{aid}/run")
    assert response.status_code == 202
    assert response.json() == {"status": "running", "id": aid}
    assert calls == [aid]
    assert client.post(f"/api/assessments/{aid}/run").status_code == 409

    with connect() as db:
        db.execute("UPDATE assessments SET status='complete' WHERE id=?", (aid,))
    assert client.post(f"/api/assessments/{aid}/run").status_code == 409


def test_run_assessment_missing_and_queue_rejection(client, monkeypatch):
    assert client.post("/api/assessments/missing/run").status_code == 404
    aid = create_assessment(client)

    def reject(_assessment):
        raise RuntimeError("worker registry unavailable")

    monkeypatch.setattr("app.main.start_assessment", reject)
    response = client.post(f"/api/assessments/{aid}/run")
    assert response.status_code == 409
    assert response.json()["detail"] == "worker registry unavailable"
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["assessment"]["status"] == "needs_attention"
    assert any(event["title"] == "Execution queue rejected" for event in detail["events"])


def test_cancel_assessment_requires_active_cancellable_run(client, monkeypatch):
    assert client.post("/api/assessments/missing/cancel").status_code == 404
    aid = create_assessment(client)
    assert client.post(f"/api/assessments/{aid}/cancel").status_code == 409

    with connect() as db:
        db.execute("UPDATE assessments SET status='running' WHERE id=?", (aid,))
    monkeypatch.setattr("app.main.cancel_assessment", lambda _aid: False)
    assert client.post(f"/api/assessments/{aid}/cancel").status_code == 409

    monkeypatch.setattr("app.main.cancel_assessment", lambda _aid: True)
    response = client.post(f"/api/assessments/{aid}/cancel")
    assert response.status_code == 200
    assert response.json() == {"status": "cancellation_requested", "id": aid}


def test_assessment_read_endpoints_and_report(client):
    aid = create_assessment(client)
    add_observation(aid)
    with connect() as db:
        db.execute(
            "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
            (aid, "127.0.0.1", "up", json.dumps([{"port": 80, "service": "http"}])),
        )
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, "2026-12-12T00:00:00+00:00", "system", "Test event", "Details"),
        )

    assert client.get(f"/api/assessments/{aid}").status_code == 200
    events = client.get(f"/api/assessments/{aid}/events")
    assert events.status_code == 200
    assert [event["title"] for event in events.json()] == ["Assessment created", "Test event"]
    assert client.get(f"/api/assessments/{aid}/events?after=1").json()[0]["title"] == "Test event"
    observations = client.get(f"/api/assessments/{aid}/observations").json()
    assert observations[0]["id"] == "obs-api-1"
    hosts = client.get(f"/api/assessments/{aid}/hosts").json()
    assert hosts[0]["ports"] == [{"port": 80, "service": "http"}]
    report = client.get(f"/api/assessments/{aid}/report")
    assert report.status_code == 200
    assert "Immutable service evidence" in report.text


@pytest.mark.parametrize("suffix", [
    "", "/events", "/observations", "/hosts", "/report"
])
def test_assessment_read_endpoints_return_404_for_unknown_assessment(client, suffix):
    response = client.get(f"/api/assessments/missing{suffix}")
    assert response.status_code == 404


def test_add_finding_requires_assessment_scope_and_matching_observation(client):
    assert client.post("/api/assessments/missing/findings", json=finding_payload()).status_code == 404
    aid = create_assessment(client)
    outside = client.post(
        f"/api/assessments/{aid}/findings",
        json=finding_payload(host="192.0.2.10"),
    )
    assert outside.status_code == 422
    no_evidence = client.post(
        f"/api/assessments/{aid}/findings", json=finding_payload()
    )
    assert no_evidence.status_code == 422
    add_observation(aid)
    created = client.post(
        f"/api/assessments/{aid}/findings", json=finding_payload()
    )
    assert created.status_code == 200
    result = created.json()
    assert result["status"] == "needs_validation"
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["findings"][0]["observation_id"] == "obs-api-1"


def test_add_finding_duplicate_returns_existing_identity(client):
    aid = create_assessment(client)
    add_observation(aid)
    first = client.post(f"/api/assessments/{aid}/findings", json=finding_payload())
    duplicate = client.post(f"/api/assessments/{aid}/findings", json=finding_payload(
        title="  HTTP service observed  "
    ))
    assert first.status_code == 200
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"]["existing_finding_id"] == first.json()["id"]
    assert duplicate.json()["detail"]["existing_status"] == "needs_validation"


def test_finding_decision_is_scoped_one_way_and_audited(client):
    aid = create_assessment(client)
    add_observation(aid)
    created = client.post(f"/api/assessments/{aid}/findings", json=finding_payload())
    fid = created.json()["id"]

    assert client.post(
        f"/api/assessments/{aid}/findings/{fid}/decision",
        json={"decision": "validated", "note": "This accurately records an observed service."},
    ).status_code == 200
    assert client.post(
        f"/api/assessments/{aid}/findings/{fid}/decision",
        json={"decision": "rejected", "note": "A second decision must not be allowed."},
    ).status_code == 409
    assert client.post(
        f"/api/assessments/other/findings/{fid}/decision",
        json={"decision": "validated", "note": "This is the wrong assessment scope."},
    ).status_code == 404
    detail = client.get(f"/api/assessments/{aid}").json()
    assert detail["findings"][0]["status"] == "validated"
    audit = [event for event in detail["events"] if event["title"] == "Finding validated"]
    assert len(audit) == 1
    assert "accurately records an observed service" in audit[0]["detail"]


def test_finding_decision_rejects_invalid_payload_and_missing_finding(client):
    aid = create_assessment(client)
    missing = client.post(
        f"/api/assessments/{aid}/findings/not-found/decision",
        json={"decision": "validated", "note": "A sufficiently long reviewer note."},
    )
    assert missing.status_code == 404
    invalid = client.post(
        f"/api/assessments/{aid}/findings/not-found/decision",
        json={"decision": "pending", "note": "short"},
    )
    assert invalid.status_code == 422


def test_finding_unique_index_race_falls_back_to_existing_finding(client, monkeypatch):
    import app.main as main

    aid = create_assessment(client)
    add_observation(aid)
    first = client.post(f"/api/assessments/{aid}/findings", json=finding_payload())
    assert first.status_code == 200

    original_one = main.one
    force_initial_miss = True

    def simulate_preinsert_race(query, params=()):
        nonlocal force_initial_miss
        if "SELECT id,status FROM findings" in query and force_initial_miss:
            force_initial_miss = False
            return None
        return original_one(query, params)

    monkeypatch.setattr(main, "one", simulate_preinsert_race)
    response = client.post(f"/api/assessments/{aid}/findings", json=finding_payload())

    assert response.status_code == 409
    assert response.json()["detail"]["existing_finding_id"] == first.json()["id"]
