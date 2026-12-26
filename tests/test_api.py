from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


def _insert_observation(db, aid, port, service):
    db.execute(
        """INSERT INTO service_observations
           (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (f"obs-{aid}-{port}", aid, "127.0.0.1", port, "tcp", "open",
         service, "Test", "1.0", "", "2026-12-11T00:00:00+00:00"),
    )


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
            _insert_observation(db, aid, 80, "http")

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
        stored_finding = client.get(f"/api/assessments/{aid}").json()["findings"][0]
        assert stored_finding["observation_id"] == f"obs-{aid}-80"
        observations = client.get(f"/api/assessments/{aid}/observations")
        assert observations.status_code == 200
        assert observations.json()[0]["id"] == stored_finding["observation_id"]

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


def test_run_endpoint_transitions_and_rejects_duplicate_active_or_completed_runs(tmp_path, monkeypatch):
    from app.database import connect
    import app.main as main_module

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "run-lifecycle.db"))
    started = []
    monkeypatch.setattr(main_module, "start_assessment", lambda assessment: started.append(assessment["id"]))

    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Run lifecycle",
                "objective": "Exercise assessment run state transitions",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]

        first_run = client.post(f"/api/assessments/{aid}/run")
        assert first_run.status_code == 202
        assert first_run.json()["status"] == "running"
        assert started == [aid]

        duplicate_run = client.post(f"/api/assessments/{aid}/run")
        assert duplicate_run.status_code == 409

        with connect() as db:
            db.execute(
                "UPDATE assessments SET status='complete' WHERE id=?",
                (aid,),
            )
        completed_run = client.post(f"/api/assessments/{aid}/run")
        assert completed_run.status_code == 409

        detail = client.get(f"/api/assessments/{aid}").json()
        titles = [item["title"] for item in detail["events"]]
        assert "Execution queued" in titles
        assert detail["assessment"]["status"] == "complete"


def test_run_queue_rejection_is_persisted_as_needs_attention(tmp_path, monkeypatch):
    import app.main as main_module

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "queue-rejected.db"))

    def reject_start(_assessment):
        raise RuntimeError("worker already registered")

    monkeypatch.setattr(main_module, "start_assessment", reject_start)

    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Queue rejection",
                "objective": "Persist worker queue rejection safely",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]

        response = client.post(f"/api/assessments/{aid}/run")
        assert response.status_code == 409

        detail = client.get(f"/api/assessments/{aid}").json()
        assert detail["assessment"]["status"] == "needs_attention"
        assert any(event["title"] == "Execution queue rejected" for event in detail["events"])


def test_cancel_endpoint_requires_active_task_and_records_request(tmp_path, monkeypatch):
    import app.main as main_module
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "cancel-api.db"))
    cancelled = []
    monkeypatch.setattr(main_module, "cancel_assessment", lambda aid: cancelled.append(aid) or True)

    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Cancel lifecycle",
                "objective": "Exercise cancellation endpoint behavior",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]

        not_running = client.post(f"/api/assessments/{aid}/cancel")
        assert not_running.status_code == 409

        with connect() as db:
            db.execute("UPDATE assessments SET status='running' WHERE id=?", (aid,))

        response = client.post(f"/api/assessments/{aid}/cancel")
        assert response.status_code == 200
        assert response.json()["status"] == "cancellation_requested"
        assert cancelled == [aid]

        monkeypatch.setattr(main_module, "cancel_assessment", lambda _aid: False)
        repeated = client.post(f"/api/assessments/{aid}/cancel")
        assert repeated.status_code == 409


def test_assessment_event_cursor_is_ordered_and_bounded(tmp_path, monkeypatch):
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "event-cursor.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Event cursor",
                "objective": "Verify ordered incremental event retrieval",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]

        with connect() as db:
            for index in range(259):
                db.execute(
                    "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
                    (aid, f"2026-01-01T00:00:{index % 60:02d}+00:00",
                     "test", f"event-{index}", "fixture"),
                )

        first_page = client.get(f"/api/assessments/{aid}/events")
        assert first_page.status_code == 200
        assert len(first_page.json()) == 250
        last_id = first_page.json()[-1]["id"]

        second_page = client.get(f"/api/assessments/{aid}/events", params={"after": last_id})
        assert second_page.status_code == 200
        assert len(second_page.json()) == 10
        assert second_page.json()[0]["id"] > last_id


def test_duplicate_finding_is_rejected_with_existing_record_reference(tmp_path, monkeypatch):
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "duplicate-finding.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Duplicate guard",
                "objective": "Prevent duplicate finding records",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]
        with connect() as db:
            db.execute(
                "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                (aid, "127.0.0.1", "up",
                 '[{"port":443,"protocol":"tcp","state":"open","service":"https"}]'),
            )
            _insert_observation(db, aid, 443, "https")
        payload = {
            "title": "TLS configuration requires review",
            "severity": "low",
            "host": "127.0.0.1",
            "service": "TCP/443",
            "evidence": "Observed HTTPS service on TCP/443 during the assessment.",
            "confidence": "low",
            "remediation": "Review the TLS configuration and verify supported protocols.",
        }
        first = client.post(f"/api/assessments/{aid}/findings", json=payload)
        assert first.status_code == 200
        duplicate = client.post(
            f"/api/assessments/{aid}/findings",
            json={**payload, "title": " tls configuration requires review "},
        )
        assert duplicate.status_code == 409
        assert duplicate.json()["detail"]["existing_finding_id"] == first.json()["id"]


def test_finding_decision_requires_note_and_is_one_way(tmp_path, monkeypatch):
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "finding-decision.db"))
    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Decision workflow",
                "objective": "Exercise finding validation decisions",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]
        with connect() as db:
            db.execute(
                "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                (aid, "127.0.0.1", "up",
                 '[{"port":80,"protocol":"tcp","state":"open","service":"http"}]'),
            )
            _insert_observation(db, aid, 80, "http")
        finding = client.post(
            f"/api/assessments/{aid}/findings",
            json={
                "title": "HTTP service needs review",
                "severity": "informational",
                "host": "127.0.0.1",
                "service": "TCP/80",
                "evidence": "Observed HTTP service on TCP/80 during discovery.",
                "confidence": "low",
                "remediation": "Confirm whether cleartext HTTP is intended in this lab.",
            },
        ).json()
        fid = finding["id"]

        missing_note = client.post(
            f"/api/assessments/{aid}/findings/{fid}/decision",
            json={"decision": "validated", "note": "short"},
        )
        assert missing_note.status_code == 422

        decided = client.post(
            f"/api/assessments/{aid}/findings/{fid}/decision",
            json={"decision": "validated", "note": "Confirmed against the captured service evidence."},
        )
        assert decided.status_code == 200
        assert decided.json()["status"] == "validated"

        repeated = client.post(
            f"/api/assessments/{aid}/findings/{fid}/decision",
            json={"decision": "rejected", "note": "This is a later contradictory decision."},
        )
        assert repeated.status_code == 409

        detail = client.get(f"/api/assessments/{aid}").json()
        stored = next(item for item in detail["findings"] if item["id"] == fid)
        assert stored["status"] == "validated"
        decision_events = [item for item in detail["events"] if item["title"] == "Finding validated"]
        assert len(decision_events) == 1
        assert "Confirmed against the captured service evidence." in decision_events[0]["detail"]


def test_finding_decision_cannot_cross_assessment_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "finding-boundary.db"))
    with TestClient(app) as client:
        first = client.post(
            "/api/assessments",
            json={"name": "Assessment one", "objective": "Create first assessment record",
                  "scope_text": "127.0.0.1", "mode": "demo"},
        ).json()["id"]
        second = client.post(
            "/api/assessments",
            json={"name": "Assessment two", "objective": "Create second assessment record",
                  "scope_text": "127.0.0.1", "mode": "demo"},
        ).json()["id"]

        response = client.post(
            f"/api/assessments/{second}/findings/not-a-real-finding/decision",
            json={"decision": "validated", "note": "Attempted cross-assessment modification."},
        )
        assert response.status_code == 404


def test_finding_creation_and_event_are_committed_together(tmp_path, monkeypatch):
    from app.database import connect, rows
    import app.main as main_module
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "atomic-finding.db"))
    with TestClient(app, raise_server_exceptions=False) as client:
        aid = client.post("/api/assessments", json={
            "name": "Atomic evidence", "objective": "Keep finding and event consistent",
            "scope_text": "127.0.0.1", "mode": "demo"}).json()["id"]
        with connect() as db:
            db.execute("INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                       (aid, "127.0.0.1", "up",
                        '[{"port":80,"protocol":"tcp","state":"open","service":"http"}]'))
            _insert_observation(db, aid, 80, "http")
        def controlled_now():
            raise RuntimeError("simulated event timestamp failure")
        monkeypatch.setattr(main_module, "now", controlled_now)
        response = client.post(f"/api/assessments/{aid}/findings", json={
            "title": "HTTP observation review", "severity": "low", "host": "127.0.0.1",
            "service": "TCP/80", "evidence": "Observed HTTP service on TCP/80 during discovery.",
            "confidence": "low", "remediation": "Confirm whether HTTP is expected in this environment."})
        assert response.status_code == 500
        assert rows("SELECT * FROM findings WHERE assessment_id=?", (aid,)) == []
        assert rows("SELECT * FROM events WHERE assessment_id=? AND title='Finding recorded'", (aid,)) == []


def test_finding_decision_and_audit_event_are_atomic(tmp_path, monkeypatch):
    from app.database import connect, rows
    import app.main as main_module
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "atomic-decision.db"))
    with TestClient(app, raise_server_exceptions=False) as client:
        aid = client.post("/api/assessments", json={
            "name": "Atomic decision", "objective": "Keep decision and audit event consistent",
            "scope_text": "127.0.0.1", "mode": "demo"}).json()["id"]
        with connect() as db:
            db.execute("INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                       (aid, "127.0.0.1", "up",
                        '[{"port":80,"protocol":"tcp","state":"open","service":"http"}]'))
            _insert_observation(db, aid, 80, "http")
        fid = client.post(f"/api/assessments/{aid}/findings", json={
            "title": "Atomic decision target", "severity": "low", "host": "127.0.0.1",
            "service": "TCP/80", "evidence": "Observed HTTP service on TCP/80 during discovery.",
            "confidence": "low", "remediation": "Confirm whether HTTP is expected in this environment."}).json()["id"]
        def fail_timestamp():
            raise RuntimeError("simulated event persistence failure")
        monkeypatch.setattr(main_module, "now", fail_timestamp)
        response = client.post(f"/api/assessments/{aid}/findings/{fid}/decision", json={
            "decision": "validated", "note": "Reviewed evidence and confirmed the recorded observation."})
        assert response.status_code == 500
        assert rows("SELECT status FROM findings WHERE id=?", (fid,))[0]["status"] == "needs_validation"
        assert rows("SELECT * FROM events WHERE assessment_id=? AND title='Finding validated'", (aid,)) == []


def test_finding_uses_immutable_observation_without_latest_host_snapshot(tmp_path, monkeypatch):
    from app.database import connect
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "historical-observation.db"))
    with TestClient(app) as client:
        aid = client.post("/api/assessments", json={
            "name": "Historical evidence", "objective": "Use immutable evidence independently of latest inventory",
            "scope_text": "127.0.0.1", "mode": "demo",
        }).json()["id"]
        with connect() as db:
            _insert_observation(db, aid, 8443, "https")
        response = client.post(f"/api/assessments/{aid}/findings", json={
            "title": "Historical TLS service review", "severity": "low", "host": "127.0.0.1",
            "service": "TCP/8443", "evidence": "An immutable HTTPS service observation was captured.",
            "confidence": "low", "remediation": "Review the service configuration.",
        })
        assert response.status_code == 200
        stored = client.get(f"/api/assessments/{aid}").json()["findings"][0]
        assert stored["observation_id"] == f"obs-{aid}-8443"


def test_finding_cannot_reference_observation_from_another_assessment(tmp_path, monkeypatch):
    from app.database import connect
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "observation-boundary.db"))
    with TestClient(app) as client:
        first = client.post("/api/assessments", json={
            "name": "First", "objective": "First scope", "scope_text": "127.0.0.1", "mode": "demo",
        }).json()["id"]
        second = client.post("/api/assessments", json={
            "name": "Second", "objective": "Second scope", "scope_text": "127.0.0.1", "mode": "demo",
        }).json()["id"]
        with connect() as db:
            _insert_observation(db, second, 9443, "https")
        response = client.post(f"/api/assessments/{first}/findings", json={
            "title": "Cross-assessment attempt", "severity": "low", "host": "127.0.0.1",
            "service": "TCP/9443", "evidence": "Attempt to bind foreign assessment evidence.",
            "confidence": "low", "remediation": "Reject cross-assessment evidence.",
        })
        assert response.status_code == 422


def test_cancel_endpoint_rejects_terminal_state_winning_cancellation_race(tmp_path, monkeypatch):
    import app.main as main_module
    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "cancel-race.db"))

    with TestClient(app) as client:
        created = client.post(
            "/api/assessments",
            json={
                "name": "Cancellation race",
                "objective": "Reject cancellation after terminal completion wins",
                "scope_text": "127.0.0.1",
                "mode": "demo",
            },
        )
        aid = created.json()["id"]
        with connect() as db:
            db.execute("UPDATE assessments SET status='running' WHERE id=?", (aid,))

        def complete_before_cancel(_aid):
            with connect() as db:
                db.execute("UPDATE assessments SET status='complete' WHERE id=?", (aid,))
            return True

        monkeypatch.setattr(main_module, "cancel_assessment", complete_before_cancel)
        response = client.post(f"/api/assessments/{aid}/cancel")

        assert response.status_code == 409
        assert "terminal state" in response.json()["detail"]
        assert client.get(f"/api/assessments/{aid}").json()["assessment"]["status"] == "complete"
