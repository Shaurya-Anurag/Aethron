import asyncio

from app.config import settings
from app.database import connect, init_db, rows
from app.execution import _run_worker


def test_demo_execution_never_observes_out_of_scope_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "demo-scope.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()

    assessment = {
        "id": "demo-scope-1",
        "name": "Single host demo",
        "objective": "Inventory only the authorized host",
        "scope_text": "192.168.56.10",
        "mode": "demo",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (
                assessment["id"], assessment["name"], assessment["objective"],
                assessment["scope_text"], "running", "demo",
                "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00",
            ),
        )

    asyncio.run(_run_worker(assessment))

    observed = rows(
        "SELECT address FROM hosts WHERE assessment_id=? ORDER BY address",
        (assessment["id"],),
    )
    assert [host["address"] for host in observed] == ["192.168.56.10"]

    service_observations = rows(
        "SELECT * FROM service_observations WHERE assessment_id=? ORDER BY port",
        (assessment["id"],),
    )
    assert [item["port"] for item in service_observations] == [22, 8080]
    assert all(item["host"] == "192.168.56.10" for item in service_observations)

    event_titles = [
        event["title"]
        for event in rows(
            "SELECT title FROM events WHERE assessment_id=? ORDER BY id",
            (assessment["id"],),
        )
    ]
    assert not any("192.168.56.11" in title for title in event_titles)



def test_worker_cancellation_persists_cancelled_state(tmp_path, monkeypatch):
    import pytest

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "cancel.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()

    assessment = {
        "id": "cancel-worker-1",
        "name": "Cancellation test",
        "objective": "Verify cancellation state handling",
        "scope_text": "127.0.0.1",
        "mode": "live",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (
                assessment["id"], assessment["name"], assessment["objective"],
                assessment["scope_text"], "running", "live",
                "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00",
            ),
        )

    async def blocked_assessment(*args, **kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr("app.execution.run_assessment", blocked_assessment)

    async def scenario():
        task = asyncio.create_task(_run_worker(assessment))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())

    status = rows("SELECT status FROM assessments WHERE id=?", (assessment["id"],))[0]["status"]
    assert status == "cancelled"
    titles = [row["title"] for row in rows(
        "SELECT title FROM events WHERE assessment_id=?", (assessment["id"],)
    )]
    assert "Assessment cancelled" in titles


def test_recovery_marks_interrupted_runs_needs_attention(tmp_path, monkeypatch):
    from app.execution import recover_interrupted_assessments

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "recovery.db"))
    init_db()
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            ("interrupted-1", "Interrupted", "Test recovery", "127.0.0.1",
             "running", "live", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            ("complete-1", "Complete", "Preserve completion", "127.0.0.1",
             "complete", "live", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    assert recover_interrupted_assessments() == 1
    statuses = {
        row["id"]: row["status"]
        for row in rows("SELECT id,status FROM assessments")
    }
    assert statuses == {"interrupted-1": "needs_attention", "complete-1": "complete"}



def test_service_observations_are_immutable(tmp_path, monkeypatch):
    import sqlite3
    import pytest

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "immutable-observations.db"))
    init_db()
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            ("immutable-1", "Immutable", "Test evidence immutability", "127.0.0.1",
             "complete", "demo", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )
        db.execute(
            """INSERT INTO service_observations
               (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("obs-1", "immutable-1", "127.0.0.1", 80, "tcp", "open", "http",
             "Test", "1.0", "", "2026-01-01T00:00:00+00:00"),
        )

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with connect() as db:
            db.execute("UPDATE service_observations SET version='2.0' WHERE id='obs-1'")

    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with connect() as db:
            db.execute("DELETE FROM service_observations WHERE id='obs-1'")

    stored = rows("SELECT version FROM service_observations WHERE id='obs-1'")
    assert stored == [{"version": "1.0"}]


def test_repeated_host_inventory_updates_snapshot_but_preserves_observation_history(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "repeated-observations.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "repeat-scan-1", "name": "Repeated scan", "objective": "Preserve scan history",
        "scope_text": "127.0.0.1", "mode": "live",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"], assessment["scope_text"],
             "running", "live", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    async def repeated_inventory(run_assessment, assessment_arg, emit):
        save_host = assessment_arg["save_host"]
        await save_host({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http",
             "product": "ExampleServer", "version": "1.0", "extra": ""},
        ]})
        await save_host({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https",
             "product": "ExampleTLS", "version": "2.0", "extra": ""},
        ]})

    monkeypatch.setattr("app.execution.run_assessment", repeated_inventory)
    asyncio.run(_run_worker(assessment))

    hosts = rows("SELECT * FROM hosts WHERE assessment_id=?", (assessment["id"],))
    assert len(hosts) == 1
    assert '"port": 443' in hosts[0]["ports_json"]
    observations = rows(
        "SELECT port,service,version FROM service_observations WHERE assessment_id=? ORDER BY rowid",
        (assessment["id"],),
    )
    assert observations == [
        {"port": 80, "service": "http", "version": "1.0"},
        {"port": 443, "service": "https", "version": "2.0"},
    ]