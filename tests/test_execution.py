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
