import asyncio

import pytest

from app.config import settings
from app.database import connect, init_db, rows
from app.execution import (
    _run_worker,
    cancel_assessment,
    recover_interrupted_assessments,
    start_assessment,
)


def _insert_assessment(aid, mode="live"):
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (
                aid, "Lifecycle test", "Exercise worker lifecycle", "127.0.0.1",
                "running", mode, "2026-01-01T00:00:00+00:00",
                "2026-01-01T00:00:00+00:00",
            ),
        )


def test_worker_failure_persists_needs_attention_and_warning_event(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "worker-failure.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    _insert_assessment("worker-failure-1")

    async def fail_assessment(*args, **kwargs):
        raise RuntimeError("controlled worker failure")

    monkeypatch.setattr("app.execution.run_assessment", fail_assessment)
    asyncio.run(_run_worker({"id": "worker-failure-1", "mode": "live"}))

    status = rows(
        "SELECT status FROM assessments WHERE id='worker-failure-1'"
    )[0]["status"]
    assert status == "needs_attention"
    warning = rows(
        "SELECT title,detail FROM events WHERE assessment_id=? AND kind='warning'",
        ("worker-failure-1",),
    )
    assert warning == [{
        "title": "Execution halted",
        "detail": "controlled worker failure",
    }]


def test_worker_research_failure_is_nonfatal_and_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "research-failure.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "test-key")
    init_db()
    _insert_assessment("research-failure-1", mode="demo")

    async def fail_research(*args):
        raise RuntimeError("research provider unavailable")

    monkeypatch.setattr("app.execution.remediation_research", fail_research)
    asyncio.run(_run_worker({
        "id": "research-failure-1",
        "mode": "demo",
        "scope_text": "192.168.56.10",
    }))

    status = rows(
        "SELECT status FROM assessments WHERE id='research-failure-1'"
    )[0]["status"]
    assert status == "complete"
    warnings = rows(
        "SELECT title,detail FROM events WHERE assessment_id=? AND kind='warning'",
        ("research-failure-1",),
    )
    # The authorized demo host has two distinct services, so research is attempted
    # independently for each product/service/version tuple.
    assert len(warnings) == 2
    assert all(item["title"] == "Tavily research unavailable" for item in warnings)
    assert all(item["detail"] == "research provider unavailable" for item in warnings)


def test_worker_deduplicates_identical_research_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "research-dedup.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "test-key")
    init_db()
    _insert_assessment("research-dedup-1")

    async def repeated_inventory(assessment, emit):
        save_host = assessment["save_host"]
        inventory = {
            "address": "127.0.0.1",
            "state": "up",
            "ports": [{
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "ExampleServer",
                "version": "1.0",
                "extra": "",
            }],
        }
        await save_host(inventory)
        await save_host(inventory)

    calls = []

    async def fake_research(*key):
        calls.append(key)
        return [{"title": "Reference", "url": "https://example.test/advisory"}]

    monkeypatch.setattr("app.execution.run_assessment", repeated_inventory)
    monkeypatch.setattr("app.execution.remediation_research", fake_research)
    asyncio.run(_run_worker({
        "id": "research-dedup-1",
        "mode": "live",
        "scope_text": "127.0.0.1",
    }))

    assert calls == [("http", "ExampleServer", "1.0")]
    research_events = rows(
        "SELECT id FROM events WHERE assessment_id=? AND kind='research'",
        ("research-dedup-1",),
    )
    assert len(research_events) == 1


def test_start_assessment_rejects_a_second_active_task(monkeypatch):
    import app.execution as execution

    started = asyncio.Event()

    async def blocked_worker(assessment):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(execution, "_run_worker", blocked_worker)

    async def scenario():
        start_assessment({"id": "duplicate-task"})
        await started.wait()
        task = execution._tasks["duplicate-task"]
        with pytest.raises(RuntimeError, match="already running"):
            start_assessment({"id": "duplicate-task"})
        assert cancel_assessment("duplicate-task") is True
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.done()
        assert cancel_assessment("duplicate-task") is False
        # The fake worker intentionally bypasses _run_worker cleanup; remove its
        # registry entry here rather than asserting production cleanup on a stub.
        execution._tasks.pop("duplicate-task", None)

    asyncio.run(scenario())
    assert "duplicate-task" not in execution._tasks


def test_cancel_assessment_returns_false_for_unknown_task():
    assert cancel_assessment("no-such-assessment") is False


def test_recovery_returns_zero_when_no_runs_are_interrupted(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "no-recovery.db"))
    init_db()
    assert recover_interrupted_assessments() == 0


def test_compare_and_set_transition_rejects_stale_state_without_audit_event(tmp_path, monkeypatch):
    from app.execution import _transition

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "stale-transition.db"))
    init_db()
    _insert_assessment("stale-transition-1")

    with connect() as db:
        db.execute(
            "UPDATE assessments SET status='cancelled' WHERE id=?",
            ("stale-transition-1",),
        )

    with pytest.raises(ValueError, match="state changed"):
        _transition(
            "stale-transition-1",
            "complete",
            "system",
            "Assessment completed",
            "A stale worker must not overwrite cancellation.",
            expected_status="running",
        )

    status = rows(
        "SELECT status FROM assessments WHERE id=?",
        ("stale-transition-1",),
    )[0]["status"]
    events = rows(
        "SELECT * FROM events WHERE assessment_id=?",
        ("stale-transition-1",),
    )
    assert status == "cancelled"
    assert events == []



def test_worker_failure_does_not_raise_when_terminal_state_already_changed(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "stale-worker-failure.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    _insert_assessment("stale-worker-failure-1")

    async def fail_after_external_completion(*args, **kwargs):
        with connect() as db:
            db.execute(
                "UPDATE assessments SET status='complete' WHERE id=?",
                ("stale-worker-failure-1",),
            )
        raise RuntimeError("late worker failure after terminal completion")

    monkeypatch.setattr("app.execution.run_assessment", fail_after_external_completion)
    asyncio.run(_run_worker({"id": "stale-worker-failure-1", "mode": "live"}))

    status = rows(
        "SELECT status FROM assessments WHERE id='stale-worker-failure-1'"
    )[0]["status"]
    assert status == "complete"
    assert rows(
        "SELECT * FROM events WHERE assessment_id=? AND title='Execution halted'",
        ("stale-worker-failure-1",),
    ) == []



def test_recovery_does_not_emit_event_when_compare_and_set_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "recovery-stale-state.db"))
    init_db()
    _insert_assessment("recovery-stale-state-1")

    with connect() as db:
        db.execute(
            """
            CREATE TRIGGER preserve_running_assessment
            BEFORE UPDATE OF status ON assessments
            WHEN OLD.id = 'recovery-stale-state-1'
                 AND OLD.status = 'running'
                 AND NEW.status = 'needs_attention'
            BEGIN
                SELECT RAISE(IGNORE);
            END;
            """
        )

    assert recover_interrupted_assessments() == 0
    assert rows(
        "SELECT status FROM assessments WHERE id=?",
        ("recovery-stale-state-1",),
    )[0]["status"] == "running"
    assert rows(
        "SELECT * FROM events WHERE assessment_id=?",
        ("recovery-stale-state-1",),
    ) == []
