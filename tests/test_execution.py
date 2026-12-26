import asyncio

import pytest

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

    async def repeated_inventory(assessment_arg, emit):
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

def test_worker_persists_research_provenance_in_assessment_event(tmp_path, monkeypatch):
    import json

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "research-event.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "test-key")
    init_db()
    assessment = {
        "id": "research-event-1", "name": "Research event integration",
        "objective": "Verify reference metadata persistence",
        "scope_text": "192.168.56.10", "mode": "demo",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"],
             assessment["scope_text"], "running", "demo",
             "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    async def fake_research(service, product, version):
        return [{
            "title": "Example advisory",
            "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
            "source_host": "nvd.nist.gov",
            "source_category": "known_security_database_location",
            "source_classification_basis": "URL host/path pattern only; not authenticated",
            "product_term_match": True,
            "exact_version_in_returned_excerpt": False,
            "relevance_status": "product_in_excerpt",
            "verification_status": "unverified_reference",
        }]

    monkeypatch.setattr("app.execution.remediation_research", fake_research)
    asyncio.run(_run_worker(assessment))

    stored = rows(
        "SELECT detail FROM events WHERE assessment_id=? AND kind='research' ORDER BY id",
        (assessment["id"],),
    )
    assert len(stored) == 2
    for event in stored:
        detail = json.loads(event["detail"])
        reference = detail["references"][0]
        assert detail["verification_policy"].startswith("Independently verify")
        assert reference["source_category"] == "known_security_database_location"
        assert reference["exact_version_in_returned_excerpt"] is False
        assert reference["verification_status"] == "unverified_reference"


def test_persistence_boundary_rejects_out_of_scope_scanner_result(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "out-of-scope-result.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "out-of-scope-result-1", "name": "Result boundary",
        "objective": "Reject a forged scanner address",
        "scope_text": "127.0.0.1", "mode": "live",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"],
             assessment["scope_text"], "running", "live",
             "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    async def forged_result(assessment_arg, emit):
        await assessment_arg["save_host"]({
            "address": "192.0.2.55", "state": "up", "ports": [
                {"port": 443, "protocol": "tcp", "state": "open", "service": "https"}
            ],
        })

    monkeypatch.setattr("app.execution.run_assessment", forged_result)
    asyncio.run(_run_worker(assessment))

    assert rows("SELECT * FROM hosts WHERE assessment_id=?", (assessment["id"],)) == []
    assert rows("SELECT * FROM service_observations WHERE assessment_id=?", (assessment["id"],)) == []
    assert rows("SELECT status FROM assessments WHERE id=?", (assessment["id"],))[0]["status"] == "needs_attention"
    warning = rows("SELECT detail FROM events WHERE assessment_id=? AND kind='warning'", (assessment["id"],))
    assert len(warning) == 1
    assert "outside the authorized scope" in warning[0]["detail"]


def test_persistence_boundary_rejects_malformed_service_records_atomically(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "malformed-result.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "malformed-result-1", "name": "Malformed result",
        "objective": "Reject malformed service data",
        "scope_text": "127.0.0.1", "mode": "live",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"],
             assessment["scope_text"], "running", "live",
             "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    async def malformed_result(assessment_arg, emit):
        await assessment_arg["save_host"]({
            "address": "127.0.0.1", "state": "up", "ports": [
                {"port": True, "protocol": "tcp", "state": "open", "service": "https"}
            ],
        })

    monkeypatch.setattr("app.execution.run_assessment", malformed_result)
    asyncio.run(_run_worker(assessment))

    assert rows("SELECT * FROM hosts WHERE assessment_id=?", (assessment["id"],)) == []
    assert rows("SELECT * FROM service_observations WHERE assessment_id=?", (assessment["id"],)) == []
    assert rows("SELECT status FROM assessments WHERE id=?", (assessment["id"],))[0]["status"] == "needs_attention"



def test_terminal_state_and_event_are_committed_atomically(tmp_path, monkeypatch):
    import pytest

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "atomic-transition.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "atomic-transition-1", "name": "Atomic transition",
        "objective": "Keep terminal state and event consistent",
        "scope_text": "192.168.56.10", "mode": "demo",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"],
             assessment["scope_text"], "running", "demo",
             "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )
        db.execute(
            """CREATE TRIGGER reject_completion_event BEFORE INSERT ON events
               WHEN NEW.title='Assessment completed'
               BEGIN SELECT RAISE(ABORT, 'injected audit write failure'); END"""
        )

    asyncio.run(_run_worker(assessment))

    status = rows("SELECT status FROM assessments WHERE id=?", (assessment["id"],))[0]["status"]
    assert status == "needs_attention"
    events = rows(
        "SELECT title,kind FROM events WHERE assessment_id=? ORDER BY id",
        (assessment["id"],),
    )
    titles = [event["title"] for event in events]
    assert "Assessment completed" not in titles
    assert titles[-1] == "Execution halted"
    assert events[-1]["kind"] == "warning"


def test_recovery_records_one_interruption_event_per_assessment(tmp_path, monkeypatch):
    from app.execution import recover_interrupted_assessments

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "recovery-events.db"))
    init_db()
    with connect() as db:
        for aid in ("interrupted-a", "interrupted-b"):
            db.execute(
                "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
                (aid, "Interrupted", "Recovery event", "127.0.0.1", "running", "live",
                 "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
            )

    assert recover_interrupted_assessments() == 2
    assert recover_interrupted_assessments() == 0
    statuses = rows("SELECT status FROM assessments ORDER BY id")
    events = rows(
        "SELECT assessment_id,title,kind FROM events ORDER BY assessment_id"
    )
    assert statuses == [{"status": "needs_attention"}, {"status": "needs_attention"}]
    assert events == [
        {"assessment_id": "interrupted-a", "title": "Assessment interrupted", "kind": "warning"},
        {"assessment_id": "interrupted-b", "title": "Assessment interrupted", "kind": "warning"},
    ]


def test_persistence_boundary_rejects_invalid_scanner_payload_shapes(tmp_path, monkeypatch):
    import pytest

    invalid_payloads = [
        (None, "Scanner result must be an object."),
        ({"address": "", "state": "up", "ports": []},
         "address is missing or outside"),
        ({"address": "127.0.0.1", "state": "compromised", "ports": []},
         "unsupported host state"),
        ({"address": "127.0.0.1", "state": "up", "ports": {}},
         "invalid service list"),
        ({"address": "127.0.0.1", "state": "up", "ports": [None]},
         "malformed service record"),
        ({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 80, "protocol": "icmp", "state": "open", "service": "http"}
        ]}, "unsupported transport protocol"),
        ({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 80, "protocol": "tcp", "state": "closed", "service": "http"}
        ]}, "Only open service observations"),
        ({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http"},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http-alt"},
        ]}, "duplicate service record"),
        ({"address": "127.0.0.1", "state": "up", "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "x" * 257}
        ]}, "invalid service metadata"),
    ]

    for index, (payload, expected_error) in enumerate(invalid_payloads):
        monkeypatch.setattr(settings, "database_path", str(tmp_path / f"invalid-{index}.db"))
        monkeypatch.setattr(settings, "tavily_api_key", "")
        init_db()
        assessment = {
            "id": f"invalid-payload-{index}", "name": "Invalid scanner payload",
            "objective": "Exercise persistence validation", "scope_text": "127.0.0.1",
            "mode": "live",
        }
        with connect() as db:
            db.execute(
                "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
                (assessment["id"], assessment["name"], assessment["objective"],
                 assessment["scope_text"], "running", "live",
                 "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
            )

        async def invalid_result(assessment_arg, emit, result=payload):
            await assessment_arg["save_host"](result)

        monkeypatch.setattr("app.execution.run_assessment", invalid_result)
        asyncio.run(_run_worker(assessment))

        assert rows("SELECT * FROM hosts WHERE assessment_id=?", (assessment["id"],)) == []
        assert rows(
            "SELECT * FROM service_observations WHERE assessment_id=?", (assessment["id"],)
        ) == []
        status = rows(
            "SELECT status FROM assessments WHERE id=?", (assessment["id"],)
        )[0]["status"]
        assert status == "needs_attention"
        warning = rows(
            "SELECT detail FROM events WHERE assessment_id=? AND title='Execution halted'",
            (assessment["id"],),
        )
        assert len(warning) == 1
        assert expected_error in warning[0]["detail"]


def test_persistence_boundary_normalizes_authorized_address_and_accepts_empty_inventory(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "normalized-empty.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "normalized-empty-1", "name": "Normalized result",
        "objective": "Accept an authorized empty inventory",
        "scope_text": "127.0.0.1", "mode": "live",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (assessment["id"], assessment["name"], assessment["objective"],
             assessment["scope_text"], "running", "live",
             "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
        )

    async def valid_result(assessment_arg, emit):
        await assessment_arg["save_host"]({
            "address": " 127.0.0.1 ", "state": "unknown", "ports": [],
        })

    monkeypatch.setattr("app.execution.run_assessment", valid_result)
    asyncio.run(_run_worker(assessment))

    host = rows("SELECT address,state,ports_json FROM hosts WHERE assessment_id=?", (assessment["id"],))
    assert host == [{"address": "127.0.0.1", "state": "unknown", "ports_json": "[]"}]
    assert rows("SELECT * FROM service_observations WHERE assessment_id=?", (assessment["id"],)) == []
    assert rows("SELECT status FROM assessments WHERE id=?", (assessment["id"],)) == [
        {"status": "complete"}
    ]


def test_transition_rejects_unknown_assessment_without_creating_event(tmp_path, monkeypatch):
    import pytest
    from app.execution import _transition

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "unknown-transition.db"))
    init_db()
    with pytest.raises(ValueError, match="unknown assessment"):
        _transition(
            "missing-assessment", "complete", "system",
            "Assessment completed", "Should not be persisted.",
        )
    assert rows("SELECT * FROM events") == []



def test_worker_rejects_unknown_mode_without_invoking_live_scanner(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "unknown-mode.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "unknown-mode-1",
        "name": "Unknown mode",
        "objective": "Fail closed on unsupported execution modes",
        "scope_text": "127.0.0.1",
        "mode": "unexpected",
    }
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (
                assessment["id"], assessment["name"], assessment["objective"],
                assessment["scope_text"], "running", assessment["mode"],
                "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00",
            ),
        )

    scanner_calls = []

    async def should_not_scan(*args, **kwargs):
        scanner_calls.append((args, kwargs))

    monkeypatch.setattr("app.execution.run_assessment", should_not_scan)
    asyncio.run(_run_worker(assessment))

    assert scanner_calls == []
    assert rows(
        "SELECT status FROM assessments WHERE id=?", (assessment["id"],)
    ) == [{"status": "needs_attention"}]
    warning = rows(
        "SELECT detail FROM events WHERE assessment_id=? AND title='Execution halted'",
        (assessment["id"],),
    )
    assert len(warning) == 1
    assert "mode must be explicitly set" in warning[0]["detail"]


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        (
            {
                "address": "127.0.0.1",
                "state": "up",
                "ports": [],
                "untrusted_metadata": {"large": "x" * 10000},
            },
            "unexpected fields",
        ),
        (
            {
                "address": "127.0.0.1",
                "state": "up",
                "ports": [{
                    "port": 443,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "https",
                    "untrusted_metadata": {"large": "x" * 10000},
                }],
            },
            "unexpected service fields",
        ),
    ],
)
def test_persistence_boundary_rejects_unexpected_scanner_fields_atomically(
    tmp_path, monkeypatch, payload, expected_error
):
    import pytest

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "unexpected-fields.db"))
    monkeypatch.setattr(settings, "tavily_api_key", "")
    init_db()
    assessment = {
        "id": "unexpected-fields-1",
        "name": "Unexpected scanner fields",
        "objective": "Reject unbounded adapter metadata",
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

    async def untrusted_result(assessment_arg, emit):
        await assessment_arg["save_host"](payload)

    monkeypatch.setattr("app.execution.run_assessment", untrusted_result)
    asyncio.run(_run_worker(assessment))

    assert rows(
        "SELECT * FROM hosts WHERE assessment_id=?", (assessment["id"],)
    ) == []
    assert rows(
        "SELECT * FROM service_observations WHERE assessment_id=?", (assessment["id"],)
    ) == []
    assert rows(
        "SELECT status FROM assessments WHERE id=?", (assessment["id"],)
    ) == [{"status": "needs_attention"}]
    warning = rows(
        "SELECT detail FROM events WHERE assessment_id=? AND title='Execution halted'",
        (assessment["id"],),
    )
    assert len(warning) == 1
    assert expected_error in warning[0]["detail"]
