import sqlite3

from app.config import settings
from app.database import init_db, rows


def test_init_db_migrates_legacy_findings_table_with_observation_provenance(tmp_path, monkeypatch):
    database = tmp_path / "legacy-aethron.db"
    monkeypatch.setattr(settings, "database_path", str(database))
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE assessments (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, objective TEXT NOT NULL,
                scope_text TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE findings (
                id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, title TEXT NOT NULL,
                severity TEXT NOT NULL, host TEXT NOT NULL, service TEXT NOT NULL,
                evidence TEXT NOT NULL, confidence TEXT NOT NULL, remediation TEXT NOT NULL,
                status TEXT NOT NULL
            );
            INSERT INTO assessments VALUES
                ('legacy-1','Legacy','Migration test','127.0.0.1','complete','live','2026-01-01','2026-01-01');
            INSERT INTO findings VALUES
                ('finding-legacy','legacy-1','Legacy finding','low','127.0.0.1','TCP/80',
                 'Legacy evidence','low','Review','needs_validation');
        """)

    init_db()

    columns = {row["name"] for row in rows("PRAGMA table_info(findings)")}
    assert "observation_id" in columns
    legacy = rows("SELECT id,observation_id FROM findings WHERE id='finding-legacy'")
    assert legacy == [{"id": "finding-legacy", "observation_id": None}]
    assert rows("SELECT name FROM sqlite_master WHERE type='table' AND name='service_observations'")
    assert rows("SELECT name FROM sqlite_master WHERE type='trigger' AND name='service_observations_no_update'")


def test_foreign_keys_reject_orphaned_records_for_all_assessment_tables(tmp_path, monkeypatch):
    import pytest

    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "foreign-keys.db"))
    init_db()

    with connect() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        invalid_writes = [
            (
                "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
                ("missing", "2026-01-01", "test", "orphan", "must fail"),
            ),
            (
                "INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)",
                ("missing", "127.0.0.1", "up", "[]"),
            ),
            (
                """INSERT INTO service_observations
                   (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("orphan-observation", "missing", "127.0.0.1", 80, "tcp", "open",
                 "http", "", "", "", "2026-01-01"),
            ),
            (
                """INSERT INTO findings
                   (id,assessment_id,title,severity,host,service,evidence,confidence,remediation,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("orphan-finding", "missing", "Orphan", "low", "127.0.0.1", "TCP/80",
                 "Evidence", "low", "Review", "needs_validation"),
            ),
        ]
        for statement, params in invalid_writes:
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
                db.execute(statement, params)


def test_connect_rolls_back_all_uncommitted_writes_on_exception(tmp_path, monkeypatch):
    import pytest

    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "rollback.db"))
    init_db()

    with pytest.raises(RuntimeError, match="force rollback"):
        with connect() as db:
            db.execute(
                "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
                ("rollback-1", "Rollback", "Verify transaction rollback", "127.0.0.1",
                 "ready", "demo", "2026-01-01", "2026-01-01"),
            )
            db.execute(
                "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
                ("rollback-1", "2026-01-01", "test", "Uncommitted", "must roll back"),
            )
            raise RuntimeError("force rollback")

    assert rows("SELECT * FROM assessments WHERE id='rollback-1'") == []
    assert rows("SELECT * FROM events WHERE assessment_id='rollback-1'") == []


def test_legacy_findings_migration_is_idempotent(tmp_path, monkeypatch):
    database = tmp_path / "legacy-idempotent.db"
    monkeypatch.setattr(settings, "database_path", str(database))
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE assessments (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, objective TEXT NOT NULL,
                scope_text TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE findings (
                id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, title TEXT NOT NULL,
                severity TEXT NOT NULL, host TEXT NOT NULL, service TEXT NOT NULL,
                evidence TEXT NOT NULL, confidence TEXT NOT NULL, remediation TEXT NOT NULL,
                status TEXT NOT NULL
            );
        """)

    init_db()
    init_db()

    columns = [row["name"] for row in rows("PRAGMA table_info(findings)")]
    assert columns.count("observation_id") == 1
    foreign_keys = rows("PRAGMA foreign_key_list(findings)")
    assert any(row["from"] == "observation_id" and row["table"] == "service_observations"
               for row in foreign_keys)


def test_findings_cannot_reference_observations_from_another_assessment(tmp_path, monkeypatch):
    import pytest

    from app.database import connect

    monkeypatch.setattr(settings, "database_path", str(tmp_path / "provenance-boundary.db"))
    init_db()
    with connect() as db:
        for aid in ("assessment-a", "assessment-b"):
            db.execute(
                "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
                (aid, aid, "Provenance boundary test", "127.0.0.1", "complete",
                 "demo", "2026-01-01", "2026-01-01"),
            )
        db.execute(
            """INSERT INTO service_observations
               (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("observation-a", "assessment-a", "127.0.0.1", 80, "tcp", "open",
             "http", "Example", "1.0", "", "2026-01-01"),
        )
        db.execute(
            """INSERT INTO findings
               (id,assessment_id,title,severity,host,service,evidence,confidence,remediation,status,observation_id)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            ("finding-valid", "assessment-a", "Valid provenance", "low", "127.0.0.1",
             "TCP/80", "Evidence", "low", "Review", "needs_validation", "observation-a"),
        )

        values = (
            "finding-cross-assessment", "assessment-b", "Cross-assessment provenance",
            "low", "127.0.0.1", "TCP/80", "Evidence", "low", "Review",
            "needs_validation", "observation-a",
        )
        with pytest.raises(sqlite3.IntegrityError, match="same assessment"):
            db.execute(
                """INSERT INTO findings
                   (id,assessment_id,title,severity,host,service,evidence,confidence,remediation,status,observation_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                values,
            )

        db.execute(
            """INSERT INTO findings
               (id,assessment_id,title,severity,host,service,evidence,confidence,remediation,status)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            values[:-1],
        )
        with pytest.raises(sqlite3.IntegrityError, match="same assessment"):
            db.execute(
                "UPDATE findings SET observation_id=? WHERE id=?",
                ("observation-a", "finding-cross-assessment"),
            )

    assert rows(
        "SELECT id,observation_id FROM findings ORDER BY id"
    ) == [{"id": "finding-cross-assessment", "observation_id": None},
          {"id": "finding-valid", "observation_id": "observation-a"}]


def test_failed_schema_migration_rolls_back_new_schema_objects(tmp_path, monkeypatch):
    import pytest

    database = tmp_path / "failed-migration.db"
    monkeypatch.setattr(settings, "database_path", str(database))
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE assessments (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, objective TEXT NOT NULL,
                scope_text TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE findings (
                id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, title TEXT NOT NULL
            );
        """)

    with pytest.raises(sqlite3.OperationalError, match="no such column"):
        init_db()

    with sqlite3.connect(database) as db:
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert "assessments" in tables
        assert "findings" in tables
        assert "events" not in tables
        assert "service_observations" not in tables
