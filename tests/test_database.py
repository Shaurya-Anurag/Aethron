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