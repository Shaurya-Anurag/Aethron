import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .config import settings

DB_BUSY_TIMEOUT_SECONDS = 5.0

SCHEMA = '''
CREATE TABLE IF NOT EXISTS assessments (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, objective TEXT NOT NULL,
 scope_text TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL,
 at TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL,
 FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);
CREATE TABLE IF NOT EXISTS hosts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL,
 address TEXT NOT NULL, state TEXT NOT NULL, ports_json TEXT NOT NULL,
 UNIQUE(assessment_id,address), FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);
CREATE TABLE IF NOT EXISTS service_observations (
 id TEXT PRIMARY KEY,
 assessment_id TEXT NOT NULL,
 host TEXT NOT NULL,
 port INTEGER NOT NULL,
 protocol TEXT NOT NULL,
 state TEXT NOT NULL,
 service TEXT NOT NULL,
 product TEXT NOT NULL,
 version TEXT NOT NULL,
 extra TEXT NOT NULL,
 observed_at TEXT NOT NULL,
 FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);
CREATE INDEX IF NOT EXISTS idx_service_observations_lookup
 ON service_observations(assessment_id, lower(host), port, lower(service));
CREATE TRIGGER IF NOT EXISTS service_observations_no_update
 BEFORE UPDATE ON service_observations
 BEGIN SELECT RAISE(ABORT, 'service observations are immutable'); END;
CREATE TRIGGER IF NOT EXISTS service_observations_no_delete
 BEFORE DELETE ON service_observations
 BEGIN SELECT RAISE(ABORT, 'service observations are immutable'); END;
CREATE TABLE IF NOT EXISTS findings (
 id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, title TEXT NOT NULL,
 severity TEXT NOT NULL, host TEXT NOT NULL, service TEXT NOT NULL,
 evidence TEXT NOT NULL, confidence TEXT NOT NULL, remediation TEXT NOT NULL,
 status TEXT NOT NULL, FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_identity
 ON findings(assessment_id, lower(trim(host)), lower(trim(service)), lower(trim(title)));
'''

@contextmanager
def connect():
    path = Path(settings.database_path)
    if path.parent != Path('.'): path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=DB_BUSY_TIMEOUT_SECONDS)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    try:
        yield db
        db.commit()
    finally:
        db.close()

def init_db():
    with connect() as db:
        # Keep schema creation and the legacy column migration in one transaction.
        # executescript commits any prior transaction, so BEGIN must be part of the script.
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        finding_columns = {row["name"] for row in db.execute("PRAGMA table_info(findings)")}
        if "observation_id" not in finding_columns:
            db.execute(
                "ALTER TABLE findings ADD COLUMN observation_id TEXT REFERENCES service_observations(id)"
            )
        db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS findings_observation_assessment_insert
            BEFORE INSERT ON findings
            WHEN NEW.observation_id IS NOT NULL
             AND NOT EXISTS (
                 SELECT 1 FROM service_observations
                 WHERE id = NEW.observation_id
                   AND assessment_id = NEW.assessment_id
             )
            BEGIN
                SELECT RAISE(ABORT, 'finding observation must belong to the same assessment');
            END
            """
        )
        db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS findings_observation_assessment_update
            BEFORE UPDATE OF observation_id, assessment_id ON findings
            WHEN NEW.observation_id IS NOT NULL
             AND NOT EXISTS (
                 SELECT 1 FROM service_observations
                 WHERE id = NEW.observation_id
                   AND assessment_id = NEW.assessment_id
             )
            BEGIN
                SELECT RAISE(ABORT, 'finding observation must belong to the same assessment');
            END
            """
        )

def rows(query, params=()):
    with connect() as db: return [dict(r) for r in db.execute(query, params).fetchall()]

def one(query, params=()):
    with connect() as db:
        r = db.execute(query, params).fetchone()
        return dict(r) if r else None

def execute(query, params=()):
    with connect() as db: return db.execute(query, params)
