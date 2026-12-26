"""Representative concurrent assessment-lifecycle persistence benchmark.

Exercises AETHRON's real SQLite schema and the same record shapes/transaction
boundaries used by assessment creation, worker transitions, host persistence,
immutable observations, finding provenance, and assessment reads. It uses
synthetic in-process data only: no network, Nmap, model, or production worker.
"""
import argparse
import hashlib
import json
import os
import platform
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import database
from .config import settings


def _commit_provenance():
    ci_sha = os.environ.get("GITHUB_SHA")
    if ci_sha:
        return ci_sha, "GITHUB_SHA"
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parent.parent,
            check=True, capture_output=True, text=True, timeout=2,
        )
        if result.stdout.strip():
            return result.stdout.strip(), "git_rev_parse_HEAD"
    except (OSError, subprocess.SubprocessError):
        pass
    return "not_supplied", "unavailable"


def _percentile(values, percentile):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((percentile / 100) * len(ordered) + 0.999999) - 1))
    return ordered[index]


def _summary(values):
    if not values:
        return {"count": 0, "mean": None, "median": None, "p95": None, "p99": None, "max": None}
    return {
        "count": len(values),
        "mean": statistics.fmean(values),
        "median": statistics.median(values),
        "p95": _percentile(values, 95),
        "p99": _percentile(values, 99),
        "max": max(values),
        "min": min(values),
    }


def _now():
    return datetime.now(timezone.utc).isoformat()


def _run_round(path, workers, assessments_per_worker, round_index):
    previous_path = settings.database_path
    settings.database_path = str(path)
    try:
        database.init_db()
        barrier = threading.Barrier(workers)
        lock = threading.Lock()
        stage_latencies = {name: [] for name in ("create", "transition_running", "persist_inventory", "create_finding", "complete", "read_detail")}
        completed_ids = []
        failures = []

        def worker(worker_id):
            local_latencies = {name: [] for name in stage_latencies}
            local_completed = []
            local_failures = []
            barrier.wait(timeout=20)
            for sequence in range(assessments_per_worker):
                aid = f"r{round_index:03d}-w{worker_id:03d}-a{sequence:05d}-{uuid.uuid4().hex[:8]}"
                host = f"192.168.56.{(sequence % 200) + 10}"
                observation_ids = [uuid.uuid4().hex, uuid.uuid4().hex]
                created = _now()
                services = [
                    (22, "ssh", "OpenSSH", "9.0"),
                    (8080, "http-proxy", "nginx", "1.24.0"),
                ]
                try:
                    stages = [
                        ("create", lambda: _create_assessment(aid, created)),
                        ("transition_running", lambda: _transition(aid, "ready", "running", "Execution queued")),
                        ("persist_inventory", lambda: _persist_inventory(aid, host, services, observation_ids)),
                        ("create_finding", lambda: _create_finding(aid, host, observation_ids[0])),
                        ("complete", lambda: _transition(aid, "running", "complete", "Assessment completed")),
                        ("read_detail", lambda: _read_detail(aid)),
                    ]
                    for stage, operation in stages:
                        started = time.perf_counter_ns()
                        operation()
                        local_latencies[stage].append((time.perf_counter_ns() - started) / 1_000_000)
                    local_completed.append(aid)
                except Exception as exc:
                    local_failures.append({
                        "assessment_id": aid,
                        "stage": stage,
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:300],
                    })
            with lock:
                completed_ids.extend(local_completed)
                failures.extend(local_failures)
                for name in stage_latencies:
                    stage_latencies[name].extend(local_latencies[name])

        started = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(worker, worker_id) for worker_id in range(workers)]
            for future in futures:
                future.result()
        wall_seconds = (time.perf_counter_ns() - started) / 1_000_000_000

        expected = workers * assessments_per_worker
        with database.connect() as db:
            counts = {
                "assessments": db.execute("SELECT COUNT(*) FROM assessments WHERE id LIKE ?", (f"r{round_index:03d}-%",)).fetchone()[0],
                "events": db.execute("SELECT COUNT(*) FROM events WHERE assessment_id LIKE ?", (f"r{round_index:03d}-%",)).fetchone()[0],
                "hosts": db.execute("SELECT COUNT(*) FROM hosts WHERE assessment_id LIKE ?", (f"r{round_index:03d}-%",)).fetchone()[0],
                "observations": db.execute("SELECT COUNT(*) FROM service_observations WHERE assessment_id LIKE ?", (f"r{round_index:03d}-%",)).fetchone()[0],
                "findings": db.execute("SELECT COUNT(*) FROM findings WHERE assessment_id LIKE ?", (f"r{round_index:03d}-%",)).fetchone()[0],
            }
            integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_key_violations = db.execute("PRAGMA foreign_key_check").fetchall()
            journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
            busy_timeout_ms = db.execute("PRAGMA busy_timeout").fetchone()[0]

        successful = len(completed_ids)
        expected_counts = {
            "assessments": successful,
            "events": successful * 3,
            "hosts": successful,
            "observations": successful * 2,
            "findings": successful,
        }
        if any(counts[key] != value for key, value in expected_counts.items()):
            raise RuntimeError(f"Round {round_index} record reconciliation failed: {counts} != {expected_counts}")
        if integrity != "ok" or foreign_key_violations:
            raise RuntimeError(f"Round {round_index} database integrity failed.")

        return {
            "round": round_index,
            "expected_assessments": expected,
            "successful_assessments": successful,
            "failed_assessments": len(failures),
            "assessment_success_rate": successful / expected,
            "persisted_record_counts": counts,
            "expected_record_counts_for_successes": expected_counts,
            "record_reconciliation": counts == expected_counts,
            "integrity_check": integrity,
            "foreign_key_violations": len(foreign_key_violations),
            "wall_time_seconds": wall_seconds,
            "assessments_per_second": successful / wall_seconds if wall_seconds else 0.0,
            "stage_latency_ms": {name: _summary(values) for name, values in stage_latencies.items()},
            "configuration": {"journal_mode": journal_mode, "sqlite_busy_timeout_ms": busy_timeout_ms},
            "failures": failures,
        }
    finally:
        settings.database_path = previous_path


def _create_assessment(aid, created):
    with database.connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (aid, "Lifecycle benchmark", "Exercise representative assessment persistence",
             "192.168.56.0/24", "ready", "demo", created, created),
        )
    with database.connect() as db:
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, _now(), "system", "Assessment created", "Synthetic benchmark assessment."),
        )


def _transition(aid, expected_status, status, title):
    with database.connect() as db:
        cursor = db.execute(
            "UPDATE assessments SET status=?,updated_at=? WHERE id=? AND status=?",
            (status, _now(), aid, expected_status),
        )
        if cursor.rowcount != 1:
            raise RuntimeError("Lifecycle benchmark compare-and-set transition failed.")
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, _now(), "system", title, "Synthetic lifecycle benchmark transition."),
        )


def _persist_inventory(aid, host, services, observation_ids):
    with database.connect() as db:
        db.execute(
            """INSERT INTO hosts(assessment_id,address,state,ports_json) VALUES(?,?,?,?)
               ON CONFLICT(assessment_id,address) DO UPDATE SET state=excluded.state,ports_json=excluded.ports_json""",
            (aid, host, "up", json.dumps([
                {"port": port, "protocol": "tcp", "state": "open", "service": service,
                 "product": product, "version": version, "extra": ""}
                for port, service, product, version in services
            ])),
        )
        observed_at = _now()
        for observation_id, (port, service, product, version) in zip(observation_ids, services):
            db.execute(
                """INSERT INTO service_observations
                   (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (observation_id, aid, host, port, "tcp", "open", service, product, version, "", observed_at),
            )


def _create_finding(aid, host, observation_id):
    with database.connect() as db:
        db.execute(
            """INSERT INTO findings
               (id,assessment_id,title,severity,host,service,evidence,confidence,remediation,status,observation_id)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (uuid.uuid4().hex, aid, "Benchmark evidence review", "informational", host,
             "ssh", "Synthetic service observation for persistence benchmark.",
             "low", "Review the observed service version.", "needs_validation", observation_id),
        )


def _read_detail(aid):
    with database.connect() as db:
        assessment = db.execute("SELECT * FROM assessments WHERE id=?", (aid,)).fetchone()
        events = db.execute("SELECT * FROM events WHERE assessment_id=? ORDER BY id", (aid,)).fetchall()
        hosts = db.execute("SELECT * FROM hosts WHERE assessment_id=?", (aid,)).fetchall()
        observations = db.execute("SELECT * FROM service_observations WHERE assessment_id=? ORDER BY rowid", (aid,)).fetchall()
        findings = db.execute("SELECT * FROM findings WHERE assessment_id=?", (aid,)).fetchall()
        if not assessment or assessment["status"] != "complete" or len(events) != 3 or len(hosts) != 1 or len(observations) != 2 or len(findings) != 1:
            raise RuntimeError("Assessment detail read did not return the expected completed lifecycle.")


def run_benchmark(database_path, workers=4, assessments_per_worker=10, rounds=3):
    if workers < 1 or assessments_per_worker < 1 or rounds < 1:
        raise ValueError("workers, assessments_per_worker and rounds must be positive")
    base = Path(database_path)
    base.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    for index in range(1, rounds + 1):
        path = base if rounds == 1 else base.with_name(f"{base.stem}-round-{index:03d}{base.suffix}")
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite existing benchmark database: {path}")
        reports.append(_run_round(path, workers, assessments_per_worker, index))
    expected = workers * assessments_per_worker * rounds
    successful = sum(item["successful_assessments"] for item in reports)
    commit, commit_source = _commit_provenance()
    return {
        "schema_version": 1,
        "benchmark": "aethron_assessment_lifecycle_persistence",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(),
            "sqlite": sqlite3.sqlite_version, "commit": commit, "commit_source": commit_source,
        },
        "configuration": {
            "workers": workers, "assessments_per_worker_per_round": assessments_per_worker,
            "rounds": rounds, "expected_assessments": expected,
            "busy_timeout_seconds": database.DB_BUSY_TIMEOUT_SECONDS,
        },
        "aggregate": {
            "expected_assessments": expected, "successful_assessments": successful,
            "failed_assessments": expected - successful,
            "assessment_success_rate": successful / expected,
            "persisted_record_counts": {
                key: sum(item["persisted_record_counts"][key] for item in reports)
                for key in ("assessments", "events", "hosts", "observations", "findings")
            },
            "total_round_wall_time_seconds": sum(item["wall_time_seconds"] for item in reports),
            "assessments_per_second": successful / sum(item["wall_time_seconds"] for item in reports),
        },
        "rounds": reports,
        "limitations": [
            "Single-process thread contention on independent local SQLite files per round.",
            "Synthetic data and direct SQL persistence exercise the production schema and record constraints, not HTTP routing, real scanner execution, or the asynchronous worker scheduler.",
            "The workload uses the same record shapes and transaction boundaries as current application assessment creation, worker transitions, inventory persistence, finding creation, and detail reads.",
            "Results are environment-specific and are not production capacity or multi-process deployment guarantees.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--assessments-per-worker", type=int, default=10)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="aethron-lifecycle-benchmark-") as directory:
        report = run_benchmark(
            Path(directory) / "lifecycle.db", args.workers,
            args.assessments_per_worker, args.rounds,
        )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["aggregate"]["failed_assessments"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
