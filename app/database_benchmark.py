"""Reproducible SQLite write-contention benchmark for AETHRON.

Uses a temporary database and concurrent threads; no application server or
network scanner is involved. Results are descriptive measurements, not
production capacity guarantees.

Run: python -m app.database_benchmark --output artifacts/database-benchmark.json
"""
import argparse
import json
import os
import platform
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import database
from .config import settings


def _commit_provenance():
    """Prefer CI's immutable SHA, then the checked-out Git HEAD, then an explicit env fallback."""
    ci_sha = os.environ.get("GITHUB_SHA")
    if ci_sha:
        return ci_sha, "GITHUB_SHA"
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parent.parent,
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        )
        commit = result.stdout.strip()
        if commit:
            return commit, "git_rev_parse_HEAD"
    except (OSError, subprocess.SubprocessError):
        pass
    fallback = os.environ.get("AETHRON_COMMIT", "not_supplied")
    return fallback, "AETHRON_COMMIT" if fallback != "not_supplied" else "unavailable"


def _percentile(values, percentile):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((percentile / 100) * len(ordered) + 0.999999) - 1))
    return ordered[index]


def run_benchmark(database_path, workers=4, operations_per_worker=25):
    """Run simultaneous independent inserts and return latency/throughput metrics."""
    if workers < 1 or operations_per_worker < 1:
        raise ValueError("workers and operations_per_worker must be positive")

    previous_path = settings.database_path
    settings.database_path = str(database_path)
    try:
        database.init_db()
        barrier = threading.Barrier(workers)
        result_lock = threading.Lock()
        latencies_ms = []
        errors = []

        def write_batch(worker_id):
            local_latencies = []
            local_errors = []
            barrier.wait(timeout=10)
            for operation_id in range(operations_per_worker):
                record_id = f"bench-{worker_id:04d}-{operation_id:06d}"
                started = time.perf_counter_ns()
                try:
                    with database.connect() as connection:
                        connection.execute(
                            """INSERT INTO assessments
                               (id,name,objective,scope_text,status,mode,created_at,updated_at)
                               VALUES(?,?,?,?,?,?,?,?)""",
                            (record_id, "Concurrency benchmark",
                             "Measure SQLite concurrent write contention",
                             "127.0.0.1", "complete", "demo",
                             "2026-12-26T00:00:00+00:00",
                             "2026-12-26T00:00:00+00:00"),
                        )
                except sqlite3.Error as exc:
                    local_errors.append({
                        "worker": worker_id,
                        "operation": operation_id,
                        "error_type": type(exc).__name__,
                        "message": str(exc),
                    })
                finally:
                    local_latencies.append((time.perf_counter_ns() - started) / 1_000_000)
            with result_lock:
                latencies_ms.extend(local_latencies)
                errors.extend(local_errors)

        wall_started = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(write_batch, worker_id) for worker_id in range(workers)]
            for future in futures:
                future.result()
        wall_seconds = (time.perf_counter_ns() - wall_started) / 1_000_000_000

        expected = workers * operations_per_worker
        succeeded = expected - len(errors)
        with database.connect() as connection:
            persisted = connection.execute(
                "SELECT COUNT(*) FROM assessments WHERE id LIKE 'bench-%'"
            ).fetchone()[0]
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            busy_timeout_ms = connection.execute("PRAGMA busy_timeout").fetchone()[0]

        if persisted != succeeded:
            raise RuntimeError(
                f"Persistence mismatch: {persisted} rows persisted for {succeeded} successful writes."
            )

        commit, commit_source = _commit_provenance()
        return {
            "schema_version": 1,
            "benchmark": "aethron_sqlite_concurrent_writes",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "sqlite": sqlite3.sqlite_version,
                "commit": commit,
                "commit_source": commit_source,
            },
            "configuration": {
                "workers": workers,
                "operations_per_worker": operations_per_worker,
                "expected_writes": expected,
                "busy_timeout_seconds": database.DB_BUSY_TIMEOUT_SECONDS,
                "journal_mode": journal_mode,
                "sqlite_busy_timeout_ms": busy_timeout_ms,
            },
            "results": {
                "successful_writes": succeeded,
                "failed_writes": len(errors),
                "persisted_writes": persisted,
                "write_success_rate": succeeded / expected,
                "wall_time_seconds": wall_seconds,
                "throughput_writes_per_second": succeeded / wall_seconds if wall_seconds else 0.0,
                "latency_ms": {
                    "mean": statistics.fmean(latencies_ms) if latencies_ms else None,
                    "median": statistics.median(latencies_ms) if latencies_ms else None,
                    "p95": _percentile(latencies_ms, 95),
                    "p99": _percentile(latencies_ms, 99),
                    "max": max(latencies_ms) if latencies_ms else None,
                },
            },
            "errors": errors,
            "limitations": [
                "Single-process thread contention against one local SQLite database file.",
                "Synthetic inserts do not represent the application's full assessment workload.",
                "Results depend on filesystem, operating system, SQLite build and machine load.",
                "One run is descriptive; repeat across rounds and environments before making capacity claims.",
            ],
        }
    finally:
        settings.database_path = previous_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--operations-per-worker", type=int, default=25)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="aethron-db-benchmark-") as directory:
        report = run_benchmark(
            Path(directory) / "benchmark.db",
            workers=args.workers,
            operations_per_worker=args.operations_per_worker,
        )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["results"]["failed_writes"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
