"""Repeatable SQLite write and mixed read/write contention benchmark.

Each round uses an independent database file. The workload is synthetic and
single-process; results are descriptive, not production capacity guarantees.

Examples:
  python -m app.database_benchmark --rounds 7
  python -m app.database_benchmark --rounds 7 --read-ratio 0.2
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
    """Prefer CI's immutable SHA, then checked-out Git HEAD, then env fallback."""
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
    rank = max(1, int((percentile / 100) * len(ordered) + 0.999999))
    return ordered[min(len(ordered), rank) - 1]


def _latency_summary(values):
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
        "standard_deviation": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


def _operation_is_read(index, operations_per_worker, read_ratio):
    """Distribute the requested read share evenly through each worker's sequence."""
    before = round(index * read_ratio)
    after = round((index + 1) * read_ratio)
    return after > before


def _run_round(database_path, workers, operations_per_worker, read_ratio, round_index):
    previous_path = settings.database_path
    settings.database_path = str(database_path)
    try:
        database.init_db()
        barrier = threading.Barrier(workers)
        result_lock = threading.Lock()
        latencies = {"read": [], "write": []}
        errors = []

        def run_worker(worker_id):
            local_latencies = {"read": [], "write": []}
            local_errors = []
            barrier.wait(timeout=10)
            for operation_id in range(operations_per_worker):
                kind = "read" if _operation_is_read(operation_id, operations_per_worker, read_ratio) else "write"
                started = time.perf_counter_ns()
                try:
                    with database.connect() as connection:
                        if kind == "read":
                            connection.execute("SELECT COUNT(*) FROM assessments").fetchone()
                        else:
                            record_id = f"bench-r{round_index:03d}-w{worker_id:04d}-o{operation_id:06d}"
                            connection.execute(
                                """INSERT INTO assessments
                                   (id,name,objective,scope_text,status,mode,created_at,updated_at)
                                   VALUES(?,?,?,?,?,?,?,?)""",
                                (record_id, "Concurrency benchmark",
                                 "Measure SQLite concurrent contention",
                                 "127.0.0.1", "complete", "demo",
                                 "2026-12-26T00:00:00+00:00",
                                 "2026-12-26T00:00:00+00:00"),
                            )
                except sqlite3.Error as exc:
                    local_errors.append({
                        "worker": worker_id,
                        "operation": operation_id,
                        "kind": kind,
                        "error_type": type(exc).__name__,
                        "message": str(exc),
                    })
                finally:
                    local_latencies[kind].append((time.perf_counter_ns() - started) / 1_000_000)
            with result_lock:
                for operation_kind in ("read", "write"):
                    latencies[operation_kind].extend(local_latencies[operation_kind])
                errors.extend(local_errors)

        wall_started = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(run_worker, worker_id) for worker_id in range(workers)]
            for future in futures:
                future.result()
        wall_seconds = (time.perf_counter_ns() - wall_started) / 1_000_000_000

        expected_operations = workers * operations_per_worker
        expected_reads_per_worker = sum(
            _operation_is_read(i, operations_per_worker, read_ratio)
            for i in range(operations_per_worker)
        )
        expected_reads = workers * expected_reads_per_worker
        expected_writes = expected_operations - expected_reads
        failed_by_kind = {
            kind: sum(1 for error in errors if error["kind"] == kind)
            for kind in ("read", "write")
        }
        succeeded = {
            kind: len(latencies[kind]) - failed_by_kind[kind]
            for kind in ("read", "write")
        }

        with database.connect() as connection:
            prefix = f"bench-r{round_index:03d}-%"
            persisted_writes = connection.execute(
                "SELECT COUNT(*) FROM assessments WHERE id LIKE ?", (prefix,)
            ).fetchone()[0]
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            busy_timeout_ms = connection.execute("PRAGMA busy_timeout").fetchone()[0]

        if persisted_writes != succeeded["write"]:
            raise RuntimeError(
                f"Round {round_index} persistence mismatch: {persisted_writes} rows "
                f"persisted for {succeeded['write']} successful writes."
            )

        return {
            "round": round_index,
            "expected": {"operations": expected_operations, "reads": expected_reads, "writes": expected_writes},
            "results": {
                "successful_operations": sum(succeeded.values()),
                "failed_operations": len(errors),
                "successful_reads": succeeded["read"],
                "failed_reads": failed_by_kind["read"],
                "successful_writes": succeeded["write"],
                "failed_writes": failed_by_kind["write"],
                "persisted_writes": persisted_writes,
                "operation_success_rate": sum(succeeded.values()) / expected_operations,
                "read_latency_ms": _latency_summary(latencies["read"]),
                "write_latency_ms": _latency_summary(latencies["write"]),
                "wall_time_seconds": wall_seconds,
                "throughput_operations_per_second": sum(succeeded.values()) / wall_seconds if wall_seconds else 0.0,
                "throughput_writes_per_second": succeeded["write"] / wall_seconds if wall_seconds else 0.0,
            },
            "configuration": {
                "journal_mode": journal_mode,
                "sqlite_busy_timeout_ms": busy_timeout_ms,
            },
            "errors": errors,
        }
    finally:
        settings.database_path = previous_path


def run_benchmark(database_path, workers=4, operations_per_worker=25, rounds=1, read_ratio=0.0):
    """Run independent rounds and return per-round plus aggregate metrics."""
    if workers < 1 or operations_per_worker < 1 or rounds < 1:
        raise ValueError("workers, operations_per_worker and rounds must be positive")
    if not 0.0 <= read_ratio < 1.0:
        raise ValueError("read_ratio must be in the range [0.0, 1.0)")

    base_path = Path(database_path)
    base_path.parent.mkdir(parents=True, exist_ok=True)
    round_reports = []
    all_read_latencies = []
    all_write_latencies = []
    for round_index in range(1, rounds + 1):
        round_path = base_path if rounds == 1 else base_path.with_name(
            f"{base_path.stem}-round-{round_index:03d}{base_path.suffix}"
        )
        if round_path.exists():
            raise FileExistsError(f"Refusing to overwrite existing benchmark database: {round_path}")
        report = _run_round(round_path, workers, operations_per_worker, read_ratio, round_index)
        round_reports.append(report)
        # Retain per-operation latency internally for aggregate percentiles by re-running
        # summaries from each round's distributions is not mathematically valid; the
        # round summaries therefore remain the authoritative latency evidence.
        all_read_latencies.append(report["results"]["read_latency_ms"]["median"])
        all_write_latencies.append(report["results"]["write_latency_ms"]["median"])

    successful = sum(r["results"]["successful_operations"] for r in round_reports)
    expected = sum(r["expected"]["operations"] for r in round_reports)
    writes = sum(r["results"]["successful_writes"] for r in round_reports)
    expected_writes = sum(r["expected"]["writes"] for r in round_reports)
    reads = sum(r["results"]["successful_reads"] for r in round_reports)
    expected_reads = sum(r["expected"]["reads"] for r in round_reports)
    wall_seconds = sum(r["results"]["wall_time_seconds"] for r in round_reports)
    commit, commit_source = _commit_provenance()
    return {
        "schema_version": 2,
        "benchmark": "aethron_sqlite_contention",
        "workload": "mixed_read_write" if read_ratio else "write_only",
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
            "operations_per_worker_per_round": operations_per_worker,
            "rounds": rounds,
            "read_ratio_per_worker": read_ratio,
            "expected_operations": expected,
            "expected_reads": expected_reads,
            "expected_writes": expected_writes,
            "busy_timeout_seconds": database.DB_BUSY_TIMEOUT_SECONDS,
        },
        "aggregate": {
            "successful_operations": successful,
            "failed_operations": expected - successful,
            "successful_reads": reads,
            "successful_writes": writes,
            "persisted_writes": sum(r["results"]["persisted_writes"] for r in round_reports),
            "operation_success_rate": successful / expected,
            "read_success_rate": reads / expected_reads if expected_reads else None,
            "write_success_rate": writes / expected_writes if expected_writes else None,
            "total_round_wall_time_seconds": wall_seconds,
            "throughput_operations_per_second": successful / wall_seconds if wall_seconds else 0.0,
            "throughput_writes_per_second": writes / wall_seconds if wall_seconds else 0.0,
            "round_median_read_latency_ms": _latency_summary([v for v in all_read_latencies if v is not None]),
            "round_median_write_latency_ms": _latency_summary([v for v in all_write_latencies if v is not None]),
        },
        "rounds": round_reports,
        "limitations": [
            "Single-process thread contention against independent local SQLite database files per round.",
            "Synthetic SELECT COUNT and INSERT operations do not represent the application's full workload.",
            "Per-round latency percentiles are based on operation samples; aggregate round-median summaries describe variation between rounds, not pooled operation latency.",
            "Results depend on filesystem, operating system, SQLite build and machine load.",
            "Use multiple rounds and compare write-only with mixed workloads before making capacity claims.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--operations-per-worker", type=int, default=25)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--read-ratio", type=float, default=0.0,
                        help="Fraction of operations per worker reserved for reads; 0.2 means 20%% reads.")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="aethron-db-benchmark-") as directory:
        report = run_benchmark(
            Path(directory) / "benchmark.db",
            workers=args.workers,
            operations_per_worker=args.operations_per_worker,
            rounds=args.rounds,
            read_ratio=args.read_ratio,
        )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["aggregate"]["failed_operations"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
