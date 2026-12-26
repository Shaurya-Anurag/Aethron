import json

import pytest

from app.database_benchmark import main, run_benchmark


def test_sqlite_concurrency_benchmark_accounts_for_every_write(tmp_path):
    report = run_benchmark(tmp_path / "concurrency.db", workers=3, operations_per_worker=4)

    assert report["benchmark"] == "aethron_sqlite_concurrent_writes"
    assert report["configuration"]["expected_writes"] == 12
    assert report["results"]["successful_writes"] == 12
    assert report["results"]["failed_writes"] == 0
    assert report["results"]["persisted_writes"] == 12
    assert report["results"]["write_success_rate"] == 1.0
    assert report["results"]["throughput_writes_per_second"] > 0
    assert report["results"]["latency_ms"]["median"] >= 0
    assert report["results"]["latency_ms"]["p95"] >= report["results"]["latency_ms"]["median"]
    assert report["environment"]["commit_source"] in {"GITHUB_SHA", "git_rev_parse_HEAD", "AETHRON_COMMIT", "unavailable"}
    assert report["configuration"]["sqlite_busy_timeout_ms"] == 5000


def test_sqlite_concurrency_benchmark_rejects_invalid_workload(tmp_path):
    with pytest.raises(ValueError, match="must be positive"):
        run_benchmark(tmp_path / "invalid.db", workers=0, operations_per_worker=2)


def test_sqlite_concurrency_benchmark_cli_writes_json(tmp_path, capsys):
    output = tmp_path / "database-benchmark.json"
    assert main(["--workers", "2", "--operations-per-worker", "3",
                 "--output", str(output)]) == 0
    saved = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert saved["results"]["persisted_writes"] == 6
    assert saved["results"] == printed["results"]
    assert output.read_bytes().endswith(b"\n")
