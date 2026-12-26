import json

import pytest

from app.database_benchmark import main, run_benchmark


def test_sqlite_write_benchmark_accounts_for_every_write(tmp_path):
    report = run_benchmark(tmp_path / "write.db", workers=3, operations_per_worker=4)

    assert report["schema_version"] == 2
    assert report["workload"] == "write_only"
    assert report["configuration"]["expected_operations"] == 12
    assert report["aggregate"]["successful_operations"] == 12
    assert report["aggregate"]["failed_operations"] == 0
    assert report["aggregate"]["successful_writes"] == 12
    assert report["aggregate"]["persisted_writes"] == 12
    assert report["aggregate"]["write_success_rate"] == 1.0
    assert len(report["rounds"]) == 1
    assert report["rounds"][0]["results"]["write_latency_ms"]["count"] == 12
    assert report["environment"]["commit_source"] in {
        "GITHUB_SHA", "git_rev_parse_HEAD", "AETHRON_COMMIT", "unavailable"
    }


def test_sqlite_benchmark_runs_independent_rounds(tmp_path):
    report = run_benchmark(
        tmp_path / "repeated.db", workers=2, operations_per_worker=5, rounds=3
    )

    assert len(report["rounds"]) == 3
    assert [item["round"] for item in report["rounds"]] == [1, 2, 3]
    assert report["aggregate"]["successful_writes"] == 30
    assert report["aggregate"]["persisted_writes"] == 30
    assert report["aggregate"]["write_success_rate"] == 1.0
    assert len(list(tmp_path.glob("repeated-round-*.db"))) == 3
    assert report["aggregate"]["round_median_write_latency_ms"]["count"] == 3


def test_sqlite_benchmark_mixed_read_write_accounts_for_both_kinds(tmp_path):
    report = run_benchmark(
        tmp_path / "mixed.db", workers=2, operations_per_worker=10,
        rounds=2, read_ratio=0.3,
    )

    assert report["workload"] == "mixed_read_write"
    assert report["aggregate"]["successful_reads"] == 12
    assert report["aggregate"]["successful_writes"] == 28
    assert report["aggregate"]["persisted_writes"] == 28
    assert report["aggregate"]["read_success_rate"] == 1.0
    assert report["aggregate"]["write_success_rate"] == 1.0
    for item in report["rounds"]:
        assert item["results"]["read_latency_ms"]["count"] == 6
        assert item["results"]["write_latency_ms"]["count"] == 14


@pytest.mark.parametrize(
    "kwargs",
    [
        {"workers": 0},
        {"operations_per_worker": 0},
        {"rounds": 0},
        {"read_ratio": -0.1},
        {"read_ratio": 1.0},
    ],
)
def test_sqlite_benchmark_rejects_invalid_configuration(tmp_path, kwargs):
    with pytest.raises(ValueError):
        run_benchmark(tmp_path / "invalid.db", **kwargs)


def test_sqlite_benchmark_does_not_overwrite_existing_database(tmp_path):
    path = tmp_path / "existing.db"
    path.write_bytes(b"preserve")
    with pytest.raises(FileExistsError):
        run_benchmark(path)
    assert path.read_bytes() == b"preserve"


def test_sqlite_concurrency_benchmark_cli_writes_json(tmp_path, capsys):
    output = tmp_path / "database-benchmark.json"
    assert main([
        "--workers", "2", "--operations-per-worker", "3",
        "--rounds", "2", "--read-ratio", "0.333333",
        "--output", str(output),
    ]) == 0
    saved = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert saved["aggregate"]["persisted_writes"] == 8
    assert saved["aggregate"] == printed["aggregate"]
    assert output.read_bytes().endswith(b"\\n")
