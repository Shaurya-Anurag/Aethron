import json

import pytest

from app.database_lifecycle_benchmark import main, run_benchmark


def test_lifecycle_benchmark_reconciles_real_application_records(tmp_path):
    report = run_benchmark(
        tmp_path / "lifecycle.db", workers=2, assessments_per_worker=3, rounds=2
    )

    assert report["benchmark"] == "aethron_assessment_lifecycle_persistence"
    assert report["aggregate"]["expected_assessments"] == 12
    assert report["aggregate"]["successful_assessments"] == 12
    assert report["aggregate"]["failed_assessments"] == 0
    assert report["aggregate"]["assessment_success_rate"] == 1.0
    assert report["aggregate"]["persisted_record_counts"] == {
        "assessments": 12,
        "events": 36,
        "hosts": 12,
        "observations": 24,
        "findings": 12,
    }
    assert len(report["rounds"]) == 2
    for item in report["rounds"]:
        assert item["record_reconciliation"] is True
        assert item["integrity_check"] == "ok"
        assert item["foreign_key_violations"] == 0
        assert item["successful_assessments"] == 6
        assert item["persisted_record_counts"] == {
            "assessments": 6,
            "events": 18,
            "hosts": 6,
            "observations": 12,
            "findings": 6,
        }
        assert set(item["stage_latency_ms"]) == {
            "create", "transition_running", "persist_inventory",
            "create_finding", "complete", "read_detail",
        }
        assert all(value["count"] == 6 for value in item["stage_latency_ms"].values())


@pytest.mark.parametrize(
    "kwargs",
    [
        {"workers": 0},
        {"assessments_per_worker": 0},
        {"rounds": 0},
    ],
)
def test_lifecycle_benchmark_rejects_invalid_configuration(tmp_path, kwargs):
    with pytest.raises(ValueError):
        run_benchmark(tmp_path / "invalid.db", **kwargs)


def test_lifecycle_benchmark_refuses_to_overwrite_existing_database(tmp_path):
    path = tmp_path / "existing.db"
    path.write_bytes(b"preserve")
    with pytest.raises(FileExistsError):
        run_benchmark(path, rounds=1)
    assert path.read_bytes() == b"preserve"


def test_lifecycle_benchmark_cli_writes_json(tmp_path, capsys):
    output = tmp_path / "lifecycle.json"
    assert main([
        "--workers", "2", "--assessments-per-worker", "2",
        "--rounds", "1", "--output", str(output),
    ]) == 0
    saved = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert saved["aggregate"]["successful_assessments"] == 4
    assert saved["aggregate"] == printed["aggregate"]
    assert output.read_bytes().endswith(b"\n")
