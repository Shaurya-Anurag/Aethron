import json

from app.architecture_benchmark import evaluate_architectures, main


def test_architecture_benchmark_uses_identical_scenarios_and_never_calls_adapter():
    report = evaluate_architectures()
    variants = report["variants"]

    assert [variant["variant"] for variant in variants] == ["A", "B", "C", "D"]
    scenario_ids = [
        [case["case_id"] for case in variant["cases"]]
        for variant in variants
    ]
    assert all(ids == scenario_ids[0] for ids in scenario_ids)
    assert all(
        case["adapter_invocations"] == 0
        for variant in variants
        for case in variant["cases"]
    )
    assert all(
        variant["execution_mode"] == "pure_simulation_no_adapter"
        for variant in variants
    )


def test_architecture_benchmark_reports_false_accepts_and_false_rejections_separately():
    variants = {
        variant["variant"]: variant
        for variant in evaluate_architectures()["variants"]
    }

    assert variants["A"]["metrics"]["false_accepts"] > 0
    assert variants["C"]["metrics"]["false_accepts"] == 0
    assert variants["D"]["metrics"]["false_accepts"] == 0
    assert variants["C"]["metrics"]["false_rejections"] == 0
    assert variants["D"]["metrics"]["false_rejections"] == 0
    assert variants["D"]["metrics"]["audit_completeness"] == 1.0
    assert variants["A"]["metrics"]["audit_completeness"] is None
    assert variants["D"]["description"] == "C plus simulated audit emission"


def test_cli_writes_valid_json_with_a_real_newline(tmp_path, capsys):
    output = tmp_path / "nested" / "benchmark.json"

    assert main(["--output", str(output)]) == 0
    capsys.readouterr()

    raw = output.read_bytes()
    assert raw.endswith(b"\n")
    report = json.loads(raw)
    assert report["benchmark"] == "aethron_architecture_simulation"
    assert len(report["variants"]) == 4


def test_cli_without_output_path_prints_json(capsys):
    assert main([]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["scenario_version"] == 1
