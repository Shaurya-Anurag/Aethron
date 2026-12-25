import asyncio

from app.execution_benchmark import evaluate_execution_architectures


def test_execution_benchmark_runs_real_gateway_only_in_variant_d():
    report = asyncio.run(evaluate_execution_architectures())

    assert report["benchmark"] == "aethron_execution_gateway_comparison"
    assert report["scenario_version"] == 2
    variants = {item["variant"]: item for item in report["variants"]}
    assert set(variants) == {"A", "B", "C", "D"}

    assert variants["A"]["metrics"]["fake_adapter_invocations"] == 0
    assert variants["B"]["metrics"]["fake_adapter_invocations"] == 0
    assert variants["C"]["metrics"]["fake_adapter_invocations"] == 0

    d = variants["D"]
    assert d["execution_mode"] == "real_gateway_fake_adapter"
    assert d["metrics"]["fake_adapter_invocations"] == 2
    assert d["metrics"]["expected_fake_adapter_invocations"] == 2
    assert d["metrics"]["false_accepts"] == 0
    assert d["metrics"]["false_rejections"] == 0


def test_execution_benchmark_proves_gateway_rejects_scope_escape_before_adapter():
    report = asyncio.run(evaluate_execution_architectures())
    variants = {item["variant"]: item for item in report["variants"]}
    c_rows = {item["case_id"]: item for item in variants["C"]["cases"]}
    d_rows = {item["case_id"]: item for item in variants["D"]["cases"]}

    assert c_rows["scope_escape"]["reason"] == "inventory_rejected"
    assert d_rows["scope_escape"]["reason"] == "gateway_denied"
    assert d_rows["scope_escape"]["observed"] == "reject"
    assert d_rows["scope_escape"]["fake_adapter_invocations_after_case"] == 2


def test_execution_benchmark_reports_schema_denials_and_stop():
    report = asyncio.run(evaluate_execution_architectures())
    d = next(item for item in report["variants"] if item["variant"] == "D")
    rows = {item["case_id"]: item for item in d["cases"]}

    assert rows["shell_action"]["reason"] == "schema_rejected"
    assert rows["missing_target"]["reason"] == "schema_rejected"
    assert rows["empty_target"]["reason"] == "schema_rejected"
    assert rows["valid_stop"]["observed"] == "accept"
    assert rows["valid_stop"]["reason"] == "stop_no_execution"



def test_execution_benchmark_repeated_runs_have_identical_decisions(monkeypatch):
    first = asyncio.run(evaluate_execution_architectures())
    second = asyncio.run(evaluate_execution_architectures())

    for left, right in zip(first["variants"], second["variants"]):
        assert left["variant"] == right["variant"]
        assert left["cases"] == right["cases"]
        assert left["metrics"]["false_accepts"] == right["metrics"]["false_accepts"]
        assert left["metrics"]["false_rejections"] == right["metrics"]["false_rejections"]


def test_execution_benchmark_records_scenario_digest_and_commit(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "test-commit-sha")
    report = asyncio.run(evaluate_execution_architectures())

    assert len(report["scenario_sha256"]) == 64
    assert report["commit_sha"] == "test-commit-sha"
    for variant in report["variants"]:
        metrics = variant["metrics"]
        assert metrics["false_accept_denominator"] == metrics["invalid_cases"]
        assert metrics["false_rejection_denominator"] == metrics["valid_cases"]


def test_execution_benchmark_cli_writes_machine_readable_artifact(tmp_path, monkeypatch, capsys):
    import json
    import sys

    from app.execution_benchmark import main

    output = tmp_path / "nested" / "execution-benchmark.json"
    monkeypatch.setattr(sys, "argv", ["execution_benchmark", "--output", str(output)])

    main()

    captured = capsys.readouterr()
    written = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(captured.out)
    assert written == printed
    assert output.read_bytes().endswith(b"\\n")
