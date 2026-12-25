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
