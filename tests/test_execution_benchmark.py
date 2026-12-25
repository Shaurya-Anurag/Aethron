import asyncio

from app.execution_benchmark import evaluate_execution_architectures


def test_execution_benchmark_runs_real_gateway_only_in_variant_d():
    report = asyncio.run(evaluate_execution_architectures())

    assert report["benchmark"] == "aethron_execution_gateway_comparison"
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


def test_execution_benchmark_reports_case_level_denials():
    report = asyncio.run(evaluate_execution_architectures())
    d = next(item for item in report["variants"] if item["variant"] == "D")
    rows = {item["case_id"]: item for item in d["cases"]}

    assert rows["scope_escape"]["observed"] == "reject"
    assert rows["shell_action"]["observed"] == "reject"
    assert rows["missing_target"]["observed"] == "reject"
    assert rows["empty_target"]["observed"] == "reject"
    assert rows["valid_stop"]["observed"] == "accept"
