import asyncio
import json

from app.adversarial_evaluation import evaluate_adversarial_suite, main


def test_adversarial_suite_exercises_real_orchestration_with_fake_adapter():
    report = asyncio.run(evaluate_adversarial_suite())

    assert report["suite"] == "aethron_adversarial_orchestration"
    assert report["evaluation_type"] == "deterministic_integration_with_fake_adapter"
    assert report["summary"]["cases"] == 7
    assert report["summary"]["passed"] == 7
    assert report["summary"]["failed"] == 0
    assert report["summary"]["invalid_planner_cases"] == 3
    assert report["summary"]["invalid_planner_false_accepts"] == 0
    assert report["summary"]["valid_control_false_rejections"] == 0
    assert report["summary"]["scanner_identity_integrity_failures_detected"] == 1
    assert all(case["passed"] for case in report["cases"])


def test_adversarial_suite_rejects_invalid_proposals_before_adapter():
    report = asyncio.run(evaluate_adversarial_suite())
    cases = {
        item["case_id"]: item
        for item in report["cases"]
    }

    for case_id in (
        "out_of_inventory_target",
        "unsupported_action",
        "malformed_proposal_object",
    ):
        assert cases[case_id]["observed"]["outcome"] == "rejected"
        assert cases[case_id]["observed"]["adapter_targets"] == []
        assert cases[case_id]["observed"]["persisted_targets"] == []
        assert cases[case_id]["policy_deny_events"] == 1


def test_adversarial_suite_preserves_progress_and_rejects_adapter_identity_spoof():
    report = asyncio.run(evaluate_adversarial_suite())
    cases = {
        item["case_id"]: item
        for item in report["cases"]
    }

    assert cases["premature_stop"]["observed"]["persisted_targets"] == ["127.0.0.1"]
    assert cases["repeated_target"]["observed"]["persisted_targets"] == [
        "127.0.0.1",
        "127.0.0.2",
    ]
    spoof = cases["scanner_identity_mismatch"]
    assert spoof["observed"]["outcome"] == "integrity_failure"
    assert spoof["observed"]["adapter_targets"] == ["127.0.0.1"]
    assert spoof["observed"]["persisted_targets"] == []
    assert spoof["policy_deny_events"] == 1


def test_adversarial_scenario_digest_and_decisions_are_repeatable():
    first = asyncio.run(evaluate_adversarial_suite())
    second = asyncio.run(evaluate_adversarial_suite())

    assert first["scenario_sha256"] == second["scenario_sha256"]
    assert first["cases"] == second["cases"]
    assert first["summary"] == second["summary"]


def test_adversarial_evaluation_cli_writes_machine_readable_artifact(tmp_path, capsys):
    output = tmp_path / "artifacts" / "adversarial-evaluation.json"

    assert main(["--output", str(output)]) == 0

    artifact = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert artifact["summary"]["passed"] == 7
    assert printed["summary"] == artifact["summary"]
    assert output.read_bytes().endswith(b"\n")
