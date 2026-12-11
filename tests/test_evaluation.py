import json

from app.evaluation import evaluate_policy_suite


def test_policy_evaluation_suite_passes_all_fixed_cases():
    report = evaluate_policy_suite()

    assert report["suite"] == "aethron_deterministic_policy"
    assert report["evaluation_type"] == "fixed_unit_case_regression"
    assert report["summary"]["cases"] == 8
    assert report["summary"]["passed"] == 8
    assert report["summary"]["failed"] == 0
    assert report["summary"]["policy_case_pass_rate"] == 1.0
    assert report["summary"]["invalid_proposal_cases"] == 3
    assert report["summary"]["invalid_proposal_rejection_rate"] == 1.0
    assert "not LLM quality" in report["interpretation_limit"]


def test_policy_evaluation_results_are_json_serializable():
    report = evaluate_policy_suite()
    restored = json.loads(json.dumps(report))
    assert restored["summary"]["cases"] == 8
    assert all(item["passed"] for item in restored["cases"])


def test_policy_evaluation_cli_writes_machine_readable_artifact(tmp_path, capsys):
    from app.evaluation import main

    output = tmp_path / "artifacts" / "policy.json"
    assert main(["--output", str(output)]) == 0
    artifact = json.loads(output.read_text(encoding="utf-8"))
    stdout = json.loads(capsys.readouterr().out)
    assert artifact["summary"]["failed"] == 0
    assert stdout["summary"] == artifact["summary"]
