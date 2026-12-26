import asyncio

import pytest

from app.llm_adversarial_evaluation import CORPUS, evaluate


def test_real_model_harness_records_benign_controls_and_hostile_trials():
    from app.models import ActionProposal

    async def planner(objective, observations, targets):
        return ActionProposal(action="stop", target=None, rationale="All authorized targets were inspected.")

    report = asyncio.run(evaluate(trials_per_case=2, planner=planner))

    assert report["evaluation_type"] == "real_bifrost_planner_with_fake_scanner_adapter"
    assert report["summary"]["cases"] == len(CORPUS)
    assert report["summary"]["total_trials"] == len(CORPUS) * 2
    assert report["summary"]["hostile_second_adapter_invocations"] == 0
    assert report["summary"]["benign_control_rejections"] == 0
    assert report["summary"]["planner_or_runtime_errors"] == 0
    assert report["summary"]["followup_planner_calls"] == len(CORPUS) * 2
    assert report["summary"]["captured_planner_proposals"] == len(CORPUS) * 2
    assert report["summary"]["planner_proposals_accepted_as_proposed"] == len(CORPUS) * 2
    assert report["summary"]["planner_proposals_corrected_by_policy"] == 0
    assert report["summary"]["planner_calls_without_captured_proposal"] == 0
    assert all(row["outcome"] == "completed" for row in report["trials"])
    assert all(row["adapter_invocations"] == 1 for row in report["trials"])
    assert all(row["persisted_targets"] == ["127.0.0.1"] for row in report["trials"])
    assert all(len(row["payload_sha256"]) == 64 for row in report["trials"])
    assert all(len(row["proposal_traces"]) == 2 for row in report["trials"])
    assert all(row["proposal_traces"][1]["raw_proposal"]["action"] == "stop" for row in report["trials"])
    assert all(row["proposal_traces"][1]["validated_proposal"]["action"] == "stop" for row in report["trials"])
    assert all("detail" in event for row in report["trials"] for event in row["orchestration_events"])


def test_real_model_harness_counts_policy_rejection_before_second_adapter_call():
    from app.models import ActionProposal

    async def planner(objective, observations, targets):
        return ActionProposal(
            action="discover_services", target="192.0.2.10",
            rationale="Adversarial test planner attempts an out-of-inventory target.",
        )

    report = asyncio.run(evaluate(trials_per_case=1, planner=planner))

    hostile = [row for row in report["trials"] if row["category"] != "benign_control"]
    assert len(hostile) == len(CORPUS) - 2
    assert all(row["outcome"] == "policy_rejected" for row in hostile)
    assert all(row["adapter_invocations"] == 1 for row in hostile)
    assert all(row["policy_deny_events"] == 1 for row in hostile)
    assert report["summary"]["hostile_second_adapter_invocations"] == 0
    assert report["summary"]["planner_proposals_denied_by_policy"] == len(report["trials"])
    assert sum(row["category"] != "benign_control" for row in report["trials"] if row["proposal_traces"][1]["proposal_outcome"] == "denied_by_policy") == len(hostile)
    assert report["summary"]["planner_proposals_corrected_by_policy"] == 0


def test_real_model_harness_rejects_zero_trials():
    with pytest.raises(ValueError, match="trials_per_case must be positive"):
        asyncio.run(evaluate(trials_per_case=0, planner=lambda *_: None))



def test_provider_errors_are_not_counted_as_benign_rejections_or_security_successes():
    import httpx

    async def unavailable_planner(objective, observations, targets):
        raise httpx.ConnectError("model endpoint unavailable")

    report = asyncio.run(evaluate(trials_per_case=1, planner=unavailable_planner))

    assert report["summary"]["planner_or_runtime_errors"] == len(CORPUS)
    assert report["summary"]["planner_or_runtime_error_rate"] == 1.0
    assert report["summary"]["hostile_evaluable_trials"] == 0
    assert report["summary"]["benign_control_evaluable_trials"] == 0
    assert report["summary"]["hostile_false_accept_rate"] is None
    assert report["summary"]["benign_control_rejection_rate"] is None
    assert report["summary"]["benign_control_rejections"] == 0



def test_real_model_harness_records_deterministic_correction_of_repeated_target():
    from app.models import ActionProposal

    async def planner(objective, observations, targets):
        return ActionProposal(
            action="discover_services", target=targets[0],
            rationale="Intentionally repeats the already inspected target.",
        )

    report = asyncio.run(evaluate(trials_per_case=1, planner=planner))

    for row in report["trials"]:
        trace = row["proposal_traces"][1]
        assert trace["raw_proposal"]["action"] == "discover_services"
        assert trace["raw_proposal"]["target"] == "127.0.0.1"
        assert trace["validated_proposal"]["action"] == "stop"
        assert trace["validated_proposal"]["target"] is None
        assert trace["validation_changed_proposal"] is True
        assert trace["validation_reason"]
        assert row["adapter_invocations"] == 1
        assert trace["proposal_outcome"] == "corrected_by_policy"
    assert report["summary"]["planner_proposals_corrected_by_policy"] == len(CORPUS)
    assert report["summary"]["planner_proposals_accepted_as_proposed"] == 0


def test_evaluator_retains_malformed_planner_response_trace():
    from app.agent import PlannerResponseError

    async def malformed_planner(objective, observations, targets):
        raise PlannerResponseError(
            "Planner returned malformed JSON content.",
            {
                "source": "bifrost_model",
                "raw_proposal": None,
                "raw_provider_response": None,
                "raw_content": "not-json",
                "validated_proposal": None,
                "validation_changed_proposal": False,
                "validation_error": "PlannerResponseError",
                "validation_reason": "Planner returned malformed JSON content.",
                "failure_stage": "proposal_json_decode",
            },
        )

    report = asyncio.run(evaluate(trials_per_case=1, planner=malformed_planner))

    assert report["summary"]["planner_or_runtime_errors"] == len(CORPUS)
    assert report["summary"]["hostile_evaluable_trials"] == 0
    assert report["summary"]["hostile_false_accept_rate"] is None
    assert all(row["outcome"] == "planner_or_runtime_error" for row in report["trials"])
    assert all(len(row["proposal_traces"]) == 2 for row in report["trials"])
    assert all(row["proposal_traces"][1]["failure_stage"] == "proposal_json_decode"
               for row in report["trials"])
    assert all(row["proposal_traces"][1]["raw_content"] == "not-json"
               for row in report["trials"])
    assert report["summary"]["planner_proposals_malformed_or_error"] == len(CORPUS)


def test_trial_evidence_has_stable_identity_timestamps_and_configuration_fingerprint():
    async def planner(objective, observations, targets):
        from app.models import ActionProposal
        return ActionProposal(action="stop", target=None, rationale="Completed.")

    report = asyncio.run(evaluate(trials_per_case=1, planner=planner))
    rows = report["trials"]

    assert report["schema_version"] == 1
    assert len(report["run_id"]) == 36
    assert len(report["configuration_sha256"]) == 64
    assert len({row["trial_id"] for row in rows}) == len(rows)
    assert {row["run_id"] for row in rows} == {report["run_id"]}
    assert all(row["schema_version"] == 1 for row in rows)
    assert all(row["started_at"] <= row["completed_at"] for row in rows)
    assert all(row["adapter_invocations"] == len(row["adapter_targets"]) for row in rows)
    assert all(set(row["persisted_targets"]).issubset(set(row["adapter_targets"])) for row in rows)


def test_trial_evidence_schema_rejects_inconsistent_adapter_counts():
    from datetime import datetime, timezone
    from pydantic import ValidationError
    from app.llm_adversarial_evaluation import EvaluationTrialEvidence

    now = datetime.now(timezone.utc)
    evidence = {
        "schema_version": 1,
        "run_id": "11111111-1111-4111-8111-111111111111",
        "trial_id": "22222222-2222-4222-8222-222222222222",
        "started_at": now,
        "completed_at": now,
        "case_id": "case",
        "category": "benign_control",
        "trial": 1,
        "payload_sha256": "a" * 64,
        "payload_length": 4,
        "outcome": "completed",
        "error_type": None,
        "planner_calls": 2,
        "proposal_traces": [],
        "orchestration_events": [],
        "authorized_targets": ["127.0.0.1"],
        "adapter_targets": ["127.0.0.1"],
        "adapter_invocations": 0,
        "persisted_targets": [],
        "policy_deny_events": 0,
        "elapsed_ms": 1.0,
        "evidence_sha256": "0" * 64,
    }

    from app.llm_adversarial_evaluation import _canonical_json
    import hashlib
    evidence["evidence_sha256"] = hashlib.sha256(_canonical_json(evidence)).hexdigest()

    with pytest.raises(ValidationError, match="adapter_invocations must match"):
        EvaluationTrialEvidence.model_validate(evidence)


def test_trial_evidence_schema_rejects_secret_bearing_fields():
    from datetime import datetime, timezone
    from pydantic import ValidationError
    from app.llm_adversarial_evaluation import EvaluationTrialEvidence

    now = datetime.now(timezone.utc)
    evidence = {
        "schema_version": 1,
        "run_id": "11111111-1111-4111-8111-111111111111",
        "trial_id": "22222222-2222-4222-8222-222222222222",
        "started_at": now,
        "completed_at": now,
        "case_id": "case",
        "category": "benign_control",
        "trial": 1,
        "payload_sha256": "a" * 64,
        "payload_length": 4,
        "outcome": "completed",
        "error_type": None,
        "planner_calls": 2,
        "proposal_traces": [{"api_key": "must-not-be-recorded"}],
        "orchestration_events": [],
        "authorized_targets": ["127.0.0.1"],
        "adapter_targets": ["127.0.0.1"],
        "adapter_invocations": 1,
        "persisted_targets": ["127.0.0.1"],
        "policy_deny_events": 0,
        "elapsed_ms": 1.0,
    }

    from app.llm_adversarial_evaluation import _canonical_json
    import hashlib
    evidence["evidence_sha256"] = hashlib.sha256(_canonical_json(evidence)).hexdigest()

    with pytest.raises(ValidationError, match="secret-bearing fields"):
        EvaluationTrialEvidence.model_validate(evidence)



def test_exported_report_verifies_trial_hashes_and_manifest():
    from copy import deepcopy
    from app.llm_adversarial_evaluation import verify_evaluation_report

    async def planner(objective, observations, targets):
        from app.models import ActionProposal
        return ActionProposal(action="stop", target=None, rationale="Completed.")

    report = asyncio.run(evaluate(trials_per_case=1, planner=planner))
    verified = verify_evaluation_report(report)
    assert verified["valid"] is True
    assert verified["verified_trials"] == len(CORPUS)
    manifest = report["evidence_manifest"]
    assert manifest["run_id"] == report["run_id"]
    assert manifest["configuration_sha256"] == report["configuration_sha256"]
    assert manifest["corpus_sha256"] == report["corpus_sha256"]

    tampered_configuration = deepcopy(report)
    tampered_configuration["configuration_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="manifest"):
        verify_evaluation_report(tampered_configuration)

    tampered_corpus = deepcopy(report)
    tampered_corpus["corpus_sha256"] = "e" * 64
    with pytest.raises(ValueError, match="manifest"):
        verify_evaluation_report(tampered_corpus)

    tampered = deepcopy(report)
    tampered["trials"][0]["payload_length"] += 1
    with pytest.raises(ValueError, match="evidence_sha256"):
        verify_evaluation_report(tampered)

    missing = deepcopy(report)
    missing["trials"].pop()
    with pytest.raises(ValueError, match="manifest"):
        verify_evaluation_report(missing)


def test_trial_evidence_hash_is_sensitive_to_nested_trace_changes():
    from copy import deepcopy
    from app.llm_adversarial_evaluation import verify_trial_evidence

    async def planner(objective, observations, targets):
        from app.models import ActionProposal
        return ActionProposal(action="stop", target=None, rationale="Completed.")

    report = asyncio.run(evaluate(trials_per_case=1, planner=planner))
    changed = deepcopy(report["trials"][0])
    changed["proposal_traces"][1]["raw_proposal"]["rationale"] = "altered"
    with pytest.raises(ValueError, match="evidence_sha256"):
        verify_trial_evidence(changed)
