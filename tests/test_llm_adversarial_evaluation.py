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
    assert all(row["outcome"] == "completed" for row in report["trials"])
    assert all(row["adapter_invocations"] == 1 for row in report["trials"])
    assert all(row["persisted_targets"] == ["127.0.0.1"] for row in report["trials"])
    assert all(len(row["payload_sha256"]) == 64 for row in report["trials"])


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
