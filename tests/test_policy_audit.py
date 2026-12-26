import pytest
from pydantic import ValidationError

from app.models import ActionProposal
from app.policy_audit import build_allow_record, build_deny_record


def test_action_proposal_rejects_unexpected_fields():
    with pytest.raises(ValidationError):
        ActionProposal.model_validate({
            "action": "discover_services",
            "target": "127.0.0.1",
            "rationale": "inspect lab",
            "execute_shell": "whoami",
        })


def test_action_proposal_enforces_field_bounds():
    with pytest.raises(ValidationError):
        ActionProposal.model_validate({
            "action": "discover_services",
            "target": "127.0.0.1",
            "rationale": "x" * 1001,
        })


def test_policy_allow_record_is_deterministic_and_contains_rule():
    proposal = ActionProposal(
        action="discover_services",
        target="127.0.0.1",
        rationale="planner text is not the authorization decision",
    )
    first = build_allow_record(proposal, ["127.0.0.1"], [])
    second = build_allow_record(proposal, ["127.0.0.1"], [])

    assert first == second
    assert first["decision"] == "allow"
    assert first["policy_engine"] == "aethron.deterministic.v1"
    assert first["rule"] == (
        "action_allowlisted_target_in_inventory_and_not_previously_observed"
    )
    assert len(first["inventory_sha256"]) == 64
    assert "rationale" not in first



def test_policy_deny_record_is_structured_and_excludes_untrusted_content():
    record = build_deny_record(
        ["127.0.0.1", "127.0.0.2"],
        [{"address": "127.0.0.1", "ports": []}],
        reason="proposal_validation_rejected",
        error_type="PermissionError",
        target="192.0.2.99",
        action="discover_services",
    )

    assert record["decision"] == "deny"
    assert record["reason"] == "proposal_validation_rejected"
    assert record["error_type"] == "PermissionError"
    assert record["target"] == "192.0.2.99"
    assert record["action"] == "discover_services"
    assert record["inventory_size"] == 2
    assert record["observed_target_count"] == 1
    assert len(record["inventory_sha256"]) == 64
    assert "rationale" not in record
    assert "planner_output" not in record
