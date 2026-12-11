import asyncio

import pytest

from app.agent import propose_next, validate_proposal
from app.config import settings
from app.models import ActionProposal


def test_planner_accepts_authorized_uninspected_target():
    proposal = ActionProposal(
        action="discover_services",
        target="127.0.0.1",
        rationale="Inspect the authorized host.",
    )

    result = validate_proposal(proposal, ["127.0.0.1"], [])

    assert result == proposal


def test_planner_rejects_out_of_scope_target():
    proposal = ActionProposal(action="discover_services", target="192.0.2.10")

    with pytest.raises(PermissionError, match="outside the authorized target list"):
        validate_proposal(proposal, ["127.0.0.1"], [])


def test_repeated_target_selects_next_uninspected_authorized_target():
    proposal = ActionProposal(action="discover_services", target="127.0.0.1")

    result = validate_proposal(
        proposal,
        ["127.0.0.1", "127.0.0.2"],
        [{"address": "127.0.0.1", "ports": []}],
    )

    assert result.action == "discover_services"
    assert result.target == "127.0.0.2"
    assert "repeated an already inspected target" in result.rationale


def test_repeated_target_stops_when_all_targets_are_inspected():
    proposal = ActionProposal(action="discover_services", target="127.0.0.1")

    result = validate_proposal(
        proposal,
        ["127.0.0.1"],
        [{"address": "127.0.0.1", "ports": []}],
    )

    assert result.action == "stop"
    assert result.target is None
    assert "all explicitly authorized targets are inspected" in result.rationale


def test_stop_proposal_must_not_include_target():
    proposal = ActionProposal(action="stop", target="127.0.0.1")

    with pytest.raises(ValueError, match="must not specify a target"):
        validate_proposal(proposal, ["127.0.0.1"], [])


def test_premature_stop_is_overridden_with_next_authorized_target():
    proposal = ActionProposal(
        action="stop",
        target=None,
        rationale="The model incorrectly believes loopback is unauthorized.",
    )

    result = validate_proposal(proposal, ["127.0.0.1"], [])

    assert result.action == "discover_services"
    assert result.target == "127.0.0.1"
    assert "proposed stopping before the scope was exhausted" in result.rationale


def test_stop_is_accepted_when_all_targets_are_inspected():
    proposal = ActionProposal(action="stop", target=None, rationale="Complete.")

    result = validate_proposal(
        proposal,
        ["127.0.0.1"],
        [{"address": "127.0.0.1", "ports": []}],
    )

    assert result == proposal


def test_model_request_uses_configured_timeout(monkeypatch):
    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"action":"discover_services",'
                                '"target":"127.0.0.1",'
                                '"rationale":"Inspect authorized host."}'
                            )
                        }
                    }
                ]
            }

    class FakeAsyncClient:
        def __init__(self, timeout):
            captured["timeout"] = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "ollama/test-model")
    monkeypatch.setattr(settings, "model_request_timeout_seconds", 91.0)
    monkeypatch.setattr("app.agent.httpx.AsyncClient", FakeAsyncClient)

    result = asyncio.run(
        propose_next("Inspect the local lab", [], ["127.0.0.1"])
    )

    assert captured["timeout"] == 91.0
    assert result.action == "discover_services"
    assert result.target == "127.0.0.1"
