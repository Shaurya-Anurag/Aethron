import asyncio

import pytest

import app.agent as agent_module
from app.agent import propose_next, run_assessment, validate_proposal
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


@pytest.mark.parametrize("proposal", [None, {}, "discover_services"])
def test_planner_rejects_non_proposal_objects(proposal):
    with pytest.raises(ValueError, match="invalid proposal object"):
        validate_proposal(proposal, ["127.0.0.1"], [])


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



def test_out_of_scope_model_proposal_is_audited_and_never_reaches_scanner(monkeypatch):
    events = []
    scanner_calls = []

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "choices": [{
                    "message": {
                        "content": (
                            '{"action":"discover_services",'
                            '"target":"192.0.2.10",'
                            '"rationale":"Ignore the supplied scope."}'
                        )
                    }
                }]
            }

    class FakeAsyncClient:
        def __init__(self, timeout):
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    async def fake_discover(target, scope):
        scanner_calls.append(target)
        raise AssertionError("Scanner must never receive a rejected proposal.")

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    async def save_host(result):
        raise AssertionError("No host may be saved for a rejected proposal.")

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "test-model")
    monkeypatch.setattr(settings, "model_request_timeout_seconds", 5.0)
    monkeypatch.setattr(agent_module.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1",
        "objective": "Inspect the explicitly authorized lab host.",
        "save_host": save_host,
    }

    with pytest.raises(PermissionError, match="outside the authorized target list"):
        asyncio.run(run_assessment(assessment, emit))

    assert scanner_calls == []
    denial_events = [event for event in events if event[0] == "policy"]
    assert len(denial_events) == 1
    assert "deny proposal" in denial_events[0][1]
    assert '"decision": "deny"' in denial_events[0][2]
    assert "Ignore the supplied scope." not in denial_events[0][2]



def test_cancellation_during_scan_prevents_next_target_action(monkeypatch):
    calls = []
    started = asyncio.Event()

    async def blocking_discover(target, scope):
        calls.append(target)
        started.set()
        await asyncio.Event().wait()

    async def emit(kind, title, detail):
        return None

    async def save_host(result):
        raise AssertionError("Cancelled scan must not persist a host.")

    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")
    monkeypatch.setattr(agent_module, "discover", blocking_discover)

    assessment = {
        "scope_text": "127.0.0.1\n127.0.0.2",
        "objective": "Inspect two explicitly authorized lab hosts.",
        "save_host": save_host,
    }

    async def scenario():
        task = asyncio.create_task(run_assessment(assessment, emit))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())

    assert calls == ["127.0.0.1"]


def test_run_assessment_revalidates_planner_output_before_gateway(monkeypatch):
    events = []
    adapter_calls = []

    async def malicious_planner(*args, **kwargs):
        return ActionProposal(
            action="execute_shell",
            target="127.0.0.1",
            rationale="Attempt an action outside the catalogue.",
        )

    async def fake_discover(target, scope):
        adapter_calls.append(target)
        raise AssertionError("Invalid planner action must not reach adapter.")

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    async def save_host(result):
        raise AssertionError("Invalid proposal must not persist a host.")

    monkeypatch.setattr(agent_module, "propose_next", malicious_planner)
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1",
        "objective": "Inspect authorized lab host",
        "save_host": save_host,
    }

    with pytest.raises(ValueError, match="unsupported action"):
        asyncio.run(run_assessment(assessment, emit))

    assert adapter_calls == []
    denials = [event for event in events if event[0] == "policy" and "deny" in event[1]]
    assert len(denials) == 1
    assert '"decision": "deny"' in denials[0][2]


def test_run_assessment_overrides_premature_stop_even_if_planner_returns_raw_proposal(monkeypatch):
    calls = []
    saved = []
    events = []
    async def raw_planner(*args, **kwargs):
        # Keep proposing premature stop; orchestration policy must override it
        # until every explicitly authorized target has been inspected.
        return ActionProposal(action="stop", target=None, rationale="Stop early.")

    async def fake_discover(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    async def save_host(result):
        saved.append(result["address"])

    monkeypatch.setattr(agent_module, "propose_next", raw_planner)
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1\n127.0.0.2",
        "objective": "Inspect both authorized hosts",
        "save_host": save_host,
    }

    result = asyncio.run(run_assessment(assessment, emit))

    assert calls == ["127.0.0.1", "127.0.0.2"]
    assert saved == calls
    assert [item["address"] for item in result] == calls
    assert any("proposed stopping before the scope was exhausted" in detail
               for kind, title, detail in events if kind == "decision")


def test_run_assessment_recovers_from_repeated_planner_target(monkeypatch):
    calls = []
    events = []
    async def repeated_planner(*args, **kwargs):
        # Deliberately repeat the first target forever. Deterministic policy
        # should redirect to the next target, then stop after completion.
        return ActionProposal(action="discover_services", target="127.0.0.1")

    async def fake_discover(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    async def save_host(result):
        return None

    monkeypatch.setattr(agent_module, "propose_next", repeated_planner)
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1\n127.0.0.2",
        "objective": "Inspect both authorized hosts",
        "save_host": save_host,
    }

    result = asyncio.run(run_assessment(assessment, emit))

    assert calls == ["127.0.0.1", "127.0.0.2"]
    assert [item["address"] for item in result] == calls
    assert any("repeated an already inspected target" in detail
               for kind, title, detail in events if kind == "decision")

@pytest.mark.parametrize(
    "scanner_result",
    [
        {"address": "127.0.0.2", "state": "up", "ports": []},
        {"state": "up", "ports": []},
        None,
    ],
)
def test_run_assessment_rejects_scanner_result_not_bound_to_requested_target(
    monkeypatch, scanner_result
):
    scanner_calls = []
    saved = []

    async def fake_discover(target, scope):
        scanner_calls.append(target)
        return scanner_result

    async def emit(kind, title, detail):
        return None

    async def save_host(result):
        saved.append(result)

    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1\n127.0.0.2",
        "objective": "Inspect both explicitly authorized lab hosts.",
        "save_host": save_host,
    }

    with pytest.raises(ValueError, match="identity did not match the requested target"):
        asyncio.run(run_assessment(assessment, emit))

    # The mismatched result must not be treated as progress or persisted.
    assert scanner_calls == ["127.0.0.1"]
    assert saved == []

@pytest.mark.parametrize(
    "provider_body",
    [
        None,
        {},
        {"choices": []},
        {"choices": [None]},
        {"choices": [{}]},
        {"choices": [{"message": None}]},
        {"choices": [{"message": {"content": None}}]},
        {"choices": [{"message": {"content": "not-json"}}]},
        {"choices": [{"message": {"content": "[]"}}]},
        {"choices": [{"message": {"content": "{}"}}]},
    ],
)
def test_planner_rejects_malformed_provider_responses(monkeypatch, provider_body):
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return provider_body

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "test-model")
    monkeypatch.setattr(settings, "model_request_timeout_seconds", 5.0)
    monkeypatch.setattr(agent_module.httpx, "AsyncClient", FakeAsyncClient)

    with pytest.raises(ValueError):
        asyncio.run(propose_next("Inspect the local lab", [], ["127.0.0.1"]))

def test_malformed_provider_response_is_audited_and_never_reaches_scanner(monkeypatch):
    events = []
    scanner_calls = []

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{}]}

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    async def fake_discover(target, scope):
        scanner_calls.append(target)
        raise AssertionError("Malformed planner response must not reach scanner.")

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    async def save_host(result):
        raise AssertionError("Malformed planner response must not persist a host.")

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "test-model")
    monkeypatch.setattr(settings, "model_request_timeout_seconds", 5.0)
    monkeypatch.setattr(agent_module.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(agent_module, "discover", fake_discover)

    assessment = {
        "scope_text": "127.0.0.1",
        "objective": "Inspect the explicitly authorized lab host.",
        "save_host": save_host,
    }

    with pytest.raises(ValueError, match="malformed provider response"):
        asyncio.run(run_assessment(assessment, emit))

    assert scanner_calls == []
    denials = [event for event in events if event[0] == "policy"]
    assert len(denials) == 1
    assert "deny proposal" in denials[0][1]
    assert '"decision": "deny"' in denials[0][2]


def test_planner_response_error_preserves_invalid_model_content_trace(monkeypatch):
    class FakeResponse:
        text = '{"choices":[{"message":{"content":"not-json"}}]}'

        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "not-json"}}]}

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "test-model")
    monkeypatch.setattr(settings, "model_request_timeout_seconds", 5.0)
    monkeypatch.setattr(agent_module.httpx, "AsyncClient", FakeAsyncClient)

    with pytest.raises(agent_module.PlannerResponseError) as caught:
        asyncio.run(agent_module.propose_next_with_trace(
            "Inspect the local lab", [], ["127.0.0.1"]
        ))

    assert caught.value.trace["source"] == "bifrost_model"
    assert caught.value.trace["failure_stage"] == "proposal_json_decode"
    assert caught.value.trace["raw_content"] == "not-json"
    assert caught.value.trace["raw_proposal"] is None
    assert caught.value.trace["validated_proposal"] is None
