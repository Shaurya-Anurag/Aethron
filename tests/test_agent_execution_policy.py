import asyncio

import httpx
import pytest

from app.agent import propose_next, run_assessment
from app.config import settings
from app.models import ActionProposal


def test_planner_uses_deterministic_fallback_when_bifrost_is_unconfigured(monkeypatch):
    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")

    result = asyncio.run(
        propose_next("Inventory lab", [], ["127.0.0.1", "127.0.0.2"])
    )

    assert result.action == "discover_services"
    assert result.target == "127.0.0.1"
    assert "deterministic planner" in result.rationale


def test_planner_fallback_stops_after_all_targets_are_observed(monkeypatch):
    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")

    result = asyncio.run(
        propose_next(
            "Inventory lab",
            [{"address": "127.0.0.1", "ports": []}],
            ["127.0.0.1"],
        )
    )

    assert result.action == "stop"
    assert result.target is None


def test_planner_propagates_malformed_model_json(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "{not-json"}}]}

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            return FakeResponse()

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "ollama/test-model")
    monkeypatch.setattr("app.agent.httpx.AsyncClient", FakeAsyncClient)

    with pytest.raises(ValueError):
        asyncio.run(propose_next("Inventory lab", [], ["127.0.0.1"]))


def test_planner_propagates_model_gateway_transport_errors(monkeypatch):
    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            request = httpx.Request("POST", "http://bifrost.test/v1/chat/completions")
            raise httpx.ConnectError("gateway unavailable", request=request)

    monkeypatch.setattr(settings, "bifrost_base_url", "http://bifrost.test/v1")
    monkeypatch.setattr(settings, "bifrost_model", "ollama/test-model")
    monkeypatch.setattr("app.agent.httpx.AsyncClient", FakeAsyncClient)

    with pytest.raises(httpx.ConnectError, match="gateway unavailable"):
        asyncio.run(propose_next("Inventory lab", [], ["127.0.0.1"]))


def test_run_assessment_scans_each_explicit_target_and_persists_observations(monkeypatch):
    import app.agent as agent

    monkeypatch.setattr(settings, "bifrost_base_url", "")
    monkeypatch.setattr(settings, "bifrost_model", "")
    scanned = []
    saved = []
    events = []

    async def fake_discover(target, scope):
        scanned.append(target)
        return {"address": target, "state": "up", "ports": []}

    async def save_host(result):
        saved.append(result["address"])

    async def emit(kind, title, detail):
        events.append((kind, title, detail))

    monkeypatch.setattr(agent, "discover", fake_discover)
    assessment = {
        "scope_text": "127.0.0.2\n127.0.0.1",
        "objective": "Inventory explicit local targets",
        "save_host": save_host,
    }

    result = asyncio.run(run_assessment(assessment, emit))

    assert scanned == ["127.0.0.1", "127.0.0.2"]
    assert saved == scanned
    assert [item["address"] for item in result] == scanned
    assert any(title == "Assessment pass complete" for _, title, _ in events)


def test_run_assessment_rejects_cidr_before_planner_or_scanner(monkeypatch):
    import app.agent as agent

    async def forbidden(*args, **kwargs):
        raise AssertionError("CIDR ranges must be rejected before planning or scanning.")

    monkeypatch.setattr(agent, "propose_next", forbidden)
    monkeypatch.setattr(agent, "discover", forbidden)

    assessment = {
        "scope_text": "192.168.1.0/24",
        "objective": "Do not expand ranges",
        "save_host": forbidden,
    }

    with pytest.raises(ValueError, match="live scanning requires explicit target IPs"):
        asyncio.run(run_assessment(assessment, forbidden))


def test_run_assessment_enforces_maximum_explicit_target_count(monkeypatch):
    import app.agent as agent

    monkeypatch.setattr(settings, "max_scan_targets", 1)

    async def forbidden(*args, **kwargs):
        raise AssertionError("Planner and scanner must not run over target limit.")

    monkeypatch.setattr(agent, "propose_next", forbidden)
    monkeypatch.setattr(agent, "discover", forbidden)

    assessment = {
        "scope_text": "127.0.0.1\n127.0.0.2",
        "objective": "Enforce configured target limit",
        "save_host": forbidden,
    }

    with pytest.raises(ValueError, match="exceeds MAX_SCAN_TARGETS"):
        asyncio.run(run_assessment(assessment, forbidden))
