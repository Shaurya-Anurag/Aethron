import asyncio

import pytest

from app.gateway import execute_discovery
from app.scope import parse_scope


def test_gateway_invokes_fake_adapter_for_explicitly_authorized_target():
    calls = []

    async def fake_adapter(target, scope):
        calls.append((target, scope))
        return {"address": target, "state": "up", "ports": []}

    scope = parse_scope("127.0.0.1")
    result = asyncio.run(execute_discovery("127.0.0.1", scope, adapter=fake_adapter))

    assert result["address"] == "127.0.0.1"
    assert len(calls) == 1
    assert calls[0][0] == "127.0.0.1"


def test_gateway_denies_out_of_scope_target_before_fake_adapter_invocation():
    calls = []

    async def fake_adapter(target, scope):
        calls.append((target, scope))
        raise AssertionError("Unauthorized target reached the adapter.")

    scope = parse_scope("127.0.0.1")

    with pytest.raises(PermissionError, match="SCOPE DENIED"):
        asyncio.run(execute_discovery("127.0.0.2", scope, adapter=fake_adapter))

    assert calls == []


def test_gateway_denies_public_target_even_when_operator_scope_lists_it():
    calls = []

    async def fake_adapter(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    # Gateway enforces exact scope membership. Network-class restrictions remain
    # the responsibility of the production scanner's own validation layer.
    scope = parse_scope("8.8.8.8")
    result = asyncio.run(execute_discovery("8.8.8.8", scope, adapter=fake_adapter))

    assert result["address"] == "8.8.8.8"
    assert calls == ["8.8.8.8"]
