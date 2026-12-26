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
    assert calls == [("127.0.0.1", scope)]


def test_gateway_normalizes_whitespace_before_authorization_and_adapter_call():
    calls = []

    async def fake_adapter(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    scope = parse_scope("127.0.0.1")
    result = asyncio.run(execute_discovery("  127.0.0.1  ", scope, adapter=fake_adapter))

    assert result["address"] == "127.0.0.1"
    assert calls == ["127.0.0.1"]


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.2",
        "192.0.2.10",
        "8.8.8.8",
        "",
        "   ",
        None,
        123,
        [],
    ],
)
def test_gateway_denies_invalid_or_unauthorized_targets_before_fake_adapter_invocation(target):
    calls = []

    async def fake_adapter(received_target, scope):
        calls.append(received_target)
        raise AssertionError("Invalid or unauthorized target reached the adapter.")

    scope = parse_scope("127.0.0.1")

    with pytest.raises(PermissionError, match="SCOPE DENIED"):
        asyncio.run(execute_discovery(target, scope, adapter=fake_adapter))

    assert calls == []


def test_gateway_allows_explicitly_scoped_hostname_and_passes_normalized_value():
    calls = []

    async def fake_adapter(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    scope = parse_scope("lab.internal")
    result = asyncio.run(execute_discovery("lab.internal", scope, adapter=fake_adapter))

    assert result["address"] == "lab.internal"
    assert calls == ["lab.internal"]


def test_gateway_does_not_apply_network_class_policy_to_fake_adapter():
    calls = []

    async def fake_adapter(target, scope):
        calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    # The gateway enforces exact scope membership. Scanner-side address-class
    # restrictions remain independently enforced by the production scanner.
    scope = parse_scope("8.8.8.8")
    result = asyncio.run(execute_discovery("8.8.8.8", scope, adapter=fake_adapter))

    assert result["address"] == "8.8.8.8"
    assert calls == ["8.8.8.8"]
