import pytest

from app.scope import authorize, parse_scope


def test_explicit_ip():
    scope = parse_scope("192.168.1.10")
    assert scope.allows("192.168.1.10")
    assert not scope.allows("192.168.1.11")


def test_cidr():
    scope = parse_scope("10.0.0.0/24")
    assert scope.allows("10.0.0.22")
    assert not scope.allows("10.0.1.22")


def test_hostname_exact():
    scope = parse_scope("lab.internal")
    assert scope.allows("LAB.INTERNAL")
    assert not scope.allows("sub.lab.internal")


def test_denial():
    scope = parse_scope("192.168.0.10")
    with pytest.raises(PermissionError):
        authorize(scope, "192.168.0.11")


def test_invalid_scope():
    with pytest.raises(ValueError):
        parse_scope("not a target!")


def test_empty_scope():
    with pytest.raises(ValueError):
        parse_scope("# only a comment\n\n")


def test_ipv6_is_rejected():
    with pytest.raises(ValueError):
        parse_scope("2001:db8::1")


def test_invalid_cidr_is_rejected():
    with pytest.raises(ValueError):
        parse_scope("192.168.1.1/99")


def test_parsed_scope_is_immutable_and_uses_immutable_collections():
    from dataclasses import FrozenInstanceError

    scope = parse_scope("10.0.0.0/24\n192.168.1.10\nlab.internal")

    assert isinstance(scope.networks, tuple)
    assert isinstance(scope.addresses, frozenset)
    assert isinstance(scope.hostnames, frozenset)

    with pytest.raises(FrozenInstanceError):
        scope.networks = ()

    with pytest.raises(AttributeError):
        scope.addresses.add("8.8.8.8")

    with pytest.raises(AttributeError):
        scope.hostnames.add("attacker.example")


def test_direct_scope_construction_also_freezes_caller_owned_collections():
    from app.scope import Scope

    networks = []
    addresses = {"127.0.0.1"}
    hostnames = {"lab.internal"}
    scope = Scope(networks, addresses, hostnames)

    addresses.add("8.8.8.8")
    hostnames.add("attacker.example")
    networks.append(None)

    assert scope.addresses == frozenset({"127.0.0.1"})
    assert scope.hostnames == frozenset({"lab.internal"})
    assert scope.networks == ()
