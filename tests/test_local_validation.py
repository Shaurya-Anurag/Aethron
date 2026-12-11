import pytest

from scripts.validate_localhost import normalize_inventory, validate_api_base


def test_validation_runner_accepts_only_loopback_api_origins():
    assert validate_api_base("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert validate_api_base("http://localhost:8000/") == "http://localhost:8000"


@pytest.mark.parametrize("url", [
    "https://127.0.0.1:8000",
    "http://192.168.1.10:8000",
    "http://example.com:8000",
    "http://user:pass@127.0.0.1:8000",
    "http://127.0.0.1:8000/api",
])
def test_validation_runner_rejects_non_loopback_or_ambiguous_api_urls(url):
    with pytest.raises(ValueError):
        validate_api_base(url)


def test_inventory_normalization_is_order_independent_and_uses_observed_fields():
    first = [
        {"host": "127.0.0.1", "protocol": "tcp", "port": 443, "state": "open",
         "service": "https", "product": "ExampleTLS", "version": "2.0", "extra": "ignored"},
        {"host": "127.0.0.1", "protocol": "tcp", "port": 80, "state": "open",
         "service": "http", "product": "ExampleServer", "version": "1.0"},
    ]
    second = list(reversed(first))
    assert normalize_inventory(first) == normalize_inventory(second)
