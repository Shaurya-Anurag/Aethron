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


def test_loopback_runner_persists_repeatability_artifact_and_reports(tmp_path, monkeypatch):
    import json

    import scripts.validate_localhost as runner

    created = []

    def fake_request(base_url, path, method="GET", payload=None, timeout=15):
        if path == "/api/health":
            return {"service": "AETHRON", "status": "ok", "version": "0.2.0"}
        if path == "/api/assessments" and method == "POST":
            aid = f"assessment-{len(created) + 1}"
            created.append(aid)
            assert payload["scope_text"] == "127.0.0.1"
            assert payload["mode"] == "live"
            return {"id": aid}
        if path.endswith("/run") and method == "POST":
            return {"status": "running"}
        if path.count("/") == 3 and path.startswith("/api/assessments/"):
            return {"assessment": {"status": "complete"}}
        if path.endswith("/observations"):
            return [{
                "host": "127.0.0.1", "protocol": "tcp", "port": 80,
                "state": "open", "service": "http",
                "product": "ExampleServer", "version": "1.0",
            }]
        if path.endswith("/report"):
            return "# Local report"
        raise AssertionError(f"Unexpected API request: {method} {path}")

    monkeypatch.setattr(runner, "_request", fake_request)
    monkeypatch.setattr(runner, "_nmap_version", lambda: "Nmap test fixture")
    output = tmp_path / "artifacts" / "localhost-validation.json"

    artifact = runner.run_validation(
        "http://127.0.0.1:8000", runs=2, timeout_seconds=30, output=output
    )

    assert len(created) == 2
    assert artifact["runs_completed"] == 2
    assert artifact["metrics"]["inventory_repeatability_rate"] == 1.0
    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8"))["runs_requested"] == 2
    assert len(list(output.parent.glob("*.md"))) == 2


def test_loopback_runner_requests_cancellation_after_timeout(monkeypatch):
    import scripts.validate_localhost as runner

    class Clock:
        def __init__(self):
            self.values = iter([0, 0, 31, 31, 32, 33, 34, 34, 65, 65, 66, 67])

        def monotonic(self):
            return next(self.values)

        def sleep(self, _seconds):
            return None

    calls = []

    def fake_request(base_url, path, method="GET", payload=None, timeout=15):
        calls.append((path, method))
        if path == "/api/health":
            return {"service": "AETHRON", "status": "ok", "version": "0.2.0"}
        if path == "/api/assessments" and method == "POST":
            return {"id": f"timeout-{calls.count(('/api/assessments', 'POST'))}"}
        if path.endswith("/run"):
            return {"status": "running"}
        if path.endswith("/cancel"):
            return {"status": "cancellation_requested"}
        if path.startswith("/api/assessments/"):
            return {"assessment": {"status": "cancelled"}}
        raise AssertionError(f"Unexpected request: {path}")

    monkeypatch.setattr(runner, "_request", fake_request)
    monkeypatch.setattr(runner, "_nmap_version", lambda: "Nmap test fixture")
    monkeypatch.setattr(runner, "time", Clock())

    artifact = runner.run_validation("http://127.0.0.1:8000", runs=2, timeout_seconds=30)

    assert artifact["runs_failed_or_timed_out"] == 2
    assert sum(path.endswith("/cancel") for path, _ in calls) == 2
    assert all(item["status"] == "cancelled" for item in artifact["runs"])
