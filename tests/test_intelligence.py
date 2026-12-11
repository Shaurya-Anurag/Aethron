import asyncio

from app.config import settings
from app.intelligence import remediation_research


def _mock_client(monkeypatch, results, captured=None):
    captured = captured if captured is not None else {}

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"results": results}

    class Client:
        def __init__(self, timeout):
            captured["timeout"] = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json):
            captured["payload"] = json
            return Response()

    monkeypatch.setattr(settings, "tavily_api_key", "test-key")
    monkeypatch.setattr("app.intelligence.httpx.AsyncClient", Client)
    return captured


def test_research_labels_and_ranks_product_and_exact_version_matches(monkeypatch):
    captured = _mock_client(monkeypatch, [
        {"title": "Generic web server hardening", "url": "https://example.test/generic",
         "content": "General security guidance.", "score": 0.99},
        {"title": "Vendor advisory for nginx 1.24.0", "url": "https://example.test/vendor",
         "content": "nginx 1.24.0 affected-version guidance.", "score": 0.70},
    ])

    results = asyncio.run(remediation_research("http", "nginx", "1.24.0"))

    assert len(results) == 2
    assert results[0]["url"] == "https://example.test/vendor"
    assert results[0]["product_term_match"] is True
    assert results[0]["exact_version_mentioned"] is True
    assert results[0]["relevance_status"] == "product_and_version_match"
    assert all(item["verification_status"] == "unverified_reference" for item in results)
    assert "127.0.0.1" not in captured["payload"]["query"]
    assert '"nginx"' in captured["payload"]["query"]
    assert '"1.24.0"' in captured["payload"]["query"]
    assert captured["payload"]["search_depth"] == "advanced"


def test_product_match_requires_all_meaningful_tokens(monkeypatch):
    _mock_client(monkeypatch, [
        {"title": "Microsoft security guidance", "url": "https://example.test/one",
         "content": "General Windows hardening.", "score": 0.99},
        {"title": "Microsoft IIS configuration", "url": "https://example.test/two",
         "content": "IIS settings and Microsoft IIS 10.0.", "score": 0.50},
    ])

    results = asyncio.run(remediation_research("http", "Microsoft IIS httpd", "10.0"))

    by_url = {item["url"]: item for item in results}
    assert by_url["https://example.test/one"]["product_term_match"] is False
    assert by_url["https://example.test/two"]["product_term_match"] is True


def test_version_matching_uses_boundaries(monkeypatch):
    _mock_client(monkeypatch, [
        {"title": "nginx 11.24.0 advisory", "url": "https://example.test/wrong",
         "content": "Version 11.24.0.", "score": 0.99},
        {"title": "nginx 1.24.0 advisory", "url": "https://example.test/right",
         "content": "Version 1.24.0.", "score": 0.50},
    ])

    results = asyncio.run(remediation_research("http", "nginx", "1.24.0"))

    by_url = {item["url"]: item for item in results}
    assert by_url["https://example.test/wrong"]["exact_version_mentioned"] is False
    assert by_url["https://example.test/right"]["exact_version_mentioned"] is True


def test_same_vendor_but_different_product_is_not_a_match(monkeypatch):
    _mock_client(monkeypatch, [
        {"title": "Microsoft Exchange security advisory", "url": "https://example.test/exchange",
         "content": "Microsoft Exchange Server security guidance.", "score": 0.99},
    ])

    results = asyncio.run(remediation_research("http", "Microsoft IIS", "10.0"))

    assert len(results) == 1
    assert results[0]["product_term_match"] is False
    assert results[0]["relevance_status"] == "weak_or_unmatched"


def test_dotted_version_does_not_match_longer_patch_version(monkeypatch):
    _mock_client(monkeypatch, [
        {"title": "nginx 1.24.0.1 advisory", "url": "https://example.test/patch",
         "content": "The affected release is 1.24.0.1.", "score": 0.99},
        {"title": "nginx 1.24.0 advisory", "url": "https://example.test/exact",
         "content": "The affected release is 1.24.0.", "score": 0.50},
    ])

    results = asyncio.run(remediation_research("http", "nginx", "1.24.0"))

    by_url = {item["url"]: item for item in results}
    assert by_url["https://example.test/patch"]["exact_version_mentioned"] is False
    assert by_url["https://example.test/exact"]["exact_version_mentioned"] is True


def test_missing_product_does_not_claim_product_match(monkeypatch):
    _mock_client(monkeypatch, [
        {"title": "SMB security hardening", "url": "https://example.test/smb",
         "content": "Guidance for SMB services.", "score": 0.8},
    ])

    results = asyncio.run(remediation_research("microsoft-ds", "", ""))

    assert len(results) == 1
    assert results[0]["product_term_match"] is False
    assert results[0]["exact_version_mentioned"] is False
    assert results[0]["relevance_status"] == "weak_or_unmatched"


def test_research_deduplicates_urls(monkeypatch):
    item = {"title": "nginx", "url": "https://example.test/a", "content": "nginx"}
    _mock_client(monkeypatch, [item, item])

    results = asyncio.run(remediation_research("http", "nginx", ""))

    assert len(results) == 1


def test_research_returns_empty_without_api_key(monkeypatch):
    monkeypatch.setattr(settings, "tavily_api_key", "")
    assert asyncio.run(remediation_research("http", "nginx", "1.24.0")) == []
