import asyncio

from app.config import settings
from app.intelligence import remediation_research


def test_research_labels_and_ranks_exact_version_matches(monkeypatch):
    captured = {}

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"results": [
                {"title": "Generic web server hardening", "url": "https://example.test/generic",
                 "content": "General security guidance.", "score": 0.99},
                {"title": "Vendor advisory for nginx 1.24.0", "url": "https://example.test/vendor",
                 "content": "nginx 1.24.0 affected-version guidance.", "score": 0.70},
            ]}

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

    results = asyncio.run(remediation_research("http", "nginx", "1.24.0"))

    assert len(results) == 2
    assert results[0]["url"] == "https://example.test/vendor"
    assert results[0]["product_term_match"] is True
    assert results[0]["exact_version_mentioned"] is True
    assert all(item["verification_status"] == "unverified_reference" for item in results)
    assert "127.0.0.1" not in captured["payload"]["query"]
    assert captured["payload"]["search_depth"] == "advanced"


def test_research_deduplicates_urls(monkeypatch):
    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            item = {"title": "nginx", "url": "https://example.test/a", "content": "nginx"}
            return {"results": [item, item]}

    class Client:
        def __init__(self, timeout): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def post(self, *args, **kwargs): return Response()

    monkeypatch.setattr(settings, "tavily_api_key", "test-key")
    monkeypatch.setattr("app.intelligence.httpx.AsyncClient", Client)

    results = asyncio.run(remediation_research("http", "nginx", ""))
    assert len(results) == 1
