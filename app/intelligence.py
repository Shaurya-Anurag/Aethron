"""Defensive reference retrieval with explicit provenance and conservative filtering."""
import re

import httpx

from .config import settings


def _normalise(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def _version_matches(content: str, version: str) -> bool:
    if not version:
        return False
    return version.lower() in (content or "").lower()


async def remediation_research(service: str, product: str, version: str):
    """Retrieve references only; never treat search results as vulnerability evidence."""
    if not settings.tavily_api_key:
        return []

    terms = [term for term in (product, service) if term]
    query = " ".join([*terms, version, "vendor security advisory hardening remediation"]).strip()
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(
            "https://api.tavily.com/search",
            json={
                "api_key": settings.tavily_api_key,
                "query": query,
                "topic": "general",
                "search_depth": "advanced",
                "max_results": 6,
                "include_answer": False,
            },
        )
        response.raise_for_status()
        payload = response.json()

    references = []
    seen_urls = set()
    for item in payload.get("results", []):
        title = item.get("title") or ""
        url = item.get("url") or ""
        content = (item.get("content") or "")[:700]
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)

        searchable = _normalise(f"{title} {content}")
        product_terms = [t for t in _normalise(product).split() if len(t) > 2]
        product_match = bool(product_terms) and any(t in searchable for t in product_terms)
        version_match = _version_matches(f"{title} {content}", version)
        score = item.get("score")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None

        # Keep weak results visible for auditability, but label them as unverified.
        references.append({
            "title": title,
            "url": url,
            "content": content,
            "retrieval_score": score,
            "product_term_match": product_match,
            "exact_version_mentioned": version_match,
            "verification_status": "unverified_reference",
        })

    references.sort(
        key=lambda ref: (
            ref["exact_version_mentioned"],
            ref["product_term_match"],
            ref["retrieval_score"] if ref["retrieval_score"] is not None else -1,
        ),
        reverse=True,
    )
    return references
