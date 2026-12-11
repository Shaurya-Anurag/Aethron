"""Defensive reference retrieval with explicit provenance and conservative relevance scoring."""
import re

import httpx

from .config import settings


_GENERIC_PRODUCT_TOKENS = {
    "http", "https", "httpd", "server", "service", "services",
    "protocol", "protocols", "daemon", "application", "software",
}


def _normalise(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def _tokens(value: str) -> set[str]:
    return set(_normalise(value).split())


def _product_match(searchable: str, product: str) -> tuple[bool, list[str]]:
    """Require every meaningful product token; one generic overlap is insufficient."""
    required = [
        token for token in _normalise(product).split()
        if len(token) > 2 and token not in _GENERIC_PRODUCT_TOKENS
    ]
    if not required:
        return False, []
    available = _tokens(searchable)
    matched = [token for token in required if token in available]
    return len(matched) == len(required), matched


def _version_matches(content: str, version: str) -> bool:
    """Match a complete version token, not a substring of a different version."""
    version = (version or "").strip()
    if not version:
        return False
    # Dots are version separators too: 1.2.3 must not match 1.2.3.4.
    pattern = rf"(?<![A-Za-z0-9.]){re.escape(version)}(?![A-Za-z0-9.])"
    return re.search(pattern, content or "", flags=re.IGNORECASE) is not None


def _research_query(service: str, product: str, version: str) -> str:
    parts = []
    if product:
        parts.append(f'"{product.strip()}"')
    if service:
        parts.append(f'"{service.strip()}"')
    if version:
        parts.append(f'"{version.strip()}"')
    parts.append("vendor security advisory hardening remediation")
    return " ".join(parts)


async def remediation_research(service: str, product: str, version: str):
    """Retrieve analyst references only; never treat search results as vulnerability evidence."""
    if not settings.tavily_api_key:
        return []

    query = _research_query(service, product, version)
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

        searchable = f"{title} {content}"
        product_match, matched_product_terms = _product_match(searchable, product)
        service_match = bool(service) and _normalise(service) in _normalise(searchable)
        version_match = _version_matches(searchable, version)
        score = item.get("score")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None

        if product_match and version_match:
            relevance = "product_and_version_match"
        elif product_match:
            relevance = "product_match"
        elif version_match:
            relevance = "version_only"
        else:
            relevance = "weak_or_unmatched"

        # Search relevance is not validation. Keep results visible for auditability.
        references.append({
            "title": title,
            "url": url,
            "content": content,
            "retrieval_score": score,
            "product_term_match": product_match,
            "matched_product_terms": matched_product_terms,
            "service_term_match": service_match,
            "exact_version_mentioned": version_match,
            "relevance_status": relevance,
            "verification_status": "unverified_reference",
        })

    references.sort(
        key=lambda ref: (
            ref["product_term_match"],
            ref["exact_version_mentioned"],
            ref["retrieval_score"] if ref["retrieval_score"] is not None else -1,
        ),
        reverse=True,
    )
    return references
