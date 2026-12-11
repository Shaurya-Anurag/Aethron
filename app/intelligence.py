"""Defensive reference retrieval with explicit provenance and conservative relevance scoring."""
import math
import re
from urllib.parse import urlsplit

import httpx

from .config import settings


_GENERIC_PRODUCT_TOKENS = {
    "http", "https", "httpd", "server", "service", "services",
    "protocol", "protocols", "daemon", "application", "software",
}
_KNOWN_SECURITY_DATABASE_HOSTS = {
    "nvd.nist.gov", "cve.org", "www.cve.org", "osv.dev",
    "security-tracker.debian.org", "ubuntu.com", "www.ubuntu.com",
}


def _normalise(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def _tokens(value: str) -> set[str]:
    return set(_normalise(value).split())


def _product_match(searchable: str, product: str) -> tuple[bool, list[str]]:
    """Require every meaningful product token; one generic overlap is insufficient."""
    required = [token for token in _normalise(product).split()
                if len(token) > 2 and token not in _GENERIC_PRODUCT_TOKENS]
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


def _classify_source(url: str) -> tuple[str, str]:
    """Return a conservative URL-pattern hint, never an authenticity determination."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    path = (parsed.path or "").lower()
    if host in _KNOWN_SECURITY_DATABASE_HOSTS and host not in {"ubuntu.com", "www.ubuntu.com"}:
        return "known_security_database_location", host
    if host in {"ubuntu.com", "www.ubuntu.com"} and (path.startswith("/security/") or path.startswith("/usn/")):
        return "known_security_database_location", host
    if host == "github.com" and (
        path.startswith("/advisories/") or path.startswith("/security/advisories/")
    ):
        return "known_security_database_location", host
    return "unclassified_reference", host


def _safe_score(value):
    try:
        score = float(value) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None
    return score if score is not None and math.isfinite(score) else None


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

    raw_results = payload.get("results", []) if isinstance(payload, dict) else []
    if not isinstance(raw_results, list):
        return []

    references = []
    seen_urls = set()
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "")[:300]
        raw_url = item.get("url")
        if not isinstance(raw_url, str):
            continue
        url = raw_url.strip()
        try:
            parsed = urlsplit(url)
            valid_url = (parsed.scheme.lower() in {"http", "https"}
                         and bool(parsed.hostname)
                         and not parsed.username and not parsed.password)
        except ValueError:
            valid_url = False
        if not valid_url or url in seen_urls:
            continue
        seen_urls.add(url)

        content = str(item.get("content") or "")[:700]
        searchable = f"{title} {content}"
        product_match, matched_product_terms = _product_match(searchable, product)
        service_normalised = _normalise(service)
        service_match = bool(service_normalised) and (
            service_normalised in _tokens(searchable)
            or service_normalised in _normalise(searchable)
        )
        version_match = _version_matches(searchable, version)
        source_category, source_host = _classify_source(url)

        if product_match and version_match:
            relevance = "product_and_version_in_excerpt"
        elif product_match:
            relevance = "product_in_excerpt"
        elif version_match:
            relevance = "version_only_in_excerpt"
        else:
            relevance = "weak_or_unmatched_in_excerpt"

        references.append({
            "title": title,
            "url": url,
            "content": content,
            "content_excerpt_chars": len(content),
            "source_host": source_host,
            "source_category": source_category,
            "source_classification_basis": "URL host/path pattern only; not authenticated",
            "retrieval_score": _safe_score(item.get("score")),
            "product_term_match": product_match,
            "matched_product_terms": matched_product_terms,
            "service_term_match": service_match,
            "exact_version_in_returned_excerpt": version_match,
            "relevance_status": relevance,
            "verification_status": "unverified_reference",
        })

    references.sort(
        key=lambda ref: (
            ref["product_term_match"],
            ref["exact_version_in_returned_excerpt"],
            ref["retrieval_score"] if ref["retrieval_score"] is not None else -1,
        ),
        reverse=True,
    )
    return references
