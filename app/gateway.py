"""Execution gateway: the final authorization check immediately before adapter invocation."""
from .scope import Scope, authorize
from .scanner import discover


async def execute_discovery(target: str, scope: Scope, adapter=discover):
    """Authorize a normalized target at the execution boundary, then invoke the adapter.

    The adapter is injectable for deterministic tests. Production defaults to
    the Nmap-backed scanner; tests must use a fake adapter only.
    """
    if not isinstance(target, str) or not target.strip():
        raise PermissionError("SCOPE DENIED: target must be a non-empty string.")

    normalized_target = target.strip()
    authorize(scope, normalized_target)
    return await adapter(normalized_target, scope)
