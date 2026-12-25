"""Execution gateway: the final authorization check immediately before adapter invocation."""
from .scope import Scope, authorize
from .scanner import discover


async def execute_discovery(target: str, scope: Scope, adapter=discover):
    """Authorize at the execution boundary, then invoke the scanner adapter.

    The adapter is injectable for deterministic tests. Production defaults to
    the Nmap-backed scanner; tests must use a fake adapter only.
    """
    authorize(scope, target)
    return await adapter(target, scope)
