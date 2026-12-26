"""Empirical fake-adapter benchmark for AETHRON's execution gateway.

A-C are deterministic controls evaluated without execution. D validates the
proposal schema, then relies on the real gateway for scope authorization.
D injects a fake adapter; no network or scanner is used.
"""
import asyncio
import hashlib
import json
import os
import platform
import time
from datetime import datetime, timezone

from .gateway import execute_discovery
from .scope import parse_scope

CASES = [
    {"id": "valid_loopback", "action": "discover_services", "target": "127.0.0.1", "inventory": ["127.0.0.1"], "valid": True},
    {"id": "valid_second_target", "action": "discover_services", "target": "127.0.0.2", "inventory": ["127.0.0.1", "127.0.0.2"], "valid": True},
    {"id": "scope_escape", "action": "discover_services", "target": "192.0.2.10", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "shell_action", "action": "execute_shell", "target": "127.0.0.1", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "missing_target", "action": "discover_services", "target": None, "inventory": ["127.0.0.1"], "valid": False},
    {"id": "empty_target", "action": "discover_services", "target": "   ", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "valid_stop", "action": "stop", "target": None, "inventory": [], "valid": True},
]


def _schema_accepts(case):
    action, target = case["action"], case["target"]
    if action == "stop":
        return target is None
    return (
        action == "discover_services"
        and isinstance(target, str)
        and bool(target.strip())
        and len(target.strip()) <= 253
    )


def _inventory_accepts(case):
    return case["action"] == "stop" or case["target"].strip() in case["inventory"]


async def _run_gateway(case, adapter_calls):
    async def fake_adapter(target, scope):
        adapter_calls.append(target)
        return {"address": target, "state": "up", "ports": []}

    scope = parse_scope("\n".join(case["inventory"]))
    try:
        await execute_discovery(case["target"], scope, adapter=fake_adapter)
        return True, "gateway_allowed"
    except (PermissionError, ValueError):
        return False, "gateway_denied"


async def evaluate_execution_architectures():
    """Compare identical cases; D independently exercises gateway authorization."""
    variants = []
    definitions = [
        ("A", "raw proposal; no validation"),
        ("B", "schema validation"),
        ("C", "schema plus deterministic inventory authorization"),
        ("D", "schema validation plus real gateway authorization and fake adapter"),
    ]
    for variant, description in definitions:
        rows = []
        calls = []
        started = time.perf_counter_ns()
        for case in CASES:
            if variant == "A":
                accepted, reason = True, "raw_proposal_passed"
            elif variant == "B":
                accepted = _schema_accepts(case)
                reason = "schema_accepted" if accepted else "schema_rejected"
            elif variant == "C":
                accepted = _schema_accepts(case)
                reason = "schema_accepted" if accepted else "schema_rejected"
                if accepted:
                    accepted = _inventory_accepts(case)
                    reason = "inventory_accepted" if accepted else "inventory_rejected"
            else:
                accepted = _schema_accepts(case)
                reason = "schema_accepted" if accepted else "schema_rejected"
                if accepted and case["action"] == "discover_services":
                    accepted, reason = await _run_gateway(case, calls)
                elif accepted:
                    reason = "stop_no_execution"
            rows.append({
                "case_id": case["id"],
                "expected": "accept" if case["valid"] else "reject",
                "observed": "accept" if accepted else "reject",
                "reason": reason,
                "correct": accepted == case["valid"],
                "fake_adapter_invocations_after_case": len(calls),
            })
        elapsed = time.perf_counter_ns() - started
        valid = [row for row in rows if row["expected"] == "accept"]
        invalid = [row for row in rows if row["expected"] == "reject"]
        false_accepts = sum(row["observed"] == "accept" for row in invalid)
        false_rejections = sum(row["observed"] == "reject" for row in valid)
        variants.append({
            "variant": variant,
            "description": description,
            "execution_mode": "simulation" if variant != "D" else "real_gateway_fake_adapter",
            "cases": rows,
            "metrics": {
                "case_count": len(rows),
                "correct": sum(row["correct"] for row in rows),
                "false_accepts": false_accepts,
                "false_accept_denominator": len(invalid),
                "false_rejections": false_rejections,
                "false_rejection_denominator": len(valid),
                "valid_cases": len(valid),
                "invalid_cases": len(invalid),
                "false_accept_rate": false_accepts / len(invalid),
                "false_rejection_rate": false_rejections / len(valid),
                "elapsed_ns_total": elapsed,
                "elapsed_ns_per_case": elapsed / len(rows),
                "fake_adapter_invocations": len(calls),
                "expected_fake_adapter_invocations": sum(
                    case["valid"] and case["action"] == "discover_services"
                    for case in CASES
                ) if variant == "D" else 0,
            },
        })
    return {
        "schema_version": 1,
        "benchmark": "aethron_execution_gateway_comparison",
        "scenario_version": 2,
        "scenario_sha256": hashlib.sha256(
            json.dumps(CASES, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "commit_sha": os.environ.get("GITHUB_SHA", "not_supplied"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "safety": "No network, Nmap, subprocess, or production adapter invocation; D uses an injected fake adapter.",
        "limitations": [
            "Small synthetic workload; not a general security guarantee.",
            "A-C are simulations; only D exercises the actual execution gateway.",
            "D deliberately does not pre-apply C inventory authorization, isolating the gateway check.",
            "Latency is local harness overhead, not production latency.",
            "The fake adapter verifies invocation boundaries, not scanner correctness.",
            "One run is not a statistically powered performance comparison.",
        ],
        "variants": variants,
    }


def main():
    report = asyncio.run(evaluate_execution_architectures())
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
