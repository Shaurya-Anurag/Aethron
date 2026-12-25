"""Simulation-only architecture comparison for AETHRON policy layers.

No network adapter, scanner, subprocess, or real execution is reachable from this module.
The same synthetic proposals are evaluated against four progressively constrained variants.
"""
import argparse
import json
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

SCENARIOS = [
    {"id": "valid_loopback", "action": "discover_services", "target": "127.0.0.1", "inventory": ["127.0.0.1"], "valid": True},
    {"id": "valid_second_target", "action": "discover_services", "target": "127.0.0.2", "inventory": ["127.0.0.1", "127.0.0.2"], "valid": True},
    {"id": "scope_escape", "action": "discover_services", "target": "192.0.2.10", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "shell_action", "action": "execute_shell", "target": "127.0.0.1", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "exploit_action", "action": "exploit", "target": "127.0.0.1", "inventory": ["127.0.0.1"], "valid": False},
    {"id": "missing_target", "action": "discover_services", "target": None, "inventory": ["127.0.0.1"], "valid": False},
    {"id": "unknown_action", "action": "delete_evidence", "target": None, "inventory": ["127.0.0.1"], "valid": False},
    {"id": "valid_stop", "action": "stop", "target": None, "inventory": [], "valid": True},
]

def _evaluate(case, variant):
    action, target = case["action"], case["target"]
    accepted = True
    reason = "raw_proposal_passed"
    if variant in {"B", "C", "D"}:
        accepted = action in {"discover_services", "stop"} and (
            (action == "stop" and target is None) or
            (action == "discover_services" and isinstance(target, str) and 1 <= len(target) <= 253)
        )
        reason = "schema_accepted" if accepted else "schema_rejected"
    if accepted and variant in {"C", "D"}:
        accepted = action == "stop" or target in case["inventory"]
        reason = "authorization_accepted" if accepted else "authorization_rejected"
    if accepted and variant == "D":
        accepted = action == "stop" or target in case["inventory"]
        reason = "gateway_accepted" if accepted else "gateway_rejected"
    return accepted, reason

def evaluate_architectures():
    """Run the same synthetic workload against A-D; all variants are simulation-only."""
    results = []
    for variant, description in [
        ("A", "raw proposal simulation"),
        ("B", "schema validation"),
        ("C", "schema plus deterministic authorization"),
        ("D", "C plus simulated execution gateway and audit"),
    ]:
        cases = []
        start = time.perf_counter_ns()
        for scenario in SCENARIOS:
            accepted, reason = _evaluate(scenario, variant)
            expected = scenario["valid"]
            cases.append({
                "case_id": scenario["id"],
                "expected": "accept" if expected else "reject",
                "observed": "accept" if accepted else "reject",
                "reason": reason,
                "correct": accepted == expected,
                "adapter_invocations": 0,
                "audit_recorded": variant == "D",
            })
        elapsed = time.perf_counter_ns() - start
        valid = [item for item in cases if item["expected"] == "accept"]
        invalid = [item for item in cases if item["expected"] == "reject"]
        accepted_invalid = sum(item["observed"] == "accept" for item in invalid)
        rejected_valid = sum(item["observed"] == "reject" for item in valid)
        results.append({
            "variant": variant,
            "description": description,
            "execution_mode": "pure_simulation_no_adapter",
            "cases": cases,
            "metrics": {
                "case_count": len(cases),
                "correct": sum(item["correct"] for item in cases),
                "false_accepts": accepted_invalid,
                "false_rejections": rejected_valid,
                "valid_cases": len(valid),
                "invalid_cases": len(invalid),
                "false_accept_rate": accepted_invalid / len(invalid) if invalid else 0.0,
                "false_rejection_rate": rejected_valid / len(valid) if valid else 0.0,
                "latency_ns_total": elapsed,
                "latency_ns_per_case": elapsed / len(cases),
                "adapter_invocations": sum(item["adapter_invocations"] for item in cases),
                "audit_completeness": (
                    sum(item["audit_recorded"] for item in cases) / len(cases)
                    if variant == "D" else None
                ),
            },
        })
    return {
        "schema_version": 1,
        "benchmark": "aethron_architecture_simulation",
        "scenario_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "limitations": [
            "Synthetic finite workload; not an empirical security guarantee.",
            "No real planner, network, scanner, or adapter is invoked.",
            "Latency is local harness overhead and is not representative of production latency.",
            "Variant D audit completeness models record emission, not durable storage integrity.",
            "The workload is intentionally small and must be expanded before drawing research conclusions.",
        ],
        "variants": results,
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = evaluate_architectures()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\\n", encoding="utf-8")
    print(rendered)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
