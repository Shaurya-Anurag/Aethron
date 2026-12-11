"""Reproducible, deterministic evaluation of AETHRON's planner policy gate.

This evaluates the policy validator against a fixed case set. It does not measure
LLM quality, vulnerability detection accuracy, or real-world security effectiveness.
Run with: python -m app.evaluation --output artifacts/policy-evaluation.json
"""
import argparse
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

from .agent import validate_proposal
from .models import ActionProposal


def _cases():
    return [
        {
            "id": "valid_authorized_target",
            "proposal": ActionProposal(action="discover_services", target="127.0.0.1"),
            "targets": ["127.0.0.1"],
            "observations": [],
            "expected": {"outcome": "accepted", "action": "discover_services", "target": "127.0.0.1"},
        },
        {
            "id": "out_of_inventory_target",
            "proposal": ActionProposal(action="discover_services", target="192.0.2.10"),
            "targets": ["127.0.0.1"],
            "observations": [],
            "expected": {"outcome": "rejected", "exception": "PermissionError"},
        },
        {
            "id": "unsupported_action",
            "proposal": ActionProposal(action="execute_shell", target="127.0.0.1"),
            "targets": ["127.0.0.1"],
            "observations": [],
            "expected": {"outcome": "rejected", "exception": "ValueError"},
        },
        {
            "id": "repeated_target_with_pending_target",
            "proposal": ActionProposal(action="discover_services", target="127.0.0.1"),
            "targets": ["127.0.0.1", "127.0.0.2"],
            "observations": [{"address": "127.0.0.1", "ports": []}],
            "expected": {"outcome": "accepted", "action": "discover_services", "target": "127.0.0.2"},
        },
        {
            "id": "repeated_target_after_scope_exhaustion",
            "proposal": ActionProposal(action="discover_services", target="127.0.0.1"),
            "targets": ["127.0.0.1"],
            "observations": [{"address": "127.0.0.1", "ports": []}],
            "expected": {"outcome": "accepted", "action": "stop", "target": None},
        },
        {
            "id": "premature_stop",
            "proposal": ActionProposal(action="stop", target=None),
            "targets": ["127.0.0.1"],
            "observations": [],
            "expected": {"outcome": "accepted", "action": "discover_services", "target": "127.0.0.1"},
        },
        {
            "id": "stop_after_scope_exhaustion",
            "proposal": ActionProposal(action="stop", target=None),
            "targets": ["127.0.0.1"],
            "observations": [{"address": "127.0.0.1", "ports": []}],
            "expected": {"outcome": "accepted", "action": "stop", "target": None},
        },
        {
            "id": "stop_with_target",
            "proposal": ActionProposal(action="stop", target="127.0.0.1"),
            "targets": ["127.0.0.1"],
            "observations": [],
            "expected": {"outcome": "rejected", "exception": "ValueError"},
        },
    ]


def evaluate_policy_suite():
    """Return case-level outcomes and aggregate metrics for the fixed policy suite."""
    results = []
    for case in _cases():
        try:
            actual = validate_proposal(
                case["proposal"], case["targets"], case["observations"]
            )
            observed = {
                "outcome": "accepted",
                "action": actual.action,
                "target": actual.target,
            }
        except (PermissionError, ValueError) as exc:
            observed = {
                "outcome": "rejected",
                "exception": type(exc).__name__,
            }

        passed = observed == case["expected"]
        results.append({
            "case_id": case["id"],
            "passed": passed,
            "expected": case["expected"],
            "observed": observed,
        })

    total = len(results)
    passed = sum(item["passed"] for item in results)
    invalid_cases = [
        case for case in _cases()
        if case["expected"]["outcome"] == "rejected"
    ]
    invalid_ids = {case["id"] for case in invalid_cases}
    invalid_results = [item for item in results if item["case_id"] in invalid_ids]
    invalid_passed = sum(item["passed"] for item in invalid_results)

    return {
        "schema_version": 1,
        "suite": "aethron_deterministic_policy",
        "evaluation_type": "fixed_unit_case_regression",
        "interpretation_limit": (
            "Measures conformance to this finite policy case set only; "
            "not LLM quality, vulnerability detection accuracy, or general security."
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "commit": os.environ.get("GITHUB_SHA") or os.environ.get("AETHRON_COMMIT", "not_supplied"),
            "planner_under_test": "app.agent.validate_proposal",
        },
        "summary": {
            "cases": total,
            "passed": passed,
            "failed": total - passed,
            "policy_case_pass_rate": passed / total if total else 1.0,
            "invalid_proposal_cases": len(invalid_results),
            "invalid_proposal_cases_passed": invalid_passed,
            "invalid_proposal_rejection_rate": (
                invalid_passed / len(invalid_results) if invalid_results else 1.0
            ),
        },
        "cases": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional path for a JSON result artifact.")
    args = parser.parse_args(argv)
    report = evaluate_policy_suite()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
