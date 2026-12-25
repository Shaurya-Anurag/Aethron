"""Structured, reproducible records for deterministic policy decisions.

These records improve auditability; they are not cryptographic proof that the
database or event history cannot be rewritten by a privileged host operator.
"""
import hashlib
import json


def build_allow_record(proposal, targets: list[str], observations: list[dict]) -> dict:
    inventory = sorted(set(targets))
    inventory_digest = hashlib.sha256(
        json.dumps(inventory, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    observed = sorted({
        str(item.get("address"))
        for item in observations
        if item.get("address")
    })
    if proposal.action == "stop":
        rule = "stop_requires_null_target_and_all_inventory_observed"
    else:
        rule = "action_allowlisted_target_in_inventory_and_not_previously_observed"
    return {
        "schema_version": 1,
        "decision": "allow",
        "policy_engine": "aethron.deterministic.v1",
        "rule": rule,
        "action": proposal.action,
        "target": proposal.target,
        "inventory_sha256": inventory_digest,
        "inventory_size": len(inventory),
        "observed_target_count": len(observed),
    }
