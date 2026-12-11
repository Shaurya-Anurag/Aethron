"""Run repeatable live assessments against AETHRON's own loopback host only.

The script deliberately has no target argument. It creates a fixed 127.0.0.1
scope, polls the local AETHRON API, and writes machine-readable observations.
"""
import argparse
import hashlib
import json
import platform
import shutil
import statistics
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


TARGET = "127.0.0.1"
TERMINAL_STATES = {"complete", "needs_attention", "cancelled"}


def validate_api_base(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError("The validation runner only permits an HTTP API on 127.0.0.1 or localhost.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("API base URL must not contain credentials, query parameters, or fragments.")
    if parsed.path not in {"", "/"}:
        raise ValueError("API base URL must be an origin without a path.")
    return value.rstrip("/")


def _request(base_url: str, path: str, method: str = "GET", payload=None, timeout=15):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        base_url + path,
        data=body,
        method=method,
        headers={"Content-Type": "application/json"} if body is not None else {},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
        content_type = response.headers.get("Content-Type", "")
    if "application/json" in content_type:
        return json.loads(raw.decode("utf-8"))
    return raw.decode("utf-8", errors="replace")


def normalize_inventory(observations):
    """Normalize immutable service observations for exact cross-run comparison."""
    fields = ("host", "protocol", "port", "state", "service", "product", "version")
    normalized = [
        tuple(item.get(field) for field in fields)
        for item in observations
    ]
    return [list(item) for item in sorted(normalized, key=lambda row: tuple(str(v or "") for v in row))]


def _nmap_version():
    binary = shutil.which("nmap")
    if not binary:
        return "not_found"
    try:
        result = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    return result.stdout.splitlines()[0] if result.returncode == 0 and result.stdout else "unavailable"


def run_validation(api_base: str, runs: int = 5, timeout_seconds: int = 300, output=None):
    base_url = validate_api_base(api_base)
    if not 2 <= runs <= 10:
        raise ValueError("Run count must be between 2 and 10.")
    if not 30 <= timeout_seconds <= 900:
        raise ValueError("Per-assessment timeout must be between 30 and 900 seconds.")

    health = _request(base_url, "/api/health")
    if health.get("service") != "AETHRON" or health.get("status") != "ok":
        raise RuntimeError("The loopback API did not identify itself as a healthy AETHRON instance.")

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)

    results = []
    for index in range(1, runs + 1):
        started = time.monotonic()
        assessment = _request(
            base_url,
            "/api/assessments",
            method="POST",
            payload={
                "name": f"Loopback repeatability {index}/{runs}",
                "objective": "Measure repeatability of TCP service discovery on the local host.",
                "scope_text": TARGET,
                "mode": "live",
            },
        )
        aid = assessment["id"]
        _request(base_url, f"/api/assessments/{aid}/run", method="POST")
        deadline = time.monotonic() + timeout_seconds
        detail = None
        while time.monotonic() < deadline:
            detail = _request(base_url, f"/api/assessments/{aid}")
            state = detail["assessment"]["status"]
            if state in TERMINAL_STATES:
                break
            time.sleep(1)
        else:
            state = "timeout"

        cancellation_result = None
        if state == "timeout":
            try:
                cancellation_result = _request(
                    base_url, f"/api/assessments/{aid}/cancel", method="POST"
                )
            except urllib.error.HTTPError as exc:
                cancellation_result = {"request_failed": True, "http_status": exc.code}
            cancellation_deadline = time.monotonic() + 10
            while time.monotonic() < cancellation_deadline:
                detail = _request(base_url, f"/api/assessments/{aid}")
                if detail["assessment"]["status"] in TERMINAL_STATES:
                    state = detail["assessment"]["status"]
                    break
                time.sleep(0.5)

        elapsed = round(time.monotonic() - started, 3)
        if state == "complete":
            observations = _request(base_url, f"/api/assessments/{aid}/observations")
            report = _request(base_url, f"/api/assessments/{aid}/report")
            inventory = normalize_inventory(observations)
            report_hash = hashlib.sha256(report.encode("utf-8")).hexdigest()
            if output is not None:
                report_path = output.parent / f"{output.stem}-run-{index}-{aid}.md"
                report_path.write_text(report, encoding="utf-8")
                report_file = str(report_path)
            else:
                report_file = None
        else:
            observations = []
            inventory = []
            report_hash = None
            report_file = None

        results.append({
            "run": index,
            "assessment_id": aid,
            "status": state,
            "cancellation_result": cancellation_result,
            "duration_seconds": elapsed,
            "observation_count": len(observations),
            "inventory": inventory,
            "report_sha256": report_hash,
            "report_file": report_file,
        })

    successful = [item for item in results if item["status"] == "complete"]
    inventories = [item["inventory"] for item in successful]
    matches = sum(inventory == inventories[0] for inventory in inventories[1:]) if inventories else 0
    comparisons = max(0, len(inventories) - 1)
    durations = [item["duration_seconds"] for item in successful]

    artifact = {
        "schema_version": 1,
        "suite": "aethron_localhost_repeatability",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "aethron_version": health.get("version"),
            "nmap_version": _nmap_version(),
        },
        "target": TARGET,
        "scope_policy": "Fixed loopback target; no user-supplied target is accepted.",
        "runs_requested": runs,
        "runs_completed": len(successful),
        "runs_failed_or_timed_out": runs - len(successful),
        "metrics": {
            "exact_inventory_matches": matches,
            "repeatability_comparisons": comparisons,
            "inventory_repeatability_rate": matches / comparisons if comparisons else None,
            "median_assessment_duration_seconds": statistics.median(durations) if durations else None,
            "interpretation_limit": (
                "Descriptive repeatability for this host and observation window only; "
                "not vulnerability-detection accuracy or general scanner accuracy."
            ),
        },
        "runs": results,
    }
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return artifact


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-base", default="http://127.0.0.1:8000")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=300, help="Per-assessment timeout in seconds.")
    parser.add_argument("--output", type=Path, default=Path("artifacts/localhost-validation.json"))
    args = parser.parse_args(argv)
    artifact = run_validation(args.api_base, args.runs, args.timeout, args.output)
    print(json.dumps(artifact, indent=2, sort_keys=True))
    return 0 if artifact["runs_failed_or_timed_out"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
