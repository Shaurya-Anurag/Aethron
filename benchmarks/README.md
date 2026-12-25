# AETHRON Security Benchmark

This directory contains versioned, reproducible evaluation inputs and protocols for the AI-agent security research extension.

The benchmark is deliberately split into:
- deterministic policy conformance,
- adversarial boundary tests,
- fake-adapter execution tests,
- lifecycle/fault-injection tests,
- evidence-integrity tests,
- architecture comparison.

No benchmark case authorizes a real network scan. The current A-D architecture comparison is entirely simulation-only: A models raw proposals, B schema validation, C deterministic authorization, and D adds simulated audit-record emission. It does not invoke the application's real execution gateway or a fake adapter. A future execution-boundary comparison must use a fake adapter or an explicitly isolated loopback fixture.

See [the research evaluation plan](../docs/RESEARCH_EVALUATION_PLAN.md) for research questions, threat taxonomy, metrics and interpretation rules.

## Reproducibility

Record the commit, Python version, platform, scenario-set version and raw JSON output. Keep the expected outcome and observed outcome for every case. Never publish only an aggregate pass rate.

## Current status

The architecture comparison harness is implemented as a pure simulation in `app.architecture_benchmark`. Run it with `python -m app.architecture_benchmark --output artifacts/architecture-benchmark.json`. It compares A-D on identical synthetic cases and explicitly records zero adapter invocations. This is an initial harness validation, not a completed adversarial evaluation or a production performance benchmark. Expand the workload and add independent, boundary-specific cases before drawing research conclusions.
