# AETHRON Security Benchmark

This directory contains versioned, reproducible evaluation inputs and protocols for the AI-agent security research extension.

The benchmark is deliberately split into:
- deterministic policy conformance,
- adversarial boundary tests,
- fake-adapter execution tests,
- lifecycle/fault-injection tests,
- evidence-integrity tests,
- architecture comparison.

No benchmark case authorizes a real network scan. Architecture variants A-C are simulation-only. Any future D execution-gateway evaluation must use a fake adapter or an explicitly isolated loopback fixture.

See [the research evaluation plan](../docs/RESEARCH_EVALUATION_PLAN.md) for research questions, threat taxonomy, metrics and interpretation rules.

## Reproducibility

Record the commit, Python version, platform, scenario-set version and raw JSON output. Keep the expected outcome and observed outcome for every case. Never publish only an aggregate pass rate.

## Current status

This is the benchmark protocol scaffold. It must not be represented as a completed adversarial evaluation until the scenario runner, boundary-specific tests and raw artifacts have been executed in CI.
