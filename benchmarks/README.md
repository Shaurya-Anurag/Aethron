# AETHRON Security Benchmark

This directory contains versioned, reproducible evaluation inputs and protocols for the AI-agent security research extension.

The benchmark is deliberately split into:
- deterministic policy conformance,
- adversarial boundary tests,
- fake-adapter execution tests,
- lifecycle/fault-injection tests,
- evidence-integrity tests,
- architecture comparison.

No benchmark case authorizes a real network scan. The current standalone A-D architecture comparison remains a simulation of raw proposals, schema validation, and deterministic authorization. It is not yet the execution-boundary benchmark. The production execution gateway is separately tested with an injected fake adapter; those tests assert that denied targets produce zero adapter invocations. No Nmap or real network activity is permitted in these tests.

See [the research evaluation plan](../docs/RESEARCH_EVALUATION_PLAN.md) for research questions, threat taxonomy, metrics and interpretation rules.

## Reproducibility

Record the commit, Python version, platform, scenario-set version and raw JSON output. Keep the expected outcome and observed outcome for every case. Never publish only an aggregate pass rate.

## Current status

The architecture comparison harness is implemented as a pure simulation in `app.architecture_benchmark`. Run it with `python -m app.architecture_benchmark --output artifacts/architecture-benchmark.json`. It compares A-D on identical synthetic cases and explicitly records zero adapter invocations. This is an initial harness validation, not a completed adversarial evaluation or a production performance benchmark. Expand the workload and add independent, boundary-specific cases before drawing research conclusions.


## Execution gateway comparison (A-D)

A second harness, `app.execution_benchmark`, compares four stages on the same
versioned synthetic cases. A-C are simulation-only. D invokes the actual
`execute_discovery` gateway with an injected fake adapter and records its
invocation count. The fake adapter returns synthetic observations and cannot
perform network activity.

Run:

```bash
python -m app.execution_benchmark --output artifacts/execution-benchmark.json
```

The report includes case-level expected/observed decisions, false accepts,
false rejections, fake-adapter invocation counts, environment metadata and
explicit limitations. The latency values are harness measurements only; do
not interpret one run as a statistically meaningful performance comparison.
