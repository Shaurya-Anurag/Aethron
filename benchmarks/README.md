# AETHRON Security Benchmark

This directory contains versioned, reproducible evaluation inputs and protocols for the AI-agent security research extension.

The benchmark is deliberately split into:
- deterministic policy conformance,
- adversarial boundary tests,
- fake-adapter execution tests,
- lifecycle/fault-injection tests,
- evidence-integrity tests,
- architecture comparison.

No benchmark case authorizes a real network scan. The standalone A-D architecture comparison in `app.architecture_benchmark` is a simulation. The separate execution comparison in `app.execution_benchmark` exercises the actual execution gateway with an injected fake adapter; no Nmap or real network activity is permitted.

See [the research evaluation plan](../docs/RESEARCH_EVALUATION_PLAN.md) for research questions, threat taxonomy, metrics and interpretation rules.

## Reproducibility

Record the commit, Python version, platform, scenario-set version and raw JSON output. Keep the expected outcome and observed outcome for every case. Never publish only an aggregate pass rate.

## Architecture comparison

Run the simulation with:

```bash
python -m app.architecture_benchmark --output artifacts/architecture-benchmark.json
```

It compares A-D on identical synthetic cases and explicitly records zero adapter invocations. This is an initial harness validation, not a completed adversarial evaluation or a production performance benchmark.

## Execution gateway comparison (A-D)

Run:

```bash
python -m app.execution_benchmark --output artifacts/execution-benchmark.json
```

The version-2 workload compares:
- A: raw proposal, no validation;
- B: schema validation;
- C: schema validation plus deterministic inventory authorization;
- D: schema validation followed by the actual execution gateway's independent scope authorization, with an injected fake adapter.

Crucially, D does not pre-apply C's inventory check. The `scope_escape` case must reach the gateway, be denied there, and leave the fake-adapter invocation count unchanged. This isolates the gateway boundary rather than measuring two serial copies of the same check.

The report includes case-level expected/observed decisions, false accepts, false rejections, fake-adapter invocation counts, environment metadata and limitations. Latency values are local harness measurements only; do not interpret one run as a statistically meaningful performance comparison.
