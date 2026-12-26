# AETHRON v0.1.0

**Discover. Reason. Validate. Report.**

AETHRON is a local-first, isolated-lab security assessment prototype built around a deterministic authorization boundary: the planner may propose actions, but policy code validates every action before the execution adapter can run it.

## Included

- FastAPI assessment console and JSON API.
- SQLite persistence for assessments, events, hosts, immutable service observations and findings.
- Process-local asynchronous worker with cancellation and fail-closed interrupted-run recovery.
- Explicit target scope validation and constrained Nmap TCP service discovery.
- Optional Bifrost planner integration with deterministic proposal validation.
- Optional defensive remediation research integration.
- Evidence-linked findings, review workflow and Markdown report export.
- Synthetic demo mode.
- Deterministic policy, adversarial orchestration, hostile-observation and persistence evaluation harnesses.

## Verified validation

- **277 tests passed** on Windows 11 / Python 3.12.10.
- **92.46% branch-aware coverage**, exceeding the configured 90% minimum.
- Full suite completed in **21.85 seconds**.
- GitHub Actions runs **#486 and #487** passed for the release commit.
- A local 27-trial real-model hostile-observation baseline completed with all trial hashes and the run manifest verified.

The real-model baseline used Ollama `qwen3:1.7b`, a finite synthetic corpus and a fake scanner adapter. Its results are descriptive only; they do not establish prompt-injection resistance, scanner accuracy or vulnerability-detection accuracy.

## Safety and limitations

- Use only against systems you own or are explicitly authorized to assess.
- Designed for local, isolated-lab use; do not expose it as a public or multi-user service.
- The assessment worker is process-local; multiple application workers/replicas and distributed execution are not supported.
- Discovery is limited to Nmap TCP connect/service detection.
- No exploitation, credential attacks, UDP scanning, OS fingerprinting or lateral movement.
- The LLM is a constrained planner, not an executor; deterministic policy and the execution gateway remain the authorization boundary.
- No independent third-party security audit has been performed.
- This release is a prototype, not a production security product.

## Getting started

See the [README](README.md) for setup, configuration, demo mode, validation commands and operational constraints. See [docs/VALIDATION_AND_METRICS.md](docs/VALIDATION_AND_METRICS.md) for experiment methodology and evidence interpretation.
