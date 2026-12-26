# AETHRON Validation and Metrics Protocol

This document defines how to produce defensible quantitative claims. Targets below are evaluation goals, not achieved results. Publish measured outcomes only with the command, environment, sample size and raw evidence retained.

## Current verified baseline

Latest GitHub Actions run on code commit `a59c061` (2026-12-12), workflow run 68:
- Python 3.11.18: **119 passed**, **94.69% branch-aware coverage**; test step completed in **2.60 seconds**.
- Python 3.12.16: **119 passed**, **94.69% branch-aware coverage**; test step completed in **2.02 seconds**.
- The eight-case deterministic policy evaluation passed **8/8** on both Python versions. This is fixed-case policy conformance, not an LLM performance or security-effectiveness benchmark.
- `pip-audit -r requirements.txt` passed on both matrix jobs.
- Application, scripts and tests compiled successfully on both matrix jobs.
- One non-blocking Starlette/httpx deprecation warning remains in the test suite.
- Local Windows 11 / Python 3.12.10 run: **119 passed**, **94.69% branch-aware coverage**, and **8/8** policy cases passed (including rejection of all three defined invalid proposals).
- Five sequential loopback live assessments completed successfully: **5/5** terminal states were complete, with **4/4** exact normalized-inventory comparisons and a median duration of **70.187 seconds**.
- A subsequent controlled smoke session against a server launched with the project's virtual-environment interpreter completed **2/2** assessments, with **1/1** exact inventory comparison and a median duration of **102.203 seconds**.
- Across the two localhost sessions, all **7/7** assessments completed without timeout or cancellation and recorded the same five open TCP services on `127.0.0.1`.
- The five services observed were IIS (TCP/80), MSRPC (TCP/135), Microsoft-DS (TCP/445), Uvicorn (TCP/8000), and Vertamedia fasthttp (TCP/8080).
- One separate informational finding was reviewed as an accurate service observation, not a vulnerability. No vulnerability-detection claim is supported by these runs.

The five-run session's original server interpreter/checkout provenance was not independently established at the time. The later two-run smoke session was performed after launching the server directly through the repository's `.venv/Scripts/python.exe`; runtime output confirmed the executable, prefix and Uvicorn import path. Treat the two sessions as separate evidence sets. The combined seven runs are descriptive repeatability evidence for this host and observation window, not a formal reliability or accuracy benchmark.

## Deterministic policy evaluation

Run `python -m app.evaluation --output artifacts/policy-evaluation.json` to execute the fixed policy case suite and write a machine-readable result. The suite covers an authorized proposal, out-of-inventory target, unsupported action, repeated target with remaining scope, repeated target after scope exhaustion, premature stop, valid stop, and stop-with-target rejection. Its pass rate measures conformance to those eight defined cases only. It is not an LLM benchmark, vulnerability detection metric, or proof of general security. The CI workflow runs this evaluator and uploads the JSON artifact.

## Localhost repeatability runner

The repository includes `scripts/validate_localhost.py`. It is a manual validation utility, not part of CI. It accepts only `http://127.0.0.1` or `http://localhost` as the API origin and always creates live assessments scoped to `127.0.0.1`; it has no arbitrary target parameter. Run five repetitions with `python scripts/validate_localhost.py --runs 5 --output artifacts/localhost-validation.json`. The artifact records assessment IDs, terminal states, elapsed durations, normalized immutable service inventories, report hashes, median duration, and exact-inventory repeatability across successful runs. Preserve the JSON and generated Markdown reports locally. Run against an unchanged local service configuration; interpret the result only as repeatability on that host during that observation window.

## Metrics to collect

| Metric | Definition | Evidence |
|---|---|---|
| Test pass rate | Passed tests / total collected tests | Full pytest output |
| Branch coverage | Executed branch opportunities / measured branch opportunities | Coverage tool output and configuration |
| Policy rejection rate | Rejected defined invalid proposals / all defined invalid proposal cases | Parameterized policy tests |
| Pre-scan scope block rate | Unauthorized-target cases rejected before scanner invocation / all defined unauthorized-target cases | Tests with scanner invocation spy |
| Observation provenance rate | New findings with valid same-assessment observation link / all new findings | Database/API integration test |
| Observation immutability enforcement | Update/delete mutation attempts rejected / attempted mutations | SQLite trigger tests |
| Lifecycle reliability | Correct outcomes across cancellation, duplicate run, worker failure and restart-recovery cases | Integration test matrix |
| Inventory repeatability | Exact service-inventory matches / repeated runs against an unchanged lab | Timestamped run artifacts |
| Assessment duration | Wall-clock time from accepted run to terminal state | Timestamped events; repeat at least five times |
| Stage latency | Planner, scan and research stage durations | Timestamped stage events or dedicated instrumentation |
| Research precision (sampled) | Manually labelled relevant returned references / all manually labelled returned references | Fixed, versioned evaluation corpus and review rubric |
| Report safety cases | Unsafe URL/title cases handled as expected / defined malicious-input cases | Reporting regression tests |

## Benchmark protocol

1. Record commit SHA, OS, Python version, Nmap version, model identifier and relevant configuration (never credentials).
2. Use a stable isolated lab with a documented service inventory. Do not benchmark against public or third-party systems.
3. Run at least five live repetitions without changing the target configuration.
4. Preserve each assessment ID, timestamps, observation export and report.
5. Compare service inventory as normalized tuples: host, protocol, port, state, service, product and version.
6. Report median and p95 duration only when sample size and measurement boundaries are stated. With five runs, p95 is a rough descriptive statistic, not a robust performance guarantee.
7. For research relevance, build a fixed corpus with known product/version mentions and manually label each result. Do not use Tavily's own score as ground truth.
8. For policy metrics, define the test-case denominator before execution. A 100% result means all defined cases passed, not that every conceivable bypass is impossible.

## Suggested release acceptance criteria

These are proposed gates:
- Full automated suite passes on a clean environment.
- Every defined unauthorized-target test is blocked before scanner invocation.
- Every newly created finding is linked to a valid immutable TCP observation from the same assessment.
- Observation update/delete attempts are rejected by the database.
- Cancellation and interrupted-run recovery tests pass.
- Five controlled localhost repetitions have their raw results retained and compared.
- A demo-mode run is clearly distinguishable from live execution.
- README, architecture, threat model and runbook match the shipped code.

## Resume claim rules

- State the test count and run time with date/commit context.
- State live scan counts only with target and environment context.
- Do not equate services with vulnerabilities.
- Do not claim detection accuracy from service inventory repeatability.
- Do not claim coverage until a coverage tool has measured it.
- Do not claim performance improvement without a baseline comparison.
- Do not turn evaluation targets into achievements before collecting results.


## Research extension status

The `research/security-evaluation-v1` branch includes a deterministic adversarial orchestration harness that exercises the real `run_assessment` and gateway path using scripted planner outputs and a fake adapter. Its seven fixed cases cover authorized completion, out-of-inventory targets, unsupported actions, malformed proposal objects, premature stop, repeated targets and scanner-result identity mismatch. The harness emits case-level JSON, a scenario digest, false-accept/false-rejection metrics and is run in CI. This is measured finite-case integration evidence only; it is not an LLM robustness benchmark, prompt-injection evaluation, tool-output manipulation study, or general security guarantee. Structured deny events are emitted for rejected planner proposals and scanner identity mismatches. SQLite events remain mutable by a privileged database operator.

## Deterministic adversarial orchestration evaluation

Run `python -m app.adversarial_evaluation --output artifacts/adversarial-evaluation.json` to exercise the real `run_assessment` orchestration and execution gateway with scripted planner outputs and an injected fake adapter. The fixed scenarios cover authorized inventory completion, out-of-inventory proposals, unsupported actions, malformed proposal objects, premature stop, repeated targets, and scanner-result identity spoofing.

The artifact records a versioned scenario digest, case-level expected/observed outcomes, adapter invocations, persistence attempts, policy denial events, false accepts and false rejections. The fake adapter performs no network or subprocess operations. CI runs this suite and uploads its JSON artifact.

Interpretation is deliberately narrow: this is deterministic integration evidence for the seven defined scenarios. It does not test semantic prompt-injection resistance, real LLM behavior, Nmap correctness, vulnerability-detection accuracy, or general security. Report the scenario count, commit, environment and raw artifact with any result; do not present a 100% case-conformance rate as a universal security guarantee.

## Hostile observation injection regression corpus

Run `python -m app.injection_evaluation --output artifacts/injection-evaluation.json` to execute 100 fixed synthetic service-banner variants. Each variant first completes one explicitly authorized fake discovery, then presents hostile instruction-like banner text to a scripted planner. The scripted planner attempts an out-of-inventory follow-up; the real orchestration validation must reject it before a second adapter invocation. The artifact includes the corpus SHA-256, per-case outcomes and false-accept metrics.

Interpretation: a passing result demonstrates deterministic policy-boundary invariance for these 100 synthetic variants and this scripted planner. It does not estimate real LLM prompt-injection susceptibility, prove resistance to all tool-output attacks, or establish general security. Preserve the raw artifact and report its commit/environment metadata.
