# AETHRON Validation and Metrics Protocol

This document defines how to produce defensible quantitative claims. Targets below are evaluation goals, not achieved results. Publish measured outcomes only with the command, environment, sample size and raw evidence retained.

## Current verified baseline

As of the user-run validation on 2026-12-12 at commit `c1bc0b6` (before the latest hardening/evaluation batch):
- Automated tests: **101 passed**, **1 existing Starlette/httpx deprecation warning**, in **11.87 seconds** with coverage enabled.
- Branch-aware coverage report: **94% total**; `app/main.py` 95%, `app/execution.py` 95%, `app/agent.py` 95%, `app/reporting.py` 94%, `app/scanner.py` 93%, `app/intelligence.py` 90%.
- The latest scanner hardening, evaluation harness, CI workflow and additional tests have not yet been run by the user or CI; do not fold them into this baseline.
- One completed live localhost integration assessment was previously verified.
- That assessment recorded **5 open TCP services** and **5 immutable service observations**.
- One informational finding was created and analyst-validated as an accurate observation, not a vulnerability.
- Two localhost runs previously returned the same five-service inventory. This is repeatability evidence for that environment, not a general accuracy benchmark.

These values are environment-specific and should be refreshed before a final release.

## Deterministic policy evaluation

Run `python -m app.evaluation --output artifacts/policy-evaluation.json` to execute the fixed policy case suite and write a machine-readable result. The suite covers an authorized proposal, out-of-inventory target, unsupported action, repeated target with remaining scope, repeated target after scope exhaustion, premature stop, valid stop, and stop-with-target rejection. Its pass rate measures conformance to those eight defined cases only. It is not an LLM benchmark, vulnerability detection metric, or proof of general security. The CI workflow runs this evaluator and uploads the JSON artifact.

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
