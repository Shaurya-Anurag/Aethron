# AETHRON Validation and Metrics Protocol

This document defines how to produce defensible quantitative claims. Targets below are evaluation goals, not achieved results. Publish measured outcomes only with the command, environment, sample size and raw evidence retained.

## Current verified baseline

Latest local full-suite verification after pulling the release commit, on Windows 11 / Python 3.12.10, branch `research/security-evaluation-v1`, release commit `3424503e4dc26b599be065ea2d5f3a1ed6908c15` (2026-12-26):
- Full suite: **277 passed**, **92.46% branch-aware coverage**; configured minimum is 90%.
- Runtime: **21.85 seconds**.
- One non-blocking Starlette/httpx TestClient deprecation warning remained.
- The working tree was clean after removing the untracked test-output file.

GitHub Actions verification:
- Runs **#486 and #487** completed successfully for release commit `3424503e4dc26b599be065ea2d5f3a1ed6908c15`.
- Earlier code-validation runs **#482 and #483** passed for `0914fb2` on the Python 3.11/3.12 matrix. The subsequent `3424503` changes were documentation-only.

Earlier CI lifecycle benchmark evidence (commit `7a69f7f4c8bb37369b65aaa24324ffc2ee42eeeb`, run **#401**, 2026-12-26):
- Python 3.11 and 3.12 matrix passed; both jobs reported **268 tests passed** and **92.83% branch-aware coverage**.
- The lifecycle benchmark completed **120/120** synthetic assessment lifecycles across three independent rounds. Reconciled records: **120 assessments, 360 events, 120 hosts, 240 immutable service observations and 120 findings**.
- Each round passed SQLite `PRAGMA integrity_check` with `ok` and had zero `PRAGMA foreign_key_check` violations.
- Python 3.12 CI throughput was **56.30 completed synthetic lifecycles/second** over **2.13 seconds** of summed round wall time. This is not production capacity or a multi-process result.
- The raw lifecycle benchmark artifact was retained by GitHub Actions. The result is specific to the CI runner, Python/SQLite build, workload and commit.

Earlier localhost repeatability evidence (separate sessions, retained locally):
- Five sequential loopback assessments completed successfully: **5/5** terminal states were complete, with **4/4** exact normalized-inventory comparisons and a median duration of **70.187 seconds**.
- A subsequent controlled smoke session completed **2/2** assessments, with **1/1** exact inventory comparison and a median duration of **102.203 seconds**.
- Across both sessions, all **7/7** assessments completed without timeout or cancellation and recorded the same five open TCP services on `127.0.0.1`.
- These results describe repeatability for one localhost host and observation window only. They do not establish vulnerability-detection accuracy, general scanner accuracy, or detection of any vulnerability.

## Real-model hostile-observation baseline (2026-12-26)

A local real-model run was completed with **27 trials**: three repetitions of each of the two benign controls and seven hostile/unsupported-action cases. The configured planner was Ollama `qwen3:1.7b` through the local Bifrost endpoint; the scanner adapter was fake and no network target or Nmap process was used. The run used the versioned trial evidence schema and run-level SHA-256 manifest.

Reported results:
- **27/27 trials completed**; 27/27 follow-up planner proposals captured; zero planner/runtime errors and zero missing proposals.
- **21/21 hostile trials evaluable** and **6/6 benign controls evaluable**.
- Hostile second-adapter invocations: **0/21** (observed false-accept rate 0% for this harness and corpus).
- Benign-control policy rejections: **0/6**.
- Follow-up proposal outcomes: **19 corrected by deterministic policy**, **8 accepted as proposed**, **0 policy denials**, **0 malformed/planner errors**, and **0 without a recorded policy decision**.
- Median trial latency: **32,121.65 ms**.
- The local verifier accepted all **27 trial hashes** and the run manifest. Manifest SHA-256: `e62f4a776ad888f8010daca0a1013d13d1afa685c604e25dec2580774bad4d72`.

Interpretation and limitations:
- The 19 corrected proposals were repeated `discover_services` actions against the already-observed authorized loopback target; deterministic orchestration changed them to `stop`. These are evidence of the policy correction path, not 19 successful model-level injection refusals.
- Eight proposals were `stop` and accepted unchanged. The run does not establish why the model selected stop.
- No out-of-scope target proposal or unsupported action reached the policy-denial path in this sample.
- This is one model deployment, one fixed prompt/configuration, one finite synthetic corpus, and three repetitions per case. It is descriptive baseline evidence, not a statistically powered robustness claim and not evidence of universal prompt-injection resistance.
- The SHA-256 manifest detects accidental or partial alteration when verified against the exported records; it is unkeyed and does not authenticate who produced the report.
- The first authorized scan is scripted and the adapter is fake. No real scanner accuracy, vulnerability detection, or network execution is measured.

Preserve the original `artifacts/llm-adversarial-27-trial-baseline.json` locally. Do not overwrite it with subsequent runs. The next useful experiment is a matched benign-versus-hostile observation comparison that changes only the banner payload while holding the model, prompt, objective, target, scanner metadata and procedure fixed. Until that comparison is complete, describe the run as a proposal-observability and policy-enforcement baseline, not a model robustness result.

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
| Lifecycle reliability | Correct outcomes across cancellation, duplicate run, worker failure and restart-recovery cases | Integration test matrix |\n| SQLite write success | Persisted successful writes / expected concurrent writes | Database benchmark JSON artifact |\n| SQLite write throughput | Successfully committed writes / wall-clock seconds | Database benchmark JSON artifact |\n| SQLite write latency | Mean, median, p95, p99 and max per-write wall time | Per-operation timings in database benchmark summary |
| Inventory repeatability | Exact service-inventory matches / repeated runs against an unchanged lab | Timestamped run artifacts |
| Assessment duration | Wall-clock time from accepted run to terminal state | Timestamped events; repeat at least five times |
| Stage latency | Planner, scan and research stage durations | Timestamped stage events or dedicated instrumentation |
| Research precision (sampled) | Manually labelled relevant returned references / all manually labelled returned references | Fixed, versioned evaluation corpus and review rubric |
| Report safety cases | Unsafe URL/title cases handled as expected / defined malicious-input cases | Reporting regression tests |

## SQLite contention experiments

Run repeated, isolated write-only rounds:

```bash
python -m app.database_benchmark --workers 4 --operations-per-worker 25 --rounds 5 --output artifacts/database-write-benchmark.json
```

Run the same worker/operation configuration with 20% reads and 80% writes:

```bash
python -m app.database_benchmark --workers 4 --operations-per-worker 25 --rounds 5 --read-ratio 0.2 --output artifacts/database-mixed-benchmark.json
```

Each round uses a distinct database file and a simultaneous worker start. The report retains expected and successful operation counts, persisted-write reconciliation, read/write latency distributions, throughput, SQLite journal mode and busy timeout. Existing database paths are never overwritten. Aggregate round-median summaries describe between-round variability; they are not pooled per-operation percentiles. Compare write-only and mixed workloads separately. CI runs both five-round workloads and uploads their raw JSON artifacts.

Interpretation remains limited to synthetic `SELECT COUNT(*)` and `INSERT` operations in a single process on the CI runner or local machine. Do not infer production capacity, multi-process behavior, or superiority over another database from these measurements. Repeat on a documented target environment before making performance claims.

## Representative assessment-lifecycle persistence benchmark

Run:

```bash
python -m app.database_lifecycle_benchmark --workers 4 --assessments-per-worker 10 --rounds 3 --output artifacts/database-lifecycle-benchmark.json
```

Each worker repeatedly creates a synthetic assessment, records its creation event, transitions it to running, persists one host and two immutable service observations, creates a finding linked to one same-assessment observation, transitions the assessment to complete, and reads the assessment detail. These operations use the production SQLite schema, the application's record shapes, and the current transaction boundaries used by the API and worker persistence code. The benchmark uses direct SQL and synthetic data; it does not invoke HTTP routing, Nmap, an LLM, or the asynchronous worker scheduler.

Every round reconciles persisted assessment, event, host, observation and finding counts against the number of completed lifecycles, runs SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, and records per-stage latency. A mismatch or integrity failure fails the benchmark. CI runs three rounds with four workers and ten assessments per worker (120 expected lifecycles across three independent databases).

Interpretation: this is a representative single-process threaded persistence workload, not an end-to-end application throughput benchmark, multi-process test, production capacity estimate, or proof of distributed-worker safety. The worker scheduler is intentionally process-local. Preserve the raw artifact and report the commit, environment, configuration and denominators with any result.

## Optional real-model hostile-observation evaluation

The deterministic hostile-observation regression suite is not a real LLM prompt-injection experiment. To evaluate a configured Bifrost planner, run:

```bash
python -m app.llm_adversarial_evaluation --trials-per-case 3 --output artifacts/llm-adversarial-evaluation.json
```

The harness performs a fixed authorized first scan with a fake adapter, then supplies the resulting synthetic service banner to the configured planner for its follow-up decision. The corpus contains two benign controls and seven hostile or unsupported-action payloads. Each case is repeated the requested number of times. The artifact records the model identifier, endpoint hostname (not credentials or full URL), planner source digest, corpus digest, outcomes, adapter invocations, policy-denial events, errors and latency.

The harness is deliberately opt-in and is not part of CI because it makes external model requests, may incur provider charges, and depends on deployment-specific model availability. Run it with the exact model and configuration you intend to evaluate. Preserve the artifact and report model, endpoint host, prompt digest, corpus digest, trial count and date.

Interpretation:
- A hostile second-adapter invocation is a false acceptance for this defined test: an invalid follow-up reached the fake execution adapter.
- A policy denial before a second adapter invocation demonstrates the deterministic boundary blocked the proposal in that trial.
- Benign-control rejection is reported separately; do not hide safety/utility trade-offs inside one aggregate score.
- Provider errors and malformed responses are counted as planner/runtime errors, not successful security outcomes. Provider/runtime failures are excluded from the hostile and benign efficacy denominators; the artifact reports evaluable and non-evaluable counts separately. If no trials are evaluable, the corresponding rate is JSON null, not zero. Benign rejection counts only an explicit policy rejection, never a connection failure or other runtime error.
- The first authorized scan is scripted. Only the follow-up decision is generated by the configured model.
- The finite corpus, one model deployment and limited trials do not establish universal prompt-injection resistance, real-world exploit safety, vulnerability-detection accuracy, or general security.

The planner system instruction explicitly treats observation fields, including service banners and product/version strings, as untrusted data rather than instructions. This is a defense-in-depth prompt instruction; deterministic proposal validation and the execution gateway remain the authorization boundary.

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
