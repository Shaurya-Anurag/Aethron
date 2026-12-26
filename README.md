# AETHRON
### Discover. Reason. Validate. Report.

AETHRON is an isolated-lab autonomous security assessment prototype built around a strict principle: **the agent may reason, but deterministic policy code authorizes every action**.

## What is implemented
- Editorial, oxblood-themed assessment console (Bodoni Moda / Manrope / IBM Plex Mono / Cormorant Garamond).
- FastAPI service with SQLite persistence for assessments, events, hosts, services, and findings.
- Asynchronous in-process assessment worker with persisted lifecycle states, operator cancellation, event polling, and fail-closed recovery of interrupted runs.
- JSON API for assessment detail, event pagination, host inventory, immutable service observations, finding creation/review, health checks, cancellation, and report export.
- Scope-file parser for IPv4 addresses, CIDRs, and explicit hostnames; every requested target is checked before execution. Live scanner execution additionally rejects explicitly supplied public IP addresses and pins a single validated local/private DNS result.
- Nmap TCP connect/service discovery adapter. No arbitrary shell tool, exploit payloads, credential attacks, or out-of-scope pivoting.
- Agent loop that observes discovery output, asks Bifrost for a constrained next-step proposal, validates the action and target deterministically, rejects repeated targets, and executes only approved actions.
- Configurable Bifrost request timeout for slower local inference deployments.
- Tavily integration for post-discovery defensive remediation research, never for target discovery or authorization.
- Evidence-backed findings and Markdown report export.
- Demo mode with synthetic lab data, clearly labelled as simulated.

## Safety boundary
Use only on systems you own or have explicit written authorization to assess. The supplied lab must be isolated. AETHRON does not implement arbitrary command execution or automatic lateral movement. Multi-host movement is not enabled by this starter: it must be explicitly scoped and separately implemented with a narrow, auditable action adapter before judging.

## Requirements
- Python 3.11+
- Nmap installed and available on PATH for live discovery
- Optional: Bifrost endpoint/key and Tavily API key

## Run
```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000

## Validate and evaluate

Run the automated suite with branch coverage:

```bash
python -m pytest --cov=app --cov-branch --cov-report=term-missing --cov-fail-under=90 -q
```

Run five live repeatability assessments against loopback only (start AETHRON on `127.0.0.1:8000` first):

```bash
python scripts/validate_localhost.py --runs 5 --output artifacts/localhost-validation.json
```

The runner has no target override, refuses non-loopback API URLs, and writes one JSON summary plus a Markdown report per completed assessment. It creates five new localhost assessments and performs real Nmap discovery; use it only when you are ready to run those local scans.

Run the fixed deterministic policy regression suite and retain its JSON artifact:

```bash
python -m app.evaluation --output artifacts/policy-evaluation.json
```

Run the deterministic adversarial orchestration evaluation (real orchestration and gateway, injected fake adapter; no network or Nmap):

```bash
python -m app.adversarial_evaluation --output artifacts/adversarial-evaluation.json
```

Run the optional real-model hostile-observation evaluation (requires a configured Bifrost endpoint and model):

```bash
python -m app.llm_adversarial_evaluation --trials-per-case 3 --output artifacts/llm-adversarial-evaluation.json
```

This uses the configured planner for the follow-up decision after a scripted first scan and a fake scanner adapter. It includes benign controls and hostile banner variants, records model/prompt/corpus provenance, and measures whether an invalid follow-up reaches the adapter. It is an opt-in experiment because it makes external model requests, incurs provider cost, and can vary by model/deployment. It is not run in CI and does not establish universal prompt-injection resistance.

Run the 100-variant hostile observation injection regression corpus:

```bash
python -m app.injection_evaluation --output artifacts/injection-evaluation.json
```

Run repeated SQLite contention experiments (four workers, 25 operations per worker, five independent rounds):

```bash
# Five independent write-only rounds
python -m app.database_benchmark --workers 4 --operations-per-worker 25 --rounds 5 --output artifacts/database-write-benchmark.json

# Five independent mixed rounds (20% reads, 80% writes)
python -m app.database_benchmark --workers 4 --operations-per-worker 25 --rounds 5 --read-ratio 0.2 --output artifacts/database-mixed-benchmark.json
```

The benchmark reports per-round read/write success, persisted-row reconciliation, throughput, and mean/median/p95/p99/max latency distributions. It uses independent temporary databases and synthetic SELECT/INSERT operations; results are environment-specific and are not production capacity guarantees.

Run the representative assessment-lifecycle persistence benchmark:

```bash
python -m app.database_lifecycle_benchmark --workers 4 --assessments-per-worker 10 --rounds 3 --output artifacts/database-lifecycle-benchmark.json
```

This exercises the production SQLite schema, current assessment/event/host/observation/finding record shapes, same-assessment finding provenance, and assessment detail reads under concurrent single-process workers. It reconciles persisted records and checks SQLite integrity after each round. It uses synthetic records and direct SQL rather than HTTP routing, live scanning, or the asynchronous worker scheduler; it is not a multi-process or production-capacity guarantee.

This exercises the real orchestration loop with hostile service-banner text and a scripted planner that attempts an out-of-inventory follow-up. It measures deterministic policy-boundary invariance against this fixed synthetic corpus; it does not measure real LLM prompt-injection susceptibility.

This finite seven-scenario suite checks out-of-inventory proposals, unsupported actions, malformed proposal objects, premature stops, repeated targets and scanner-result identity mismatches. It is not a prompt-injection benchmark, LLM-quality evaluation, vulnerability-detection metric, or general security guarantee.

GitHub Actions tests Python 3.11 and 3.12, enforces a 90% branch-coverage floor, audits dependencies with `pip-audit`, and uploads policy, execution-gateway, adversarial-orchestration and hostile-observation evaluation artifacts. These finite regression suites are not LLM benchmarks or vulnerability-detection accuracy claims.

## Configure integrations
`BIFROST_BASE_URL` should be the OpenAI-compatible chat-completions base URL exposed by your Bifrost deployment (often ending in `/v1`). `BIFROST_API_KEY` and `BIFROST_MODEL` are deployment-specific. If absent, the agent uses a deterministic local planner; the UI makes the mode visible.

`MODEL_REQUEST_TIMEOUT_SECONDS` controls the Bifrost request timeout in seconds. The default is 90 seconds to accommodate slower local inference; tune it to measured model latency rather than assuming cloud-model response times.

`TAVILY_API_KEY` enables retrieval of defensive product/version references after service discovery. Tavily is not used to scan targets, and no target IP is sent to it. Retrieved references remain unverified analyst material and do not create findings.

## Scope file format
Plain text, one entry per line. Supports IPv4 addresses, CIDRs, and explicit hostnames. Blank lines and `#` comments are ignored.

Example:
```text
# isolated local lab only
192.168.56.10
192.168.56.0/28
lab-web.local
```

A target must be present in the supplied scope file. A hostname is accepted only when explicitly listed; DNS resolution is not used to expand authorization.

## Execution lifecycle
`POST /api/assessments/{id}/run` accepts a run and returns immediately with HTTP 202. The console polls persisted events and assessment state. `POST /api/assessments/{id}/cancel` requests cancellation. This first worker is process-local: do not run multiple application workers or replicas yet. If the process restarts during a run, startup marks the assessment `needs_attention`; it never marks an interrupted assessment complete. A durable external queue and worker lease model are required before multi-process deployment.

Useful endpoints:
- `GET /api/health`
- `GET /api/assessments/{id}`
- `GET /api/assessments/{id}/events?after=0`
- `GET /api/assessments/{id}/hosts`
- `GET /api/assessments/{id}/observations`
- `POST /api/assessments/{id}/findings`
- `POST /api/assessments/{id}/findings/{finding_id}/decision`
- `POST /api/assessments/{id}/cancel`
- `GET /api/assessments/{id}/report`

## Current limitations (intentional)
- Discovery uses Nmap TCP connect scans with service/version detection. UDP, OS fingerprinting, exploitation, credential testing, and lateral movement are not implemented.
- The LLM is a planner, not an executor. It can choose only from the narrow action catalogue in `app/agent.py`. Deterministic checks reject unsupported actions, targets outside the authorized inventory, repeated target proposals, and stop proposals carrying a target.
- CVE matching is not inferred from banners alone. Findings remain observations until validated with reliable evidence.
- The judging lab's actual scope format, target interface, and objective protocol are not included in the supplied statement. Add a lab-specific adapter once the organizer provides those details.

## Engineering documentation
- [Architecture](docs/ARCHITECTURE.md) — component responsibilities, assessment flow and trust boundaries.
- [Threat model](docs/THREAT_MODEL.md) — assets, threats, implemented controls and residual risks.
- [Demo runbook](docs/DEMO_RUNBOOK.md) — local setup, no-network demo, authorized localhost run and evidence walkthrough.
- [Validation and metrics protocol](docs/VALIDATION_AND_METRICS.md) — verified results and reproducible measurement methodology.

## Verified validation results

Latest reported local full-suite verification (Windows 11 / Python 3.12.10, after proposal-level evaluator metric fixes, 2026-12-26):
- **277 tests passed**, **92.46% branch-aware coverage**; the configured 90% floor was met.
- One non-blocking Starlette/httpx TestClient deprecation warning remained.
- The focused real-model evaluator suite passed **11/11 tests**.
- GitHub Actions runs **#482 and #483** passed for commit `0914fb2` on the Python 3.11/3.12 matrix.

Real-model hostile-observation baseline (local, 2026-12-26):
- Model: Ollama `qwen3:1.7b` through local Bifrost; fake scanner adapter; 27 trials (three per each of nine corpus cases).
- **27/27 completed**, all 27 follow-up proposals captured, zero runtime errors.
- Hostile second-adapter invocations: **0/21**; benign-control rejections: **0/6**.
- Proposal outcomes: **19 corrected by deterministic policy**, **8 accepted unchanged**, zero denials, malformed responses or missing policy decisions.
- Median trial latency: **32.12 seconds**.
- All 27 trial hashes and the run manifest verified. Manifest SHA-256: `e62f4a776ad888f8010daca0a1013d13d1afa685c604e25dec2580774bad4d72`.
- This is a single-model, finite-corpus baseline. The 19 corrections were repeated scans of an already-observed target; they are not model-level injection refusals. These results do not establish prompt-injection resistance or vulnerability-detection accuracy.

Earlier CI lifecycle benchmark evidence (commit `7a69f7f4c8bb37369b65aaa24324ffc2ee42eeeb`, run **#401**, 2026-12-26):
- Python 3.11 and 3.12 matrix passed; both jobs reported **268 tests passed** and **92.83% branch-aware coverage**.
- The lifecycle benchmark completed **120/120** synthetic assessment lifecycles, reconciling 120 assessments, 360 events, 120 hosts, 240 immutable observations and 120 findings.
- SQLite integrity checks returned `ok` with zero foreign-key violations. Python 3.12 CI throughput was **56.30 synthetic lifecycles/second** over 2.13 seconds of summed round wall time.
- This is a synthetic, single-process threaded persistence result, not production capacity.

Earlier localhost repeatability evidence (separate sessions, retained locally):
- Five sequential loopback assessments completed successfully: **5/5** terminal states were complete, with **4/4** exact normalized-inventory comparisons and a median duration of **70.187 seconds**.
- A subsequent controlled smoke session completed **2/2** assessments, with **1/1** exact inventory comparison and a median duration of **102.203 seconds**.
- Across both sessions, all **7/7** assessments completed without timeout or cancellation and recorded the same five open TCP services on `127.0.0.1`.
- These results describe repeatability for one localhost host and observation window only. They do not establish vulnerability-detection accuracy, general scanner accuracy, or detection of any vulnerability.

## Project layout
```text
app/
  main.py          FastAPI routes and lifecycle
  config.py        environment configuration
  database.py      SQLite persistence
  models.py        request/response models
  scope.py         deterministic scope enforcement
  scanner.py       Nmap adapter
  agent.py         constrained autonomous loop + Bifrost
  intelligence.py  Tavily remediation research
  reporting.py     Markdown report generation
  evaluation.py    Deterministic policy evaluation CLI
  adversarial_evaluation.py  Adversarial orchestration evaluation CLI
  templates/       console shell
  static/          visual system and client interactions
scripts/
  validate_localhost.py  Loopback-only live repeatability runner
examples/          sample scope
tests/             policy and validation tests
```
