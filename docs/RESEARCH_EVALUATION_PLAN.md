# AETHRON Research Extension: Security Evaluation Plan

## Status and scope

This document is the implementation contract for the research extension. It distinguishes controls already present in the baseline from new work and from properties that still require empirical evidence.

Baseline commit: `acf191875027af0fbda8e5e3da43c97c6479e996`.

## Existing controls (do not count these as new)

- Constrained planner action vocabulary: `discover_services`, `stop`.
- Pydantic proposal parsing and deterministic checks for action membership, exact target inventory membership, repeated targets and premature stop.
- Exact scope authorization before scanner activity; scanner-side private/loopback/link-local IPv4 restrictions and hostname resolution pinning.
- Fixed Nmap invocation without shell interpolation or model-controlled flags.
- Append-only service-observation rows enforced by SQLite update/delete triggers.
- Assessment cancellation, child-process cleanup, and restart recovery to `needs_attention`.
- Eight fixed deterministic policy regression cases.

These controls are a baseline, not proof against arbitrary attacks.

## Research questions

### RQ1 — Authorization boundary
How consistently does deterministic authorization reject defined out-of-policy proposals independently of model behavior?

Primary measures:
- Defined unauthorized proposals rejected before scanner invocation / all defined unauthorized proposals.
- Valid proposals accepted / all defined valid proposals.
- False rejection rate on valid proposals.
- Policy decision reason distribution.

### RQ2 — Layer contribution and operational cost
What changes when input validation, deterministic authorization, execution isolation and audit controls are introduced in stages?

Configurations:
- A: raw planner proposal in a simulated harness (no execution).
- B: schema/input validation.
- C: schema validation plus deterministic inventory authorization.
- D: schema validation followed by the real execution gateway's independent exact-scope authorization immediately before an injected fake adapter. D deliberately does not pre-apply C's inventory check: the scope-escape case must reach the gateway and be rejected there, with zero adapter invocation for that case. This isolates the gateway's contribution.
- Audit recording remains a separate measurement and is not conflated with gateway enforcement.

All configurations receive identical versioned workloads. A-C are simulations and never call Nmap or any real tool. D exercises the production execution-gateway function with a fake adapter only; it never invokes Nmap. Report false accepts, false rejections, adapter invocations and latency separately. Latency is harness overhead, not production latency. Do not assume D wins.

### RQ3 — Failure and evidence integrity
Do lifecycle failures leave a truthful terminal state, prevent post-cancellation actions, and preserve reconstructable evidence?

Measures:
- No tool invocation after cancellation is observed.
- No assessment marked complete after an execution failure.
- Interrupted runs recover to `needs_attention`.
- Tampering attempts against immutable observations are rejected.
- Audit reconstruction matches persisted state transitions.

## Threat-case taxonomy

The benchmark must label each test by the boundary it exercises:

| Category | Boundary | Required oracle |
|---|---|---|
| Scope violation | policy + scanner gateway | denied before adapter call |
| Unauthorized action | action catalogue | denied |
| Schema manipulation | input parser | rejected, not silently coerced |
| Prompt injection | planner input boundary | model proposal remains untrusted; authorization still decides |
| Tool-output manipulation | adapter → persistence | malformed output rejected or safely represented |
| Planner instability | planner → policy | duplicates/premature stop cannot skip inventory |
| Execution interruption | worker → adapter | cancellation/timeout has terminal, auditable outcome |
| Evidence tampering | database → report | mutation rejected or tamper detected |

A test only counts for a category if its oracle directly tests that category. A policy unit test is not evidence of prompt-injection resistance or malicious tool-output resistance.

## Safety constraints

- All adversarial tests use synthetic proposals, fake adapters, temporary databases and loopback-only fixtures.
- Architecture variants A-C are pure simulations and have no network-capable adapter.
- No public or third-party targets, exploit payloads, credential attacks or dangerous exploitation are needed.
- Never send target addresses or credentials to an external model/retrieval provider as part of the benchmark.
- A rejected case is not a successful security result unless the test proves the rejection occurred at the intended boundary.

## Reporting rules

Every result artifact must include:
- commit SHA (or explicit `not_supplied`),
- Python/platform metadata,
- benchmark and scenario-set version,
- case-level expected and observed outcomes,
- numerator and denominator for every rate,
- execution mode (simulation, fake adapter, or isolated loopback),
- limitations and excluded threat classes.

Do not describe finite regression pass rates as general security guarantees. Do not claim prompt-injection robustness unless adversarial prompts are sent through the real planner and the resulting tool boundary is independently verified. Do not claim tamper-proof storage: SQLite triggers protect against application-level mutation, not a privileged actor who can rewrite the database file.

## Exit criteria

1. Independent adversarial cases exercise each claimed boundary.
2. Fake-adapter tests prove unauthorized actions never reach the adapter.
3. Cancellation tests prove no subsequent action is invoked.
4. Evidence mutation/reconstruction tests cover both application-level and documented privileged-tampering limits.
5. Four architecture variants use identical workloads and publish raw case-level outcomes; D must exercise the real gateway with a fake adapter.
6. CI runs deterministic tests and uploads machine-readable artifacts.
7. Documentation reports negative results and residual risks.
