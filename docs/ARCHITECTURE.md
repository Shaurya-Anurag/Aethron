# AETHRON Architecture

## Purpose

AETHRON is a local-first security assessment prototype combining constrained AI-assisted planning with deterministic authorization and a narrow Nmap TCP service-discovery adapter.

**Core invariant:** the planner proposes; application policy authorizes; the scanner executes only the fixed operation implemented by the adapter.

## Runtime components

| Component | Responsibility |
|---|---|
| FastAPI (app/main.py) | UI/API routes, assessment creation, lifecycle endpoints, finding review and report export |
| Scope parser (app/scope.py) | Parses IPv4 addresses, IPv4 CIDRs and explicitly listed hostnames; authorizes exact targets |
| Planner (app/agent.py) | Requests a constrained next-action proposal from Bifrost or uses a deterministic fallback |
| Policy validation (app/agent.py) | Allows only discover_services and stop; checks target membership and repeated-target behavior |
| Scanner (app/scanner.py) | Resolves explicitly listed hostnames once, pins the validated local/private IP, invokes Nmap with fixed arguments, parses XML |
| Worker (app/execution.py) | Runs one in-process task per assessment, persists events and lifecycle state, handles cancellation and recovery |
| Persistence (app/database.py) | SQLite records for assessments, events, host snapshots, immutable service observations and findings |
| Research (app/intelligence.py) | Optional Tavily retrieval for defensive references; labels relevance and provenance without validating vulnerabilities |
| Reporting (app/reporting.py) | Produces Markdown distinguishing observations, findings, research references and activity |
| Policy evaluator (app/evaluation.py) | Runs a fixed, machine-readable regression suite against deterministic planner-policy cases |

## Assessment flow

1. The operator creates an assessment with an objective, mode and scope text.
2. Scope parsing accepts IPv4 addresses, IPv4 CIDRs and explicit hostnames. Live execution currently requires an explicit target inventory; CIDRs are not expanded into scan targets.
3. The planner receives the objective, authorized target list and prior observations. It can propose only discover_services or stop.
4. Deterministic validation rejects unsupported actions and out-of-inventory targets. Repeated targets and premature stop proposals are handled without allowing the planner to bypass the target inventory.
5. The scanner authorizes the exact supplied target before DNS or network activity. Explicit IPv4 targets must themselves be private, loopback or link-local. Explicit hostnames are resolved once and must resolve to exactly one private, loopback or link-local address; Nmap receives the pinned address.
6. Nmap is invoked without a shell and with fixed arguments: -sT -sV --version-light -Pn --top-ports 1000 -oX -. User input cannot add Nmap flags.
7. Host inventory is retained as the latest snapshot. Each discovered service is separately appended to service_observations; database triggers reject updates and deletes.
8. Findings must match an immutable TCP observation from the same assessment and an in-scope host. New findings start as needs_validation; an analyst can validate or reject them with a review note.
9. Optional Tavily results are persisted as research events. They are references for analyst review, not findings or proof that an installed version is vulnerable.
10. The report combines host observations, immutable evidence, finding review states, research provenance and activity history.

## Trust boundaries

- **Operator → API:** Pydantic request validation constrains fields and values; scope is explicit.
- **Planner → policy validator:** model output is untrusted input. It cannot authorize itself or supply arbitrary commands.
- **Policy validator → scanner:** only the fixed service-discovery action reaches the scanner adapter.
- **Target hostname → DNS:** exact hostname authorization occurs before resolution; one validated address is pinned for Nmap.
- **Scanner → persistence:** parsed service data is recorded as immutable observations; mutable host inventory is a presentation snapshot.
- **External research → report:** returned titles, URLs and excerpts are untrusted. URL validation and Markdown escaping are applied; source classification is a URL-pattern hint only.
- **Finding author → analyst decision:** finding creation does not imply validation. Review is a separate, auditable state transition.

## Execution and persistence model

The current worker is process-local and uses asyncio tasks. It is intentionally not a multi-worker deployment architecture. Cancellation kills and reaps the Nmap child process. On application restart, assessments left in running are marked needs_attention; they are not silently marked complete.

SQLite is the persistence layer. Immutable service observations have database triggers preventing update and delete. Findings reference an observation ID; legacy findings may have no observation link after migration.

## Modes and integrations

- **Live mode:** invokes the Nmap adapter against explicitly authorized local/private targets.
- **Demo mode:** persists synthetic fixture data and generates no network traffic.
- **Bifrost:** optional OpenAI-compatible endpoint for constrained planning. Without configured Bifrost URL/model, a deterministic local planner is used.
- **Tavily:** optional post-discovery defensive reference retrieval. Target addresses are not sent to Tavily.

## Deliberate non-goals

No arbitrary shell execution, exploit payloads, credential attacks, persistence, lateral movement, UDP scanning, OS fingerprinting, automatic CIDR expansion, internet-wide scanning, durable distributed queue, or autonomous vulnerability confirmation.


## Explicit policy decision records

After deterministic proposal validation, the assessment emits a structured `policy` event separate from the planner's rationale. The record identifies the policy engine version, allow decision, normalized action, target, observed-target count, and SHA-256 digest of the sorted explicit target inventory. This makes the authorization basis inspectable and reproducible. It is an application audit record, not tamper-proof storage: the SQLite event table is not protected against privileged database-file rewriting. Rejected proposals currently surface as assessment failures/warnings; a future iteration should persist structured deny records at the validator boundary.
