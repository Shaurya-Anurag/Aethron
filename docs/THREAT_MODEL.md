# AETHRON Threat Model

## Scope and assumptions

This threat model covers the current local-first prototype and its implemented assessment path. It assumes the operator is authorized to assess every supplied target and runs AETHRON in an appropriately isolated lab. It is not a claim of independent security certification or production readiness.

## Assets to protect

1. Assessment scope and target authorization.
2. Local host and process integrity.
3. Assessment records: events, host snapshots, immutable service observations and findings.
4. Evidence provenance: relationship between a finding and its supporting service observation.
5. Integration credentials for Bifrost and optional Tavily.
6. Report integrity: distinction between observations, analyst decisions and unverified external references.

## Threats, controls and residual risk

| Threat | Current mitigation | Residual risk |
|---|---|---|
| Malicious or malformed planner output | Narrow action catalogue, schema validation, deterministic target checks; no arbitrary command action; 100-variant hostile-observation regression corpus confirms the scripted planner cannot expand the inventory | The corpus is synthetic and uses a scripted planner; real-model prompt-injection susceptibility remains unmeasured |
| Out-of-scope target proposal or explicitly listed public IP | Exact target inventory and authorization before scanner execution; scanner independently restricts literal IP targets to private, loopback or link-local ranges | Operator can enter an overly broad private scope; local/private targets can still be sensitive |
| Hostname resolution changes or ambiguity | Explicit hostname listing, one DNS resolution, exactly one result, private/loopback/link-local restriction, pinned IP | Local DNS configuration and host trust remain environmental dependencies |
| Shell/argument injection | create_subprocess_exec, fixed Nmap arguments, no shell and no user-controlled flags | Nmap and its parser remain external attack surface |
| Scanner timeout or cancellation | Kill and reap child process; cancellation persisted; interrupted runs recover to needs_attention | Abrupt OS or storage failure can still interrupt persistence |
| Mutable inventory mistaken for historical evidence | Append-only service observations, database update/delete triggers, finding-to-observation link | Privileged direct database/filesystem tampering is outside this prototype's protection |
| Duplicate or unsupported finding | Same-assessment identity constraint, observation match, scope check, needs_validation initial state | Evidence text and severity are operator-supplied and require competent review |
| Untrusted research result / Markdown injection | URL scheme/host/credential checks, escaped titles, encoded URL delimiters, unverified-reference labels | A safe URL can still lead to malicious or inaccurate content; source category is not publisher authentication |
| Credential disclosure | Credentials configured locally; target addresses are not sent to Tavily | Local .env permissions, host compromise, logs and operator handling remain relevant |
| Concurrent or distributed execution | Explicit single-process worker model; duplicate active-run checks | Multiple app workers/replicas are unsupported; no durable queue or distributed lease |

## Security controls implemented

- Explicit scope parsing and exact authorization checks.
- Live literal IP targets are restricted to private, loopback or link-local ranges; hostname resolution is constrained to a single local/private address and pinned for the scan.
- Fixed Nmap TCP connect/service-detection invocation.
- No arbitrary shell, exploit, credential attack or lateral movement feature.
- Constrained planner action catalogue and deterministic policy validation.
- Child-process timeout and cancellation cleanup.
- Fail-closed interrupted-run recovery.
- Immutable service observation records and finding provenance.
- Analyst review states and audit events.
- Defensive research provenance labels and report link sanitization.

## Residual risks and limitations

- AETHRON is a local prototype, not a hardened multi-user service.
- The worker is in-process; multiple workers and replicas are not supported.
- SQLite immutability triggers protect against application-level mutation, not a privileged user directly editing or replacing the database file.
- The application does not provide a full multi-operator authentication/authorization system; it should not be exposed to untrusted networks.
- Private-address restrictions are not a substitute for operator authorization; an explicitly scoped private target may still belong to another party or sensitive network.
- Nmap service/version detection is not proof of vulnerability.
- External research matching is heuristic and excerpt-limited. References are not authenticated or treated as vulnerability evidence.
- Demo fixtures are synthetic and must never be presented as live scan results.
- Only IPv4 and TCP service discovery are implemented; UDP, OS fingerprinting, exploitation and lateral movement are excluded.

## Safe operating guidance

Run locally, use only owned or explicitly authorized isolated targets, keep .env private, do not expose the development server publicly, and independently verify any security claim using authoritative vendor/advisory evidence before recording it as a finding.
