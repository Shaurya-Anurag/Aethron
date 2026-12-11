# AETHRON Demo Runbook

This runbook describes a repeatable local demonstration. Use demo mode for a no-network walkthrough. Use live mode only against a target you own or are explicitly authorized to assess.

## 1. Prerequisites

- Python 3.11 or newer.
- Nmap installed and available on PATH for live mode only.
- Git and this repository.
- Optional Bifrost-compatible local model endpoint for LLM-assisted planning.
- Optional Tavily API key for defensive reference retrieval.

On Windows Git Bash, invoke the environment explicitly:

~~~bash
./.venv/Scripts/python.exe -m pip install -r requirements.txt
./.venv/Scripts/python.exe -m pytest -q
~~~

For a fresh environment:

~~~bash
python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r requirements.txt
~~~

Copy .env.example to .env and fill only integrations you intend to use. Never commit .env or paste credentials into issue reports.

## 2. Start the application

~~~bash
./.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

Open http://127.0.0.1:8000. Keep the server bound to loopback for this local demonstration.

Health check:

~~~bash
curl http://127.0.0.1:8000/api/health
~~~

Expected response contains status=ok, service name and application version.

## 3. No-network demo

Create an assessment in the UI using Demo mode and a scope that includes the synthetic fixture addresses 192.168.56.10 and 192.168.56.11. Run it.

Demo fixtures:
- 192.168.56.10: TCP/22 OpenSSH 8.9p1 and TCP/8080 nginx 1.24.0.
- 192.168.56.11: TCP/5432 PostgreSQL 15.4.

The fixture is filtered through the supplied scope. Demo mode does not open sockets or generate network traffic. Clearly label all resulting records as synthetic demo data.

## 4. Live localhost assessment

Only use a target on a machine you own or are authorized to assess. A localhost target is suitable for a local demonstration.

1. Confirm Nmap is installed: nmap --version.
2. Create a Live assessment with explicit scope 127.0.0.1 and an objective describing TCP service inventory.
3. Run the assessment and wait for the terminal/UI state to become complete.
4. Inspect the assessment detail and events.
5. Inspect immutable observations at GET /api/assessments/{id}/observations.
6. Export the report at GET /api/assessments/{id}/report.

The fixed scanner invocation uses TCP connect scanning, light service/version detection and the top 1,000 TCP ports. Actual results depend on the local machine and services running at demonstration time. Do not assume a particular port count or service list.

## 5. Repeatability validation runner

With the application running on `127.0.0.1:8000` and Nmap available, execute:

~~~bash
./.venv/Scripts/python.exe scripts/validate_localhost.py --runs 5 --output artifacts/localhost-validation.json
~~~

The runner is deliberately fixed to `127.0.0.1`; it accepts no target override and refuses a non-loopback API URL. It creates five live assessments, polls their terminal states, exports immutable observations, hashes each report, compares normalized service inventories, and writes a JSON summary plus one Markdown report per completed run. If an assessment exceeds its timeout, the runner requests cancellation and records the outcome. This generates real local network traffic and should be run only when you are ready to perform five localhost assessments. Keep local services unchanged during the run if measuring repeatability.

## 6. Evidence and analyst-review walkthrough

For a finding demonstration, use a service observation actually returned by that assessment:
1. Create a finding whose host and service match an immutable TCP observation.
2. Explain that new findings begin in needs_validation.
3. Submit a validation or rejection decision with a reviewer note.
4. Re-open the report and show the finding status, source observation ID and source observation details.

Do not label a service observation as a vulnerability unless separate evidence supports that conclusion. The previously verified integration fixture included one validated informational record describing an HTTP service on TCP/80; it was validated as an accurate observation, not as a vulnerability.

## 6. Useful API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/health | Health check |
| POST | /api/assessments | Create assessment |
| POST | /api/assessments/{id}/run | Start assessment |
| POST | /api/assessments/{id}/cancel | Request cancellation |
| GET | /api/assessments/{id} | Assessment, hosts, findings and recent events |
| GET | /api/assessments/{id}/events?after=0 | Event polling |
| GET | /api/assessments/{id}/observations | Immutable service observations |
| GET | /api/assessments/{id}/report | Markdown report |

## 7. Evidence to capture for a release demonstration

Capture redacted evidence of:
- Test command and complete pytest summary.
- Assessment mode and exact authorized target (never disclose secrets).
- Assessment ID and final state.
- Event sequence showing planning and discovery.
- Host inventory and immutable observation records.
- Finding-to-observation link and analyst decision.
- Generated report.
- Nmap and Python versions, plus OS details.

Keep demo and live evidence separate. Do not edit screenshots or logs in a way that changes their meaning. Record the date and environment for each run.
