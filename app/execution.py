"""In-process assessment execution lifecycle.

The current starter runs one task per assessment in this process. A durable queue
(worker + broker) is a later deployment concern; stale running jobs are marked
needs_attention on restart rather than silently treated as successful.
"""
import asyncio
import json
import uuid

from .config import settings
from .database import connect, rows
from .agent import run_assessment
from .scope import parse_scope
from .scanner import MAX_SERVICE_FIELD_LENGTH
from .intelligence import remediation_research

_tasks: dict[str, asyncio.Task] = {}


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _event(aid: str, kind: str, title: str, detail: str):
    with connect() as db:
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, _now(), kind, title, detail),
        )


def _transition(
    aid: str, status: str, kind: str, title: str, detail: str,
    expected_status: str | None = None,
):
    """Commit a state change and audit event atomically, optionally using compare-and-set."""
    with connect() as db:
        if expected_status is None:
            cursor = db.execute(
                "UPDATE assessments SET status=?,updated_at=? WHERE id=?",
                (status, _now(), aid),
            )
        else:
            cursor = db.execute(
                "UPDATE assessments SET status=?,updated_at=? WHERE id=? AND status=?",
                (status, _now(), aid, expected_status),
            )
        if cursor.rowcount != 1:
            raise ValueError("Assessment state changed or transition referenced an unknown assessment.")
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, _now(), kind, title, detail),
        )


def _transition_if_running(aid: str, status: str, kind: str, title: str, detail: str):
    """Persist a worker terminal state unless another actor already changed it."""
    try:
        _transition(
            aid, status, kind, title, detail, expected_status="running",
        )
    except ValueError:
        # A stale worker must not overwrite a newer terminal state. Only the
        # compare-and-set conflict is suppressed; database errors still surface.
        return False
    return True


async def _run_worker(assessment: dict):
    aid = assessment["id"]

    async def emit(kind, title, detail):
        _event(aid, kind, title, detail)

    async def save_host(result):
        # Treat adapter output as untrusted at the persistence boundary, even
        # though the production scanner also validates its own XML.
        scope = parse_scope(assessment["scope_text"])
        if not isinstance(result, dict):
            raise ValueError("Scanner result must be an object.")
        unexpected_result_fields = set(result) - {"address", "state", "ports"}
        if unexpected_result_fields:
            raise ValueError("Scanner result contains unexpected fields.")
        address = result.get("address")
        if not isinstance(address, str) or not address.strip() or not scope.allows(address):
            raise ValueError("Scanner result address is missing or outside the authorized scope.")
        address = address.strip()
        if result.get("state") not in {"up", "down", "unknown"}:
            raise ValueError("Scanner result contains an unsupported host state.")
        ports = result.get("ports")
        if not isinstance(ports, list) or len(ports) > 1000:
            raise ValueError("Scanner result contains an invalid service list.")
        seen_services = set()
        for service in ports:
            if not isinstance(service, dict):
                raise ValueError("Scanner result contains a malformed service record.")
            unexpected_service_fields = set(service) - {
                "port", "protocol", "state", "service", "product", "version", "extra",
            }
            if unexpected_service_fields:
                raise ValueError("Scanner result contains unexpected service fields.")
            port = service.get("port")
            protocol = service.get("protocol", "tcp")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("Scanner result contains an invalid port number.")
            if protocol not in {"tcp", "udp"}:
                raise ValueError("Scanner result contains an unsupported transport protocol.")
            identity = (protocol, port)
            if identity in seen_services:
                raise ValueError("Scanner result contains a duplicate service record.")
            seen_services.add(identity)
            if service.get("state", "open") != "open":
                raise ValueError("Only open service observations may be persisted.")
            for field in ("service", "product", "version", "extra"):
                value = service.get(field, "unknown" if field == "service" else "")
                if not isinstance(value, str) or len(value) > MAX_SERVICE_FIELD_LENGTH:
                    raise ValueError("Scanner result contains invalid service metadata.")
        # Keep the host's latest inventory for the UI, but append immutable
        # per-service observations for evidence provenance.
        with connect() as db:
            db.execute(
                """INSERT INTO hosts(assessment_id,address,state,ports_json)
                   VALUES(?,?,?,?)
                   ON CONFLICT(assessment_id,address) DO UPDATE SET
                     state=excluded.state, ports_json=excluded.ports_json""",
                (aid, address, result["state"], json.dumps(result["ports"])),
            )
            observed_at = _now()
            for service in result["ports"]:
                db.execute(
                    """INSERT INTO service_observations
                       (id,assessment_id,host,port,protocol,state,service,product,version,extra,observed_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        uuid.uuid4().hex, aid, address,
                        int(service["port"]), service.get("protocol", "tcp"),
                        service.get("state", "open"), service.get("service", "unknown"),
                        service.get("product", ""), service.get("version", ""),
                        service.get("extra", ""), observed_at,
                    ),
                )

    try:
        mode = assessment.get("mode")
        if mode not in {"demo", "live"}:
            raise ValueError("Assessment mode must be explicitly set to 'demo' or 'live'.")

        if mode == "demo":
            # Synthetic fixture is explicitly labelled and never opens a socket.
            demo_hosts = [
                {
                    "address": "192.168.56.10", "state": "up",
                    "ports": [
                        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "8.9p1", "extra": ""},
                        {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-proxy", "product": "nginx", "version": "1.24.0", "extra": ""},
                    ],
                },
                {
                    "address": "192.168.56.11", "state": "up",
                    "ports": [
                        {"port": 5432, "protocol": "tcp", "state": "open", "service": "postgresql", "product": "PostgreSQL", "version": "15.4", "extra": ""},
                    ],
                },
            ]
            # Demo fixtures must obey the same exact authorization boundary as live targets.
            demo_scope = parse_scope(assessment["scope_text"])
            authorized_demo_hosts = [
                host for host in demo_hosts if demo_scope.allows(host["address"])
            ]
            for host in authorized_demo_hosts:
                await emit("decision", "Planner: discover_services", f"Inspect explicitly scoped demo host {host['address']}.")
                await save_host(host)
                await emit("tool", f"Discovery complete · {host['address']}", f"State: up · Open TCP services: {len(host['ports'])}")
            await emit("system", "Demo pass complete", "Synthetic observations only. No network traffic was generated.")
        else:
            await run_assessment({**assessment, "save_host": save_host}, emit)

        # Tavily is limited to defensive product/version research. No target address is sent.
        # Search results are analyst references only and never create or validate findings.
        if settings.tavily_api_key:
            seen = set()
            for host in rows("SELECT * FROM hosts WHERE assessment_id=?", (aid,)):
                for service in json.loads(host["ports_json"]):
                    key = (service.get("service", ""), service.get("product", ""), service.get("version", ""))
                    if not any(key):
                        continue
                    if key in seen:
                        continue
                    seen.add(key)
                    try:
                        references = await remediation_research(*key)
                        if references:
                            await emit(
                                "research",
                                f"Tavily research · {key[0] or key[1]}",
                                json.dumps({
                                    "note": "Unverified defensive references only. Search results are not vulnerability evidence; no target address transmitted.",
                                    "verification_policy": "Independently verify vendor source and affected version before recording a finding.",
                                    "references": references,
                                }, ensure_ascii=False),
                            )
                    except Exception as exc:
                        await emit("warning", "Tavily research unavailable", str(exc)[:300])

        _transition(
            aid, "complete", "system", "Assessment completed",
            "Execution finished. Review observations and validate findings.",
            expected_status="running",
        )
    except asyncio.CancelledError:
        _transition_if_running(
            aid, "cancelled", "warning", "Assessment cancelled",
            "Execution was cancelled by the operator.",
        )
        raise
    except Exception as exc:
        _transition_if_running(
            aid, "needs_attention", "warning", "Execution halted", str(exc)[:1000],
        )
    finally:
        _tasks.pop(aid, None)


def start_assessment(assessment: dict):
    aid = assessment["id"]
    current = _tasks.get(aid)
    if current and not current.done():
        raise RuntimeError("Assessment is already running.")
    task = asyncio.create_task(_run_worker(assessment), name=f"aethron-assessment-{aid}")
    _tasks[aid] = task


def cancel_assessment(aid: str) -> bool:
    task = _tasks.get(aid)
    if not task or task.done():
        return False
    task.cancel()
    return True


def recover_interrupted_assessments():
    """Fail closed after a process restart; never mark an interrupted run complete."""
    recovered = 0
    with connect() as db:
        interrupted = db.execute(
            "SELECT id FROM assessments WHERE status=? ORDER BY id", ("running",)
        ).fetchall()
        for row in interrupted:
            aid = row["id"]
            cursor = db.execute(
                "UPDATE assessments SET status=?,updated_at=? WHERE id=? AND status=?",
                ("needs_attention", _now(), aid, "running"),
            )
            if cursor.rowcount != 1:
                continue
            db.execute(
                "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
                (
                    aid, _now(), "warning", "Assessment interrupted",
                    "Process restart detected while assessment was running; outcome requires operator review.",
                ),
            )
            recovered += 1
    return recovered
