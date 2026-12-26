import asyncio
import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import settings
from .database import init_db, connect, rows, one
from .models import AssessmentCreate, FindingCreate, FindingDecision
from .scope import parse_scope
from .reporting import build_report
from .execution import start_assessment, cancel_assessment, recover_interrupted_assessments, _transition

BASE = Path(__file__).parent
@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    recover_interrupted_assessments()
    yield


app = FastAPI(title="AETHRON", version="0.2.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
# Make the dashboard HTML escaping policy explicit for every template, including
# templates added later. Untrusted assessment, finding, and event data must stay text.
templates.env.autoescape = True
templates.env.filters["from_json"] = json.loads


def now():
    return datetime.now(timezone.utc).isoformat()


def event(aid, kind, title, detail):
    with connect() as db:
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, now(), kind, title, detail),
        )


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    assessments = rows("SELECT * FROM assessments ORDER BY created_at DESC LIMIT 12")
    requested_id = request.query_params.get("assessment")
    active = one("SELECT * FROM assessments WHERE id=?", (requested_id,)) if requested_id else None
    if active is None:
        active = assessments[0] if assessments else None
    hosts = rows("SELECT * FROM hosts WHERE assessment_id=? ORDER BY address", (active["id"],)) if active else []
    findings = rows(
        """SELECT * FROM findings WHERE assessment_id=?
           ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
           WHEN 'medium' THEN 2 ELSE 3 END""",
        (active["id"],),
    ) if active else []
    events = rows("SELECT * FROM events WHERE assessment_id=? ORDER BY id DESC LIMIT 20", (active["id"],)) if active else []
    context = {
        "assessments": assessments, "active": active, "hosts": hosts,
        "findings": findings, "events": events,
        "bifrost": bool(settings.bifrost_base_url and settings.bifrost_model),
        "tavily": bool(settings.tavily_api_key),
    }
    return templates.TemplateResponse(request=request, name="index.html", context=context)


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "AETHRON", "version": app.version}


@app.get("/api/assessments")
async def list_assessments():
    return rows("SELECT * FROM assessments ORDER BY created_at DESC")


@app.post("/api/assessments")
async def create_assessment(payload: AssessmentCreate):
    if payload.mode not in ("live", "demo"):
        raise HTTPException(400, "Mode must be live or demo.")
    try:
        parsed = parse_scope(payload.scope_text)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    aid = uuid.uuid4().hex[:12]
    with connect() as db:
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?)",
            (aid, payload.name, payload.objective, payload.scope_text, "ready", payload.mode, now(), now()),
        )
    event(
        aid, "system", "Assessment created",
        f"{len(parsed.addresses) + len(parsed.hostnames)} explicit target(s); {len(parsed.networks)} network range(s).",
    )
    return {"id": aid, "status": "ready"}


@app.post("/api/assessments/{aid}/run", status_code=202)
async def run(aid: str):
    assessment = one("SELECT * FROM assessments WHERE id=?", (aid,))
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    if assessment["status"] == "running":
        raise HTTPException(409, "Assessment is already running.")
    if assessment["status"] == "complete":
        raise HTTPException(409, "Assessment is already complete. Create a new assessment to run it again.")
    try:
        _transition(
            aid, "running", "system", "Execution queued",
            "Assessment worker accepted the run.",
            expected_status=assessment["status"],
        )
    except ValueError:
        raise HTTPException(409, "Assessment state changed; reload before starting a run.")
    try:
        start_assessment(assessment)
    except RuntimeError as exc:
        _transition(
            aid, "needs_attention", "warning", "Execution queue rejected",
            str(exc)[:500],
            expected_status="running",
        )
        raise HTTPException(409, str(exc))
    return {"status": "running", "id": aid}


@app.post("/api/assessments/{aid}/cancel")
async def cancel(aid: str):
    assessment = one("SELECT * FROM assessments WHERE id=?", (aid,))
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    if assessment["status"] != "running" or not cancel_assessment(aid):
        raise HTTPException(409, "No cancellable run is active for this assessment.")

    # Yield once so the worker can process cancellation or finish a terminal
    # transition that won the race with this request.
    await asyncio.sleep(0)
    current = one("SELECT status FROM assessments WHERE id=?", (aid,))
    if not current or current["status"] != "running":
        if current and current["status"] == "cancelled":
            return {"status": "cancelled", "id": aid}
        raise HTTPException(409, "The assessment reached a terminal state before cancellation was accepted.")
    return {"status": "cancellation_requested", "id": aid}


@app.get("/api/assessments/{aid}")
async def assessment_detail(aid: str):
    assessment = one("SELECT * FROM assessments WHERE id=?", (aid,))
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    return {
        "assessment": assessment,
        "hosts": rows("SELECT * FROM hosts WHERE assessment_id=? ORDER BY address", (aid,)),
        "findings": rows("SELECT * FROM findings WHERE assessment_id=? ORDER BY severity", (aid,)),
        "events": rows("SELECT * FROM events WHERE assessment_id=? ORDER BY id DESC LIMIT 100", (aid,)),
    }


@app.get("/api/assessments/{aid}/events")
async def assessment_events(aid: str, after: int = 0):
    if not one("SELECT id FROM assessments WHERE id=?", (aid,)):
        raise HTTPException(404, "Assessment not found.")
    return rows(
        "SELECT * FROM events WHERE assessment_id=? AND id>? ORDER BY id LIMIT 250",
        (aid, after),
    )


@app.get("/api/assessments/{aid}/observations")
async def assessment_observations(aid: str):
    if not one("SELECT id FROM assessments WHERE id=?", (aid,)):
        raise HTTPException(404, "Assessment not found.")
    return rows(
        """SELECT * FROM service_observations
           WHERE assessment_id=? ORDER BY rowid""",
        (aid,),
    )


@app.get("/api/assessments/{aid}/hosts")
async def assessment_hosts(aid: str):
    if not one("SELECT id FROM assessments WHERE id=?", (aid,)):
        raise HTTPException(404, "Assessment not found.")
    result = rows("SELECT * FROM hosts WHERE assessment_id=? ORDER BY address", (aid,))
    for host in result:
        host["ports"] = json.loads(host.pop("ports_json"))
    return result


@app.get("/api/assessments/{aid}/report", response_class=PlainTextResponse)
async def report(aid: str):
    assessment = one("SELECT * FROM assessments WHERE id=?", (aid,))
    if not assessment:
        raise HTTPException(404, "Assessment not found.")
    return build_report(
        assessment,
        rows("SELECT * FROM hosts WHERE assessment_id=?", (aid,)),
        rows("SELECT * FROM findings WHERE assessment_id=?", (aid,)),
        rows("SELECT * FROM events WHERE assessment_id=? ORDER BY id", (aid,)),
        rows("SELECT * FROM service_observations WHERE assessment_id=? ORDER BY rowid", (aid,)),
    )


@app.post("/api/assessments/{aid}/findings")
async def add_finding(aid: str, payload: FindingCreate):
    if not one("SELECT id FROM assessments WHERE id=?", (aid,)):
        raise HTTPException(404, "Assessment not found.")
    assessment = one("SELECT scope_text FROM assessments WHERE id=?", (aid,))
    if not parse_scope(assessment["scope_text"]).allows(payload.host):
        raise HTTPException(422, "Finding host is outside the assessment's authorized scope.")
    # Immutable observations are the evidence source of truth. Do not require the
    # mutable latest-host snapshot: a later scan may replace that snapshot while
    # historical observations must remain usable for review.
    matched = one(
        """SELECT * FROM service_observations
           WHERE assessment_id=? AND lower(trim(host))=lower(trim(?))
             AND lower(protocol)='tcp'
             AND (lower(service)=lower(?) OR upper(?)='TCP/' || port)
           ORDER BY rowid DESC LIMIT 1""",
        (aid, payload.host, payload.service, payload.service),
    )
    if matched is None:
        raise HTTPException(
            422,
            "Finding service must match an immutable TCP service observation from this assessment.",
        )

    duplicate = one(
        """SELECT id,status FROM findings
           WHERE assessment_id=? AND lower(trim(host))=lower(trim(?))
             AND lower(trim(service))=lower(trim(?))
             AND lower(trim(title))=lower(trim(?))
           LIMIT 1""",
        (aid, payload.host, payload.service, payload.title),
    )
    if duplicate:
        raise HTTPException(
            409,
            {"message": "A finding with the same assessment, host, service, and title already exists.",
             "existing_finding_id": duplicate["id"], "existing_status": duplicate["status"]},
        )

    fid = uuid.uuid4().hex[:10]
    event_detail = json.dumps({
        "finding_id": fid, "title": payload.title, "severity": payload.severity,
        "host": payload.host, "service": payload.service,
        "observation_id": matched["id"],
        "observed_port": matched["port"],
        "observed_protocol": matched["protocol"],
        "observed_service": matched["service"],
        "observed_product": matched["product"],
        "observed_version": matched["version"],
        "observed_at": matched["observed_at"],
        "status": "needs_validation",
    }, ensure_ascii=False)
    try:
        with connect() as db:
            db.execute(
                """INSERT INTO findings
                   (id,assessment_id,title,severity,host,service,evidence,confidence,
                    remediation,status,observation_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (fid, aid, payload.title, payload.severity, payload.host,
                 payload.service, payload.evidence, payload.confidence,
                 payload.remediation, "needs_validation", matched["id"]),
            )
            db.execute(
                "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
                (aid, now(), "evidence", "Finding recorded", event_detail),
            )
    except sqlite3.IntegrityError:
        duplicate = one(
            """SELECT id,status FROM findings
               WHERE assessment_id=? AND lower(trim(host))=lower(trim(?))
                 AND lower(trim(service))=lower(trim(?))
                 AND lower(trim(title))=lower(trim(?))
               LIMIT 1""",
            (aid, payload.host, payload.service, payload.title),
        )
        if duplicate:
            raise HTTPException(
                409,
                {"message": "A finding with the same assessment, host, service, and title already exists.",
                 "existing_finding_id": duplicate["id"], "existing_status": duplicate["status"]},
            )
        raise
    return {"id": fid, "status": "needs_validation"}


@app.post("/api/assessments/{aid}/findings/{fid}/decision")
async def decide_finding(aid: str, fid: str, payload: FindingDecision):
    finding = one(
        "SELECT * FROM findings WHERE id=? AND assessment_id=?",
        (fid, aid),
    )
    if not finding:
        raise HTTPException(404, "Finding not found in this assessment.")
    if finding["status"] != "needs_validation":
        raise HTTPException(409, f"Finding is already {finding['status']} and cannot be decided again.")

    decision_detail = json.dumps({
        "finding_id": fid, "decision": payload.decision,
        "reviewer_note": payload.note,
    }, ensure_ascii=False)
    with connect() as db:
        cursor = db.execute(
            "UPDATE findings SET status=? WHERE id=? AND assessment_id=? AND status=?",
            (payload.decision, fid, aid, "needs_validation"),
        )
        if cursor.rowcount != 1:
            raise HTTPException(409, "Finding state changed; reload before deciding.")
        db.execute(
            "INSERT INTO events(assessment_id,at,kind,title,detail) VALUES(?,?,?,?,?)",
            (aid, now(), "evidence", f"Finding {payload.decision}", decision_detail),
        )
    return {"id": fid, "status": payload.decision}
