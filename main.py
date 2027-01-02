import json
import ipaddress
import asyncio
from fpdf import FPDF
import io
from fastapi.responses import StreamingResponse
import os
from pathlib import Path
from dotenv import load_dotenv
from fastapi import BackgroundTasks
import requests
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Literal
from scan_types import SUPPORTED_SCAN_TYPES, get_scan_plan
from api_security import authorize_api_request
from auth_sessions import create_session, resolve_session, revoke_session
from auth_policy import permission_allowed
from rbac import RBACError, authenticate_user, create_user, set_user_active
from login_rate_limit import is_login_blocked, record_login_failure, clear_login_failures
from security_audit import record_auth_event
from operational_status import get_operational_status, OperationalStatusError
from apk_analyzer import analyze_apk_bytes, APKAnalysisError
from source_code_analyzer import analyze_source_archive, SourceAnalysisError
from osv_vulnerability_lookup import lookup_osv_vulnerabilities
from web_security_analyzer import analyze_response_headers
from risk_prioritization import summarize_findings
from threat_sensor import (SensorError, ingest_sensor_event, list_sensor_events, list_threat_incidents, sensor_summary, update_threat_incident_status)
from sensor_auth import (SensorCredentialError, create_sensor_credential, authenticate_sensor_token, revoke_sensor_credential, list_sensor_credentials)

# Load the shared API token before middleware evaluates the first request.
load_dotenv(Path(__file__).parent / ".env", override=True)

from provider_manager import list_providers, get_provider_status, save_provider_config
from ai_engine import local_analyze
from ai_service import analyze_program_with_provider, chat_with_provider, analyze_finding_with_provider, AIServiceError
from intelligence import analyze_program
from database import initialize_database, get_connection
from scope_policy import ScopePolicy
from scan_guard import assert_scan_job_authorized
from scan_result_store import persist_passive_discovery
from network_safety import UnsafeTargetError, resolve_public_target, safe_get
from asset_inventory import AssetInventoryError, add_asset, list_assets, delete_asset
from finding_management import (
    FindingManagementError, create_finding, list_findings,
    update_verification, add_evidence, list_evidence, create_report,
    delete_finding as delete_managed_finding, promote_report_signal, list_promoted_findings,
)
from agent_lifecycle import (
    AgentLifecycleError, create_agent_task, decide_approval,
    list_agent_tasks, list_approvals, list_audit_logs,
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield

cors_origins = [origin.strip() for origin in os.getenv("HUNTERAI_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001").split(",") if origin.strip()]
enable_docs = os.getenv("HUNTERAI_ENABLE_DOCS", "false").strip().lower() in {"1", "true", "yes"}

app = FastAPI(
    title="Rondapps",
    description="Hybrid AI Bug Bounty Assistant",
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/docs" if enable_docs else None,
    redoc_url="/redoc" if enable_docs else None,
    openapi_url="/openapi.json" if enable_docs else None,
)

class APIAccessMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if not path.startswith("/api/v1/") or request.method == "OPTIONS":
            return await call_next(request)

        configured_token = os.getenv("HUNTERAI_API_TOKEN", "")
        authorization = request.headers.get("authorization", "")
        bearer = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        supplied_token = request.headers.get("x-hunterai-token", "")
        try:
            with get_connection() as conn:
                user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        except Exception:
            return JSONResponse(status_code=503, content={"detail": "Authentication store unavailable"})

        if not supplied_token and (user_count == 0 or path == "/api/v1/auth/login"):
            supplied_token = bearer
        client_host = request.client.host if request.client else None
        allowed, status_code, message = authorize_api_request(configured_token, supplied_token, client_host)
        if not allowed:
            headers = {"WWW-Authenticate": "Bearer"} if status_code == 401 else None
            return JSONResponse(status_code=status_code, content={"detail": message}, headers=headers)

        if user_count == 0 and (
            path in {"/api/v1/users", "/api/v1/auth/me", "/api/v1/auth/logout"}
            or path.startswith("/api/v1/users/")
        ):
            return JSONResponse(
                status_code=503,
                content={"detail": "Initialize the first administrator with bootstrap_admin.py before using account endpoints"},
            )

        if path == "/api/v1/sensors/events" and request.method == "POST":
            sensor_token = request.headers.get("x-hunterai-sensor-token", "")
            if sensor_token:
                sensor = authenticate_sensor_token(sensor_token)
                if sensor is None:
                    return JSONResponse(status_code=401, content={"detail": "Invalid or revoked sensor credential"}, headers={"WWW-Authenticate": "Bearer"})
                request.state.sensor = sensor
                return await call_next(request)

        if user_count > 0 and path != "/api/v1/auth/login":
            user = resolve_session(bearer)
            if user is None:
                return JSONResponse(status_code=401, content={"detail": "A valid user session is required"}, headers={"WWW-Authenticate": "Bearer"})
            if not permission_allowed(user["role"], request.method, path):
                return JSONResponse(status_code=403, content={"detail": "Insufficient role permission"})
            request.state.user = user
        return await call_next(request)

app.add_middleware(APIAccessMiddleware)

# --- CORS MIDDLEWARE (Agar Next.js bisa akses API) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- MODELS ---
class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=1024)

class UserCreateInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=12, max_length=1024)
    role: str = Field(min_length=1, max_length=20)

class UserActiveInput(BaseModel):
    is_active: bool

class ProgramInput(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    platform: str = Field(default="Unknown", max_length=100)
    policy_url: str | None = None
    in_scope: list[str] = []
    out_scope: list[str] = []
    authorization_confirmed: bool = False

class StatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=30)

class ChatInput(BaseModel):
    message: str

class ScanJobInput(BaseModel):
    program_id: int = Field(gt=0)
    scan_type: Literal["passive_recon", "web_headers", "full_authorized"]

class SensorEventInput(BaseModel):
    sensor_id: str = Field(min_length=1, max_length=128)
    platform: Literal["windows", "linux", "android", "macos", "unknown"] = "unknown"
    hostname: str = Field(min_length=1, max_length=128)
    event_type: Literal["process_start", "file_change", "network_connection", "security_control_change", "backup_change", "identity_change"]
    event_time: str = Field(min_length=20, max_length=40)
    process_name: str | None = Field(default=None, max_length=255)
    process_id: int | None = Field(default=None, ge=0)
    details: dict = Field(default_factory=dict)


class IncidentStatusInput(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "false_positive"]


class SensorEnrollmentInput(BaseModel):
    sensor_id: str = Field(min_length=1, max_length=128)
    platform: Literal["windows", "linux", "android", "macos"]
    hostname: str = Field(min_length=1, max_length=128)


class AgentTaskInput(BaseModel):
    program_id: int = Field(gt=0)
    task_type: str = Field(min_length=1, max_length=80)


class ApprovalDecisionInput(BaseModel):
    decision: str = Field(min_length=1, max_length=20)


class FindingInput(BaseModel):
    program_id: int = Field(gt=0)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=20000)
    severity: str = Field(default="unverified", max_length=30)


class FindingVerificationInput(BaseModel):
    status: str = Field(min_length=1, max_length=30)


class EvidenceInput(BaseModel):
    evidence_type: str = Field(min_length=1, max_length=30)
    content: str = Field(min_length=1, max_length=20000)


@app.post("/api/v1/sensors/enroll", status_code=201)
def enroll_sensor_route(data: SensorEnrollmentInput, request: Request):
    actor = getattr(request.state, "user", None)
    if not actor:
        raise HTTPException(401, detail="Administrator session required")
    try:
        return create_sensor_credential(data.sensor_id, data.hostname, data.platform, actor["username"])
    except SensorCredentialError as exc:
        raise HTTPException(409, detail=str(exc))


@app.get("/api/v1/sensors/credentials")
def get_sensor_credentials():
    return {"credentials": list_sensor_credentials()}


@app.delete("/api/v1/sensors/{sensor_id}/credential")
def delete_sensor_credential(sensor_id: str, request: Request):
    if not revoke_sensor_credential(sensor_id, request.state.user["username"]):
        raise HTTPException(404, detail="Active sensor credential not found")
    return {"sensor_id": sensor_id, "revoked": True}


@app.post("/api/v1/sensors/events", status_code=202)
def ingest_sensor_event_route(data: SensorEventInput, request: Request):
    sensor = getattr(request.state, "sensor", None)
    user = getattr(request.state, "user", None)
    if sensor:
        if (data.sensor_id, data.platform, data.hostname) != (sensor["sensor_id"], sensor["platform"], sensor["hostname"]):
            raise HTTPException(403, detail="Event identity does not match the enrolled sensor")
        actor = "sensor:" + sensor["sensor_id"]
    elif user and permission_allowed(user["role"], "POST", "/api/v1/sensors/events"):
        actor = user["username"]
    else:
        raise HTTPException(401, detail="A valid user session or enrolled sensor credential is required")
    try:
        return ingest_sensor_event(data.model_dump(), actor)
    except SensorError as exc:
        raise HTTPException(422, detail=str(exc))


@app.get("/api/v1/sensors/events")
def get_sensor_events(limit: int = 100):
    items = list_sensor_events(limit)
    return {"total": len(items), "events": items}


@app.get("/api/v1/sensors/incidents")
def get_sensor_incidents(status: str | None = "open", limit: int = 100):
    try:
        items = list_threat_incidents(status, limit)
        return {"total": len(items), "incidents": items}
    except SensorError as exc:
        raise HTTPException(422, detail=str(exc))


@app.get("/api/v1/sensors/summary")
def get_sensor_summary():
    return sensor_summary()


@app.patch("/api/v1/sensors/incidents/{incident_id}/status")
def update_sensor_incident_status(incident_id: int, data: IncidentStatusInput, request: Request):
    try:
        return update_threat_incident_status(incident_id, data.status, request.state.user["username"])
    except SensorError as exc:
        status_code = 404 if str(exc) == "Incident not found" else 422
        raise HTTPException(status_code, detail=str(exc))


@app.post("/api/v1/auth/login")
def login(data: LoginInput, request: Request):
    client_host = request.client.host if request.client else None
    if is_login_blocked(data.username, client_host):
        raise HTTPException(429, detail="Too many login attempts. Try again later.", headers={"Retry-After": "900"})
    user = authenticate_user(data.username, data.password)
    if user is None:
        record_login_failure(data.username, client_host)
        record_auth_event("auth.login_failed", data.username, client_host)
        raise HTTPException(401, detail="Invalid username or password")
    clear_login_failures(data.username, client_host)
    try:
        session = create_session(user["id"])
    except Exception:
        raise HTTPException(503, detail="Unable to create user session")
    record_auth_event("auth.login_succeeded", data.username, client_host)
    return {"user": user, **session}

@app.post("/api/v1/auth/logout")
def logout(request: Request):
    authorization = request.headers.get("authorization", "")
    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    revoke_session(token)
    return {"message": "Session revoked"}

@app.get("/api/v1/auth/me")
def current_user(request: Request):
    return {"user": request.state.user}

@app.get("/api/v1/users")
def get_users():
    with get_connection() as conn:
        rows = conn.execute("SELECT id, username, role, is_active, created_at FROM users ORDER BY id").fetchall()
    return {"total": len(rows), "users": [dict(row) for row in rows]}

@app.post("/api/v1/users", status_code=201)
def add_user(data: UserCreateInput, request: Request):
    try:
        return create_user(data.username, data.password, data.role, request.state.user["username"])
    except RBACError as exc:
        raise HTTPException(422, detail=str(exc))

@app.patch("/api/v1/users/{user_id}/active")
def change_user_active(user_id: int, data: UserActiveInput, request: Request):
    try:
        changed = set_user_active(user_id, data.is_active, request.state.user["username"])
    except RBACError as exc:
        raise HTTPException(422, detail=str(exc))
    if not changed:
        raise HTTPException(404, detail="User not found or state unchanged")
    return {"message": "User status updated", "user_id": user_id, "is_active": data.is_active}

@app.post("/api/v1/agent/tasks", status_code=201)
def create_agent_task_route(data: AgentTaskInput, request: Request):
    try:
        return create_agent_task(data.program_id, data.task_type, request.state.user["username"])
    except AgentLifecycleError as exc:
        message = str(exc)
        status_code = 404 if message == "Program not found" else 403 if "authorization" in message.lower() or "scope" in message.lower() else 422
        raise HTTPException(status_code, detail=message)


@app.get("/api/v1/agent/tasks")
def get_agent_tasks(program_id: int | None = None):
    return {"total": len(list_agent_tasks(program_id)), "tasks": list_agent_tasks(program_id)}


@app.get("/api/v1/agent/approvals")
def get_agent_approvals(status: str | None = None):
    try:
        items = list_approvals(status)
        return {"total": len(items), "approvals": items}
    except AgentLifecycleError as exc:
        raise HTTPException(422, detail=str(exc))


@app.post("/api/v1/agent/approvals/{approval_id}/decision")
def decide_agent_approval(approval_id: int, data: ApprovalDecisionInput, request: Request):
    try:
        return decide_approval(approval_id, data.decision, request.state.user["username"])
    except AgentLifecycleError as exc:
        message = str(exc)
        status_code = 404 if message == "Approval not found" else 409 if "already" in message.lower() else 422
        raise HTTPException(status_code, detail=message)


@app.get("/api/v1/audit-logs")
def get_audit_logs(limit: int = 100):
    return {"total": len(list_audit_logs(limit)), "logs": list_audit_logs(limit)}


class AssetInput(BaseModel):
    program_id: int = Field(gt=0)
    asset_url: str = Field(min_length=1, max_length=2048)
    asset_type: str = Field(default="host", max_length=30)
    discovery_source: str = Field(default="manual", max_length=30)
    notes: str = Field(default="", max_length=2000)



@app.post("/api/v1/assets", status_code=201)
def create_asset(data: AssetInput, request: Request):
    try:
        return add_asset(
            data.program_id, data.asset_url, data.asset_type,
            data.discovery_source, data.notes, request.state.user["username"]
        )
    except AssetInventoryError as exc:
        message = str(exc)
        status_code = 404 if message == "Program not found" else 403 if "scope" in message.lower() or "authorization" in message.lower() else 422
        raise HTTPException(status_code, detail=message)


@app.get("/api/v1/programs/{program_id}/assets")
def get_program_assets(program_id: int, status: str | None = None):
    with get_connection() as conn:
        if conn.execute("SELECT id FROM programs WHERE id = ?", (program_id,)).fetchone() is None:
            raise HTTPException(404, "Program not found")
    assets = list_assets(program_id, status)
    return {"total": len(assets), "assets": assets}


@app.delete("/api/v1/assets/{asset_id}")
def remove_asset(asset_id: int, request: Request):
    try:
        if not delete_asset(asset_id, request.state.user["username"]):
            raise HTTPException(404, "Asset not found")
        return {"message": "Asset deleted"}
    except AssetInventoryError as exc:
        raise HTTPException(422, detail=str(exc))


# --- ROUTES: BASIC & PROGRAMS ---
@app.get("/")
def home():
    return {"name": "Rondapps", "version": "0.2.0", "status": "online"}

@app.get("/health")
def health():
    """Readiness probe: report healthy only when the SQLite store is reachable."""
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        # Keep internal database details out of unauthenticated health responses.
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "healthy", "checks": {"database": "ok"}}

@app.get("/api/v1/admin/operational-status")
def admin_operational_status():
    """Return aggregate service diagnostics to administrators only."""
    try:
        return get_operational_status()
    except OperationalStatusError:
        raise HTTPException(503, detail="Operational diagnostics unavailable")




@app.post("/api/v1/apk/analyze")
async def analyze_android_apk(program_id: int, request: Request, lookup_osv: bool = False):
    """Analyze an uploaded APK statically; never installs or executes the package."""
    if getattr(request.state, "user", None) is None:
        raise HTTPException(401, detail="A valid user session is required for APK analysis")
    if program_id <= 0:
        raise HTTPException(422, detail="program_id must be positive")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 200 * 1024 * 1024:
                raise HTTPException(413, detail="APK exceeds the 200 MiB analysis limit")
        except ValueError:
            raise HTTPException(400, detail="Invalid Content-Length")
    with get_connection() as conn:
        program = conn.execute(
            "SELECT id, authorization_confirmed FROM programs WHERE id = ?", (program_id,)
        ).fetchone()
    if program is None:
        raise HTTPException(404, detail="Program not found")
    if not program["authorization_confirmed"]:
        raise HTTPException(403, detail="Program authorization must be confirmed before APK analysis")

    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 200 * 1024 * 1024:
            raise HTTPException(413, detail="APK exceeds the 200 MiB analysis limit")
        chunks.append(chunk)
    try:
        report = analyze_apk_bytes(b"".join(chunks), request.headers.get("x-apk-filename", "uploaded.apk"))
    except APKAnalysisError as exc:
        raise HTTPException(422, detail=str(exc))
    if lookup_osv:
        # Explicit opt-in: send only versioned Maven package identifiers, never the APK.
        report["osv_lookup"] = await asyncio.to_thread(lookup_osv_vulnerabilities, report["sbom"])
    report["program_id"] = program_id
    report["human_verification_required"] = True
    report_json = json.dumps(report, sort_keys=True, separators=(",", ":"))
    if len(report_json.encode("utf-8")) > 10 * 1024 * 1024:
        raise HTTPException(413, detail="APK analysis report exceeds the 10 MiB persistence limit")
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO apk_analysis_reports(program_id,filename,sha256,finding_count,report_json,created_by) VALUES(?,?,?,?,?,?)",
            (program_id, report["filename"], report["sha256"], report["summary"]["finding_count"], report_json, request.state.user["username"]),
        )
        analysis_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            (
                request.state.user["username"],
                "apk.static_analysis.completed",
                json.dumps({
                    "analysis_id": analysis_id,
                    "program_id": program_id,
                    "sha256": report["sha256"],
                    "finding_count": report["summary"]["finding_count"],
                    "analysis_mode": "static_only",
                    "osv_lookup_requested": lookup_osv,
                    "osv_lookup_status": report.get("osv_lookup", {}).get("status") if lookup_osv else "not_requested",
                }, sort_keys=True),
            ),
        )
        conn.commit()
    report["analysis_id"] = analysis_id
    return report


@app.get("/api/v1/apk/reports")
def list_apk_analysis_reports(program_id: int | None = None, limit: int = 50):
    limit = max(1, min(limit, 100))
    with get_connection() as conn:
        if program_id is None:
            rows = conn.execute(
                "SELECT id,program_id,filename,sha256,finding_count,created_by,created_at FROM apk_analysis_reports ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id,program_id,filename,sha256,finding_count,created_by,created_at FROM apk_analysis_reports WHERE program_id=? ORDER BY id DESC LIMIT ?",
                (program_id, limit),
            ).fetchall()
    return {"total": len(rows), "reports": [dict(row) for row in rows]}


@app.get("/api/v1/apk/reports/{report_id}")
def get_apk_analysis_report(report_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT report_json FROM apk_analysis_reports WHERE id=?", (report_id,)).fetchone()
    if row is None:
        raise HTTPException(404, detail="APK analysis report not found")
    report = json.loads(row["report_json"])
    report["analysis_id"] = report_id
    report["promoted_findings"] = list_promoted_findings("apk", report_id)
    return report


@app.post("/api/v1/apk/reports/{report_id}/findings/{item_index}/promote")
def promote_apk_report_finding(report_id: int, item_index: int, request: Request):
    try:
        return promote_report_signal("apk", report_id, item_index, request.state.user["username"])
    except FindingManagementError as exc:
        message = str(exc)
        status_code = 404 if "not found" in message.lower() or "out of range" in message.lower() else (403 if "authorization" in message.lower() else 422)
        raise HTTPException(status_code, detail=message)


@app.post("/api/v1/code/analyze")
async def analyze_source_code_archive(program_id: int, request: Request, lookup_osv: bool = False):
    if getattr(request.state, "user", None) is None:
        raise HTTPException(401, detail="A valid user session is required for source code analysis")
    if program_id <= 0:
        raise HTTPException(422, detail="program_id must be positive")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 50 * 1024 * 1024:
                raise HTTPException(413, detail="Source archive exceeds the 50 MiB analysis limit")
        except ValueError:
            raise HTTPException(400, detail="Invalid Content-Length")
    with get_connection() as conn:
        program = conn.execute(
            "SELECT id, authorization_confirmed FROM programs WHERE id=?", (program_id,)
        ).fetchone()
    if program is None:
        raise HTTPException(404, detail="Program not found")
    if not program["authorization_confirmed"]:
        raise HTTPException(403, detail="Program authorization must be confirmed before source code analysis")

    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 50 * 1024 * 1024:
            raise HTTPException(413, detail="Source archive exceeds the 50 MiB analysis limit")
        chunks.append(chunk)
    filename = request.headers.get("x-source-filename", "source.zip")
    try:
        report = analyze_source_archive(b"".join(chunks), filename)
    except SourceAnalysisError as exc:
        raise HTTPException(422, detail=str(exc))
    if lookup_osv:
        # Only exact package URLs/versions from the dependency SBOM are sent; source bytes are never transmitted.
        report["osv_lookup"] = await asyncio.to_thread(lookup_osv_vulnerabilities, report["sbom"])
    report["program_id"] = program_id
    report["human_verification_required"] = True
    report_json = json.dumps(report, sort_keys=True, separators=(",", ":"))
    if len(report_json.encode("utf-8")) > 10 * 1024 * 1024:
        raise HTTPException(413, detail="Source analysis report exceeds the 10 MiB persistence limit")
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO source_code_analysis_reports(program_id,filename,sha256,finding_count,report_json,created_by) VALUES(?,?,?,?,?,?)",
            (program_id, report["filename"], report["sha256"], report["summary"]["finding_count"], report_json, request.state.user["username"]),
        )
        analysis_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
            (request.state.user["username"], "source.static_analysis.completed",
             json.dumps({"analysis_id": analysis_id, "program_id": program_id, "sha256": report["sha256"],
                         "finding_count": report["summary"]["finding_count"], "analysis_mode": "static_only",
                         "osv_lookup_requested": lookup_osv,
                         "osv_lookup_status": report.get("osv_lookup", {}).get("status") if lookup_osv else "not_requested"}, sort_keys=True)),
        )
        conn.commit()
    report["analysis_id"] = analysis_id
    return report


@app.get("/api/v1/code/reports")
def list_source_code_reports(program_id: int | None = None, limit: int = 50):
    limit = max(1, min(limit, 100))
    with get_connection() as conn:
        if program_id is None:
            rows = conn.execute(
                "SELECT id,program_id,filename,sha256,finding_count,created_by,created_at FROM source_code_analysis_reports ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id,program_id,filename,sha256,finding_count,created_by,created_at FROM source_code_analysis_reports WHERE program_id=? ORDER BY id DESC LIMIT ?",
                (program_id, limit),
            ).fetchall()
    return {"total": len(rows), "reports": [dict(row) for row in rows]}


@app.get("/api/v1/code/reports/{report_id}")
def get_source_code_report(report_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT report_json FROM source_code_analysis_reports WHERE id=?", (report_id,)).fetchone()
    if row is None:
        raise HTTPException(404, detail="Source code report not found")
    report = json.loads(row["report_json"])
    report["analysis_id"] = report_id
    report["promoted_findings"] = list_promoted_findings("code", report_id)
    return report


@app.post("/api/v1/code/reports/{report_id}/findings/{item_index}/promote")
def promote_source_report_finding(report_id: int, item_index: int, request: Request):
    try:
        return promote_report_signal("code", report_id, item_index, request.state.user["username"])
    except FindingManagementError as exc:
        message = str(exc)
        status_code = 404 if "not found" in message.lower() or "out of range" in message.lower() else (403 if "authorization" in message.lower() else 422)
        raise HTTPException(status_code, detail=message)


@app.post("/api/v1/programs")
def create_program(program: ProgramInput):
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO programs (name, platform, policy_url, in_scope, out_scope, authorization_confirmed)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (program.name, program.platform, program.policy_url, json.dumps(program.in_scope), json.dumps(program.out_scope), int(program.authorization_confirmed))
        )
        program_id = cursor.lastrowid
        conn.commit()
    return {"message": "Program saved", "program_id": program_id, "review_status": "pending_review"}

@app.get("/api/v1/programs")
def list_programs():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM programs ORDER BY id DESC").fetchall()
    results = []
    for row in rows:
        item = dict(row)
        item["in_scope"] = json.loads(item["in_scope"])
        item["out_scope"] = json.loads(item["out_scope"])
        results.append(item)
    return {"total": len(results), "programs": results}

@app.get("/api/v1/programs/{program_id}")
def get_program(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    result = dict(row)
    result["in_scope"] = json.loads(result["in_scope"])
    result["out_scope"] = json.loads(result["out_scope"])
    return result

@app.get("/api/v1/programs/{program_id}/intelligence")
def program_intelligence(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    return analyze_program(dict(row))

# --- ROUTES: AI & SCANS ---
@app.get("/api/v1/ai/analyze/{program_id}")
def ai_analyze(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    return local_analyze(dict(row))

@app.post("/api/v1/ai/external/{program_id}")
def ai_external_analyze(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    program = dict(row)
    if not program.get("authorization_confirmed"):
        raise HTTPException(403, "Program authorization is not confirmed")
    try:
        result = analyze_program_with_provider(program)
        return {
            "status": "success",
            "program_id": program_id,
            "result": result,
            "human_verification_required": True
        }
    except AIServiceError as exc:
        raise HTTPException(503, detail=str(exc))

@app.get("/api/v1/ai/providers")
def ai_providers():
    return {"providers": list_providers()}

@app.get("/api/v1/ai/provider/status")
def ai_provider_status():
    return get_provider_status()

def perform_scan(program_id: int, scan_job_id: int):
    """Run research tasks only for explicitly authorized, in-scope assets."""
    import subprocess
    from bs4 import BeautifulSoup
    from urllib.parse import urljoin, urlparse

    def add_log(message: str):
        with get_connection() as log_conn:
            log_conn.execute(
                "INSERT INTO scan_logs (scan_job_id, message) VALUES (?, ?)",
                (scan_job_id, message)
            )
            log_conn.commit()

    def crawl_website(base_url, policy, max_depth=1, max_pages=5):
        visited = set()
        queue = [(base_url, 0)]
        while queue and len(visited) < max_pages:
            current_url, depth = queue.pop(0)
            if current_url in visited or depth > max_depth:
                continue
            # Let authorization/database errors reach the worker's fail-closed
            # handler so the overall scan cannot be marked completed.
            policy = assert_scan_job_authorized(program_id, scan_job_id)
            if not policy.is_allowed_url(current_url):
                continue
            visited.add(current_url)
            response = None
            try:
                response = safe_get(
                    current_url, timeout=(3, 8), stream=True,
                    headers={"User-Agent": "HunterAI-Authorized-Research/1.0"},
                )
                if response.is_redirect:
                    continue
                body = response.raw.read(2 * 1024 * 1024 + 1, decode_content=True)
                if len(body) > 2 * 1024 * 1024:
                    add_log("[-] Halaman dilewati karena melebihi batas 2 MiB.")
                    continue
                soup = BeautifulSoup(body, "html.parser")
                for anchor in soup.find_all("a", href=True):
                    link = urljoin(current_url, anchor["href"])
                    if (
                        urlparse(link).netloc == urlparse(base_url).netloc
                        and policy.is_allowed_url(link) and link not in visited
                    ):
                        queue.append((link, depth + 1))
            except (requests.RequestException, UnsafeTargetError) as exc:
                add_log(f"[-] Crawler memblokir atau gagal mengambil {current_url}: {exc}")
            finally:
                if response is not None:
                    response.close()
                    response._hunterai_session.close()
        return list(visited)

    try:
        with get_connection() as conn:
            program = conn.execute(
                "SELECT * FROM programs WHERE id = ?", (program_id,)
            ).fetchone()
            if not program:
                add_log("[X] Program tidak ditemukan; pekerjaan dibatalkan.")
                return

            # The queue may have waited while authorization or scope changed.
            # Re-read persisted policy and scan type inside the worker.
            policy = assert_scan_job_authorized(program_id, scan_job_id)
            scan_job = conn.execute(
                "SELECT scan_type FROM scan_jobs WHERE id = ? AND program_id = ?",
                (scan_job_id, program_id),
            ).fetchone()
            if scan_job is None or scan_job["scan_type"] not in SUPPORTED_SCAN_TYPES:
                raise ValueError("Scan type is missing or unsupported; worker blocked")
            scan_type = scan_job["scan_type"]
            scan_plan = get_scan_plan(scan_type)
            raw_in_scope = json.loads(program["in_scope"])
            raw_out_scope = json.loads(program["out_scope"])
            policy = ScopePolicy.from_lists(raw_in_scope, raw_out_scope)
            exact_scope_urls = [
                item if "://" in item else f"https://{item}"
                for item in raw_in_scope
                if isinstance(item, str) and not item.strip().startswith("*.")
            ]
            wildcard_roots = [
                f"https://{item.strip()[2:]}"
                for item in raw_in_scope
                if isinstance(item, str) and item.strip().startswith("*.")
            ]
            exact_targets = policy.filter_urls(exact_scope_urls)
            scan_seeds = exact_targets + [
                root for root in wildcard_roots if root not in exact_targets
            ]
            if not scan_seeds:
                add_log("[X] Tidak ada target valid dalam scope. Fail-closed.")
                conn.execute(
                    "UPDATE scan_jobs SET status = 'failed', completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (scan_job_id,)
                )
                conn.commit()
                return

            for base_url in scan_seeds:
                # Authorization may be revoked while this background job is running.
                policy = assert_scan_job_authorized(program_id, scan_job_id)
                is_wildcard_root = base_url in wildcard_roots
                if not is_wildcard_root and not policy.is_allowed_url(base_url):
                    add_log("[-] Target removido do scope durante a execução; dilewati.")
                    continue
                domain = urlparse(base_url).hostname
                if not domain:
                    add_log(f"[-] Scope tidak valid dan dilewati: {base_url}")
                    continue
                if scan_plan["headers"] or scan_plan["port_assessment"] or scan_plan["crawl"]:
                    try:
                        resolved_addresses = resolve_public_target(base_url)
                    except UnsafeTargetError as exc:
                        add_log(f"[-] Target diblokir oleh network safety: {exc}")
                        continue
                else:
                    resolved_addresses = []
                # C++ HTTP tools require an explicit IPv4 pin from this validated
                # resolution snapshot; they must not perform an independent DNS lookup.
                pinned_ipv4 = next(
                    (address for address in resolved_addresses
                     if ipaddress.ip_address(address).version == 4),
                    None,
                )
                add_log(f"[*] Memproses scope ({scan_type}): {base_url}")

                if scan_plan["port_assessment"] and not is_wildcard_root:
                    port_scan_ip = pinned_ipv4
                    if port_scan_ip is None:
                        add_log("[-] Port assessment dilewati: tidak ada alamat IPv4 publik yang tervalidasi.")
                    else:
                        policy = assert_scan_job_authorized(program_id, scan_job_id)
                        if not policy.is_allowed_url(base_url):
                            add_log("[-] Port assessment dihentikan karena otorisasi/scope berubah.")
                            continue
                        add_log(f"[*] Port assessment dimulai untuk alamat IPv4 tervalidasi.")
                        try:
                            result = subprocess.run(
                                ["./tools/port_scanner", port_scan_ip],
                                capture_output=True, text=True, timeout=90, check=False
                            )
                            ports = [value for value in result.stdout.splitlines() if value.strip()]
                            add_log(
                                f"[+] Port assessment selesai: {', '.join(ports)}"
                                if ports else "[-] Tidak ada port standar yang terdeteksi."
                            )
                        except (OSError, subprocess.SubprocessError) as exc:
                            add_log(f"[X] Port assessment gagal: {exc}")

                allowed_targets = [] if is_wildcard_root else [base_url]
                subdomains = []
                if scan_plan["passive_subdomains"]:
                    add_log(f"[*] Passive subdomain discovery untuk {domain}.")
                    try:
                        result = subprocess.run(
                            ["./tools/subdomain_enum", domain],
                            capture_output=True, text=True, timeout=60, check=False
                        )
                        subdomains = sorted({
                            line.strip() for line in result.stdout.splitlines()
                            if line.strip()
                        })
                        for subdomain in subdomains:
                            candidate = f"https://{subdomain}"
                            if policy.is_allowed_url(candidate):
                                allowed_targets.append(candidate)
                                if scan_type == "passive_recon":
                                    policy = assert_scan_job_authorized(program_id, scan_job_id)
                                    if policy.is_allowed_url(candidate):
                                        # Persist passive discoveries in the scan result view too.
                                        # This is inventory metadata only: no HTTP or port probe is sent.
                                        persist_passive_discovery(conn, scan_job_id, candidate)
                                        try:
                                            add_asset(
                                                program_id, candidate, "host", "passive_import",
                                                "Discovered through passive certificate-transparency research; unverified.",
                                                "hunterai-worker",
                                            )
                                        except AssetInventoryError as asset_exc:
                                            add_log(f"[-] Asset pasif tidak tersimpan: {asset_exc}")
                            else:
                                add_log(f"[-] Subdomain dilewati (tidak ada di scope): {subdomain}")
                    except (OSError, subprocess.SubprocessError) as exc:
                        add_log(f"[X] Passive subdomain discovery gagal: {exc}")

                if scan_type == "passive_recon":
                    add_log(f"[+] Passive recon selesai; {len(subdomains)} kandidat diperiksa terhadap scope.")
                    continue

                allowed_targets = policy.filter_urls(allowed_targets)
                add_log(f"[+] {len(allowed_targets)} target lolos pemeriksaan scope.")
                visited_urls = []
                if scan_plan["crawl"]:
                    for target in allowed_targets:
                        visited_urls.extend(crawl_website(target, policy))

                discovered_paths = []
                if scan_plan["path_discovery"] and not is_wildcard_root:
                    add_log(f"[*] Path discovery untuk {base_url}.")
                    try:
                        policy = assert_scan_job_authorized(program_id, scan_job_id)
                        if not policy.is_allowed_url(base_url):
                            add_log("[-] Path discovery dihentikan karena scope berubah.")
                            continue
                        if pinned_ipv4 is None:
                            add_log("[-] Path discovery dilewati: tidak ada IPv4 publik tervalidasi untuk pin koneksi.")
                            continue
                        result = subprocess.run(
                            ["./tools/deep_recon", base_url, pinned_ipv4, "tools/deep_wordlist.txt"],
                            capture_output=True, text=True, timeout=300, check=False
                        )
                        for line in result.stdout.splitlines():
                            if "[FOUND]" in line:
                                parts = line.split()
                                if len(parts) >= 4 and policy.is_allowed_url(parts[3]):
                                    discovered_paths.append(parts[3])
                                elif len(parts) >= 4:
                                    add_log("[-] Path discovery dilewati karena di luar scope.")
                            elif line.startswith("[*]"):
                                add_log(line)
                    except (OSError, subprocess.SubprocessError) as exc:
                        add_log(f"[X] Path discovery gagal: {exc}")

                targets_to_assess = (
                    [base_url] if not scan_plan["crawl"] else
                    policy.filter_urls([base_url] + discovered_paths + visited_urls[:5])
                )
                for target_url in targets_to_assess:
                    try:
                        policy = assert_scan_job_authorized(program_id, scan_job_id)
                        if not policy.is_allowed_url(target_url):
                            add_log("[-] Target tidak lagi diizinkan oleh scope terbaru; dilewati.")
                            continue
                        resolve_public_target(target_url)
                    except UnsafeTargetError as exc:
                        add_log(f"[-] Target diblokir sebelum scanner dijalankan: {exc}")
                        continue
                    target_cursor = conn.execute(
                        """INSERT INTO scan_target_results
                           (scan_job_id, target_url, status, summary, finding_ids)
                           VALUES (?, ?, 'running', 'Assessment sedang berjalan.', '[]')""",
                        (scan_job_id, target_url),
                    )
                    target_result_id = target_cursor.lastrowid
                    target_finding_ids = []
                    add_log(f"[*] Assessment terotorisasi: {target_url}")
                    # Low-impact HTTP response review: one in-scope GET, no redirects,
                    # no exploit payloads, and no response body is downloaded.
                    response = None
                    try:
                        response = safe_get(
                            target_url,
                            timeout=(3, 8),
                            stream=True,
                            headers={
                                "User-Agent": "HunterAI-Authorized-Research/1.0",
                                "Origin": "https://hunterai.invalid",
                            },
                        )
                        raw_headers = getattr(response.raw, "headers", None)
                        if raw_headers is not None and hasattr(raw_headers, "getlist"):
                            cookie_headers = raw_headers.getlist("Set-Cookie")
                        else:
                            cookie_value = response.headers.get("Set-Cookie", "")
                            cookie_headers = [cookie_value] if cookie_value else []
                        web_signals = analyze_response_headers(
                            target_url, response.status_code, response.headers, cookie_headers
                        )
                        for signal in web_signals:
                            evidence = "; ".join(signal.get("evidence", []))
                            description = (
                                f"Severity signal: {signal['severity']}; confidence: {signal['confidence']}. "
                                f"{signal['description']} Remediation: {signal['remediation']} "
                                f"Evidence: {evidence}. URL: {target_url}. "
                                "Unverified configuration signal; human verification required."
                            )
                            finding_cursor = conn.execute(
                                """INSERT INTO findings
                                   (program_id, title, severity, description, verification_status)
                                   VALUES (?, ?, ?, ?, 'unverified')""",
                                (program_id, f"Web security signal [{signal['rule_id']}]: {signal['title']}", signal["severity"], description),
                            )
                            target_finding_ids.append(finding_cursor.lastrowid)
                            conn.execute(
                                "UPDATE scan_target_results SET finding_ids = ? WHERE id = ?",
                                (json.dumps(target_finding_ids), target_result_id),
                            )
                            conn.commit()
                            add_log(f"[!] Sinyal konfigurasi web disimpan: {signal['rule_id']}.")
                    except (requests.RequestException, UnsafeTargetError):
                        add_log("[-] Pemeriksaan header HTTP diblokir atau tidak tersedia untuk target ini.")
                    finally:
                        if response is not None:
                            response.close()
                            response._hunterai_session.close()

                    if not scan_plan["reflection"]:
                        conn.execute(
                            """UPDATE scan_target_results
                               SET status = 'completed', summary = ?, finding_ids = ?,
                                   completed_at = CURRENT_TIMESTAMP WHERE id = ?""",
                            ("Assessment header selesai; sinyal tersimpan: " + str(len(target_finding_ids)),
                             json.dumps(target_finding_ids), target_result_id),
                        )
                        conn.commit()
                        continue

                    policy = assert_scan_job_authorized(program_id, scan_job_id)
                    if not policy.is_allowed_url(target_url):
                        add_log("[-] Reflection review dihentikan karena otorisasi/scope berubah.")
                        conn.execute(
                            "UPDATE scan_target_results SET status = 'skipped', summary = 'Scope/otorisasi berubah sebelum reflection review.', completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                            (target_result_id,),
                        )
                        conn.commit()
                        continue
                    target_addresses = resolve_public_target(target_url)
                    target_pinned_ipv4 = next(
                        (address for address in target_addresses
                         if ipaddress.ip_address(address).version == 4),
                        None,
                    )
                    if target_pinned_ipv4 is None:
                        add_log("[-] Reflection review dilewati: tidak ada IPv4 publik tervalidasi untuk pin koneksi.")
                        continue
                    try:
                        result = subprocess.run(
                            ["./tools/cpp_web_fuzzer", target_url, target_pinned_ipv4],
                            capture_output=True, text=True, timeout=120, check=False
                        )
                    except (OSError, subprocess.SubprocessError) as exc:
                        add_log(f"[X] Assessment gagal untuk {target_url}: {exc}")
                        conn.execute(
                            "UPDATE scan_target_results SET status = 'failed', summary = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                            (f"Reflection assessment gagal: {exc}", target_result_id),
                        )
                        conn.commit()
                        continue

                    if result.returncode != 0:
                        detail = (result.stderr or result.stdout or "scanner exited with a non-zero status").strip()[:500]
                        add_log(f"[X] Reflection assessment mengembalikan kode {result.returncode} untuk {target_url}.")
                        conn.execute(
                            "UPDATE scan_target_results SET status = 'failed', summary = ?, completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                            (f"Reflection assessment gagal (exit {result.returncode}): {detail}", target_result_id),
                        )
                        conn.commit()
                        continue

                    for line in result.stdout.splitlines():
                        if "[VULN]" not in line:
                            continue
                        parts = line.split(" | ")
                        if len(parts) < 3:
                            add_log("[-] Output scanner tidak lengkap; perlu verifikasi manual.")
                            continue
                        finding_type = parts[0].replace("[VULN] ", "").strip()
                        parameter = parts[1].replace("Param: ", "").strip()
                        evidence_url = parts[2].replace("URL: ", "").strip()
                        if not policy.is_allowed_url(evidence_url):
                            add_log("[-] Finding dilewati karena URL evidence di luar scope.")
                            continue
                        description = parts[3] if len(parts) > 3 else "Unverified scanner signal"
                        finding_cursor = conn.execute(
                            """INSERT INTO findings
                               (program_id, title, severity, description, verification_status)
                               VALUES (?, ?, ?, ?, 'unverified')""",
                            (
                                program_id,
                                f"Scanner signal: {finding_type} at {parameter}",
                                "Unverified",
                                f"{description}. URL: {evidence_url}. Human verification required."
                            )
                        )
                        target_finding_ids.append(finding_cursor.lastrowid)
                        conn.execute(
                            "UPDATE scan_target_results SET finding_ids = ? WHERE id = ?",
                            (json.dumps(target_finding_ids), target_result_id),
                        )
                        conn.commit()
                        add_log(f"[!] Sinyal {finding_type} disimpan sebagai belum terverifikasi.")

                    conn.execute(
                        """UPDATE scan_target_results
                           SET status = 'completed', summary = ?, finding_ids = ?,
                               completed_at = CURRENT_TIMESTAMP WHERE id = ?""",
                        ("Assessment selesai; sinyal tersimpan: " + str(len(target_finding_ids)),
                         json.dumps(target_finding_ids), target_result_id),
                    )
                    conn.commit()

            conn.execute(
                "UPDATE scan_jobs SET status = 'completed', completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                (scan_job_id,)
            )
            conn.commit()
    except Exception as exc:
        add_log(f"[X] Scan job gagal: {exc}")
        with get_connection() as fail_conn:
            fail_conn.execute(
                "UPDATE scan_target_results SET status = 'failed', summary = 'Scan dihentikan karena worker gagal atau otorisasi tidak lagi valid.', completed_at = CURRENT_TIMESTAMP WHERE scan_job_id = ? AND status = 'running'",
                (scan_job_id,),
            )
            fail_conn.execute(
                "UPDATE scan_jobs SET status = 'failed', completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                (scan_job_id,)
            )
            fail_conn.commit()

# --- ROUTES: FINDINGS & REPORTS ---
# Endpoint untuk Next.js Dashboard
@app.get("/api/v1/risk/findings")
def get_risk_prioritized_findings(program_id: int | None = None):
    """Read-only triage summary; priorities are not vulnerability confirmations."""
    query = "SELECT * FROM findings"
    params = []
    if program_id is not None:
        query += " WHERE program_id = ?"
        params.append(program_id)
    query += " ORDER BY id DESC"
    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return summarize_findings([dict(row) for row in rows])


@app.get("/api/v1/findings")
def get_all_findings():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()
    return {"total": len(rows), "findings": [dict(r) for r in rows]}

@app.get("/api/v1/findings/{program_id}")
def get_findings(program_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM findings WHERE program_id = ? ORDER BY id DESC", (program_id,)).fetchall()
    return {"total": len(rows), "findings": [dict(r) for r in rows]}

@app.post("/api/v1/findings/{finding_id}/analyze")
def analyze_finding_with_ai(finding_id: int):
    with get_connection() as conn:
        finding = conn.execute(
            "SELECT * FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")

    try:
        ai_result = analyze_finding_with_provider(dict(finding))
        if ai_result.get("cvss_score") is not None:
            with get_connection() as conn:
                conn.execute(
                    "UPDATE findings SET cvss_score = ? WHERE id = ?",
                    (float(ai_result["cvss_score"]), finding_id)
                )
                conn.commit()
        return {
            "message": "Analisis selesai",
            "finding_id": finding_id,
            "ai_analysis": ai_result,
            "human_verification_required": True
        }
    except AIServiceError as exc:
        raise HTTPException(503, detail=str(exc))

@app.get("/api/v1/findings/{finding_id}/report", response_class=PlainTextResponse)
def generate_report(finding_id: int, request: Request):
    try:
        report = create_report(finding_id, request.state.user["username"])
        return PlainTextResponse(report["content"])
    except FindingManagementError as exc:
        message = str(exc)
        raise HTTPException(404 if "not found" in message.lower() else 422, detail=message)

@app.get("/api/v1/settings")
def get_settings():
    status = get_provider_status()
    api_key = os.getenv("AI_API_KEY", "")
    masked_key = f"{api_key[:3]}...{api_key[-3:]}" if len(api_key) > 8 else ("***" if api_key else "")
    return {
        "provider": status["provider"],
        "api_key": masked_key,
        "api_key_set": bool(api_key),
        "model": os.getenv("AI_MODEL", ""),
        "base_url": os.getenv("AI_BASE_URL", ""),
        "ready": status["ready"]
    }


class AIProviderSettings(BaseModel):
    provider: str = Field(default="local")
    api_key: str = Field(default="", max_length=4096)
    model: str = Field(default="", max_length=200)
    base_url: str = Field(default="", max_length=500)


@app.post("/api/v1/settings")
def update_settings(settings: AIProviderSettings):
    try:
        get_provider_status()
        submitted_key = settings.api_key.strip()
        # The settings endpoint may receive the masked value returned by GET.
        # Never persist that placeholder as the real credential.
        if not submitted_key or "..." in submitted_key or submitted_key == "***":
            submitted_key = os.getenv("AI_API_KEY", "")
        status = save_provider_config(
            provider=settings.provider,
            api_key=submitted_key,
            model=settings.model,
            base_url=settings.base_url
        )
        return {"status": "success", "provider_status": status}
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc))


@app.post("/api/v1/ai/chat")
def chat_with_ai(chat: ChatInput):
    if not chat.message.strip():
        raise HTTPException(422, detail="Pesan tidak boleh kosong")
    try:
        return chat_with_provider(chat.message.strip())
    except AIServiceError as exc:
        raise HTTPException(503, detail=str(exc))

@app.put("/api/v1/findings/{finding_id}/status")
def update_finding_status(finding_id: int, data: StatusUpdate, request: Request):
    try:
        updated = update_verification(finding_id, data.status, request.state.user["username"])
        return {"message": "Status updated successfully", "finding": updated}
    except FindingManagementError as exc:
        message = str(exc)
        raise HTTPException(404 if "not found" in message.lower() else 422, detail=message)

@app.delete("/api/v1/findings/{finding_id}")
def delete_finding(finding_id: int, request: Request):
    try:
        delete_managed_finding(finding_id, request.state.user["username"])
        return {"message": "Finding deleted"}
    except FindingManagementError as exc:
        raise HTTPException(404 if "not found" in str(exc).lower() else 422, detail=str(exc))

@app.get("/api/v1/findings/{finding_id}")
def get_finding(finding_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Finding not found")
    return dict(row)

@app.get("/api/v1/findings/{finding_id}/evidence")
def get_evidences(finding_id: int):
    try:
        rows = list_evidence(finding_id)
        return {"total": len(rows), "evidences": rows}
    except FindingManagementError as exc:
        raise HTTPException(404 if "not found" in str(exc).lower() else 422, detail=str(exc))

@app.post("/api/v1/findings/{finding_id}/evidence", status_code=201)
def add_finding_evidence(finding_id: int, data: EvidenceInput, request: Request):
    try:
        evidence = add_evidence(
            finding_id, data.evidence_type, data.content, request.state.user["username"]
        )
        return {"message": "Evidence added", "evidence": evidence}
    except FindingManagementError as exc:
        message = str(exc)
        raise HTTPException(404 if "not found" in message.lower() else 422, detail=message)

@app.get("/api/v1/programs/{program_id}/scans")
def get_program_scans(program_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM scan_jobs WHERE program_id = ? ORDER BY id DESC", (program_id,)).fetchall()
    return {"total": len(rows), "scans": [dict(r) for r in rows]}

@app.get("/api/v1/findings/{finding_id}/pdf")
def generate_pdf(finding_id: int):
    with get_connection() as conn:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=16, style='B')
    pdf.cell(200, 10, txt="Rondapps - Bug Bounty Report", ln=True, align='C')
    pdf.ln(10)
    
    pdf.set_font("Helvetica", size=12, style='B')
    pdf.cell(200, 10, txt=f"Title: {finding['title']}", ln=True)
    pdf.set_font("Helvetica", size=11)
    pdf.cell(200, 10, txt=f"Severity: {finding['severity']}", ln=True)
    pdf.cell(200, 10, txt=f"CVSS Score: {finding['cvss_score']}", ln=True)
    pdf.cell(200, 10, txt=f"Status: {finding['verification_status']}", ln=True)
    pdf.ln(5)
    
    pdf.set_font("Helvetica", size=10)
    desc = str(finding['description']).encode('latin-1', 'replace').decode('latin-1')
    pdf.multi_cell(0, 8, txt=f"Description & Impact:\n{desc}")
    
    pdf_output = pdf.output(dest='S').encode('latin-1')
    return StreamingResponse(
        io.BytesIO(pdf_output), 
        media_type="application/pdf", 
        headers={"Content-Disposition": f"attachment; filename=Rondapps_Report_{finding_id}.pdf"}
    )

@app.delete("/api/v1/scans/{scan_id}")
def delete_scan(scan_id: int):
    with get_connection() as conn:
        conn.execute("DELETE FROM scan_results WHERE scan_job_id = ?", (scan_id,))
        conn.execute("DELETE FROM scan_jobs WHERE id = ?", (scan_id,))
        conn.commit()
    return {"message": "Scan deleted"}

@app.get("/api/v1/scans/{scan_id}/results")
def get_scan_target_results(scan_id: int):
    """Return persisted per-target outcomes and their unverified finding signals."""
    with get_connection() as conn:
        scan = conn.execute("SELECT id FROM scan_jobs WHERE id = ?", (scan_id,)).fetchone()
        if scan is None:
            raise HTTPException(404, "Scan not found")
        rows = conn.execute(
            """SELECT id, target_url, status, summary, finding_ids, created_at, completed_at
               FROM scan_target_results WHERE scan_job_id = ? ORDER BY id ASC""",
            (scan_id,),
        ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            try:
                finding_ids = json.loads(item.pop("finding_ids") or "[]")
            except (TypeError, ValueError):
                finding_ids = []
            findings = []
            if finding_ids:
                placeholders = ",".join("?" for _ in finding_ids)
                found = conn.execute(
                    f"""SELECT id, title, severity, verification_status, description
                        FROM findings WHERE id IN ({placeholders}) ORDER BY id ASC""",
                    finding_ids,
                ).fetchall()
                findings = [dict(finding) for finding in found]
            item["findings"] = findings
            results.append(item)
    return {"total": len(results), "results": results}


@app.get("/api/v1/scans/{scan_id}/logs")
def get_scan_logs(scan_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT message, created_at FROM scan_logs WHERE scan_job_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    return {"logs": [dict(r) for r in rows]}

@app.get("/api/v1/scans/{scan_id}/traffic")
def get_http_traffic(scan_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM http_traffic WHERE scan_job_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    return {"traffic": [dict(r) for r in rows]}

@app.get("/api/v1/scans/types")
def list_scan_types():
    """Expose the supported scan modes and their bounded behavior."""
    return {
        "scan_types": [
            {"id": scan_type, **get_scan_plan(scan_type)}
            for scan_type in sorted(SUPPORTED_SCAN_TYPES)
        ]
    }


@app.post("/api/v1/scans/start")
def start_scan(job: ScanJobInput, background_tasks: BackgroundTasks):
    with get_connection() as conn:
        prog = conn.execute("SELECT * FROM programs WHERE id = ?", (job.program_id,)).fetchone()
        if not prog:
            raise HTTPException(404, "Program not found")
        if not prog["authorization_confirmed"]:
            raise HTTPException(403, "Program must be authorized before scanning")
            
        cursor = conn.execute(
            "INSERT INTO scan_jobs (program_id, scan_type, status) VALUES (?, ?, 'running')", 
            (job.program_id, job.scan_type)
        )
        job_id = cursor.lastrowid
        conn.commit()
        
    background_tasks.add_task(perform_scan, job.program_id, job_id)
    return {"message": "Scan berjalan di background", "scan_job_id": job_id, "status": "running"}

import subprocess

@app.get("/api/v1/tools/fast-scan")
def run_fast_scan(target_ip: str):
    raise HTTPException(
        403,
        "Standalone scanning is disabled. Create an authorized program and use the scoped scan workflow."
    )


@app.get("/api/v1/tools/fast-fuzz")
def run_cpp_fuzzer(target_url: str):
    raise HTTPException(
        403,
        "Standalone fuzzing is disabled. Use the authorized, scope-validated scan workflow."
    )


@app.get("/api/v1/tools/port-scan")
def run_port_scanner(target_ip: str):
    raise HTTPException(
        403,
        "Standalone scanning is disabled. Use the authorized, scope-validated scan workflow."
    )


app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/api/v1/scans")
def get_scan_jobs():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM scan_jobs ORDER BY id DESC").fetchall()
    return {"total": len(rows), "scans": [dict(r) for r in rows]}

@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse("static/index.html")
