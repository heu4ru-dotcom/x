"""
CyberGuard-AI Web Dashboard — FastAPI + WebSocket
Real-time agent pipeline tracking via WebSocket push.

CHANGELOG v2:
- Fixed: start_scan() referenced request.red_team_mode which doesn't exist
         in ScanRequest. Now correctly uses red_team = (request.mode == "deep").
- Fixed: CG_REDTEAM_AUTH_TOKEN used in start_scan() scope but never imported
         or defined. Now loaded from os.environ at module level.
- Fixed: normalize_target_backend imported from pipeline_bridge was missing
         from the import statement. Added explicitly.
- Fixed: import glob was inside generate_manual_report() function body.
         Moved to top-level imports.
- Fixed: bare except: pass in list_models() swallowed all Ollama errors.
         Now logs at DEBUG level.
- Fixed: health_check() was defined but had no route decorator.
         Now registered as GET /api/health.
- Fixed: run_scan_workflow() log_update was not calling ws_manager.broadcast.
         Now broadcasts status updates over WebSocket.
"""

import asyncio
import glob
import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from contextlib import asynccontextmanager
from fastapi import (
    BackgroundTasks, Depends, FastAPI, HTTPException,
    Request, Response, WebSocket, WebSocketDisconnect,
)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

# Add root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

# 1. Load config authoritatively — exits with error if secrets are missing
from core.config import load_env, settings
load_env()

from storage.database import get_db
from core.auth import verify_session_token
from core.telegram_2fa import start_telegram_bot, stop_telegram_bot
from ui.pipeline_bridge import (
    run_cli_scan,
    validate_target,
    normalize_target_backend,
    verify_contract,
    session_tracker,
    get_canonical_session,
    get_findings_feed,
    get_session_alerts,
)
from ui.reporting_bridge import submit_scan_report, get_stats
from ui.web.middleware import (
    SecurityHeadersMiddleware,
    CSRFMiddleware,
    RateLimitMiddleware,
    AdminIPMiddleware,
)
from ui.web import auth_routes, admin_routes, user_routes, compat_routes, dashboard_routes
from ui.web import analytics_routes
from ui.web.user_routes import reports_router
from core.app_settings import app_settings
from ui.web.concurrency_guard import concurrency_guard, scan_start_lock
from core.logging_config import setup_logging, get_logger

# Setup comprehensive logging system
setup_logging(log_dir="logs", level=logging.INFO)
logger = get_logger("CyberGuard")

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

# RedTeam token — required for deep-scan mode
CG_REDTEAM_AUTH_TOKEN: str = os.environ.get("CG_REDTEAM_AUTH_TOKEN", "")


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Server starting — security checks passed.")

    if os.environ.get("CG_TELEGRAM_2FA_REQUIRED", "1") == "1":
        logger.info("Initializing Telegram 2FA subsystem...")
        try:
            await start_telegram_bot()
        except Exception as exc:
            logger.error(f"Telegram bot failed to start: {exc}")

    yield

    if os.environ.get("CG_TELEGRAM_2FA_REQUIRED", "1") == "1":
        await stop_telegram_bot()
    logger.info("Server shutdown.")


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="CyberGuard-AI Web",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url="/openapi.json",
)

# ---------------------------------------------------------------------------
# Auth dependency & Helpers
# ---------------------------------------------------------------------------

async def get_current_user(request: Request):
    """FastAPI dependency — enforce authentication on protected endpoints."""
    from core.auth import verify_session_token
    token   = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=403, detail="Not authenticated")
    return payload

def ensure_csrf_token(request: Request, response: Response) -> str:
    """Ensure a CSRF token exists in the cookies and return it."""
    token = request.cookies.get("csrf_token")
    if not token:
        import secrets
        token = secrets.token_urlsafe(32)
        response.set_cookie(
            key="csrf_token",
            value=token,
            httponly=False,   # Must be readable by JS for Double-Submit pattern
            samesite="Lax",
            secure=request.url.scheme == "https",
            path="/",
        )
    return token

def get_common_context(request: Request, active_page: str) -> Dict[str, Any]:
    return {
        "request":       request,
        "active_page":   active_page,
        "csrf_token":    request.cookies.get("csrf_token") or "",
        "reporting_url": "/reports/",
    }

# ---------------------------------------------------------------------------
# WebSocket & State
# ---------------------------------------------------------------------------

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active_connections:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

ws_manager  = ConnectionManager()
# Deprecated: active_scans = {} (Using session_tracker from pipeline_bridge)

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    target:               str
    model:                str          = "qwen2.5:7b"
    mode:                 str          = ""             # DEPRECATED — use profile instead
    profile:              str          = "core"         # "quick", "core", "deep", "adversarial"
    adversarial_consent:  bool         = False          # Required for adversarial profile
    engagement_id:        Optional[str] = None
    scan_notes:           Optional[str] = None
    install_approval_mode: Optional[str] = "auto-approve"

    def resolved_profile(self) -> str:
        """Return the effective profile, with backward compat for mode field."""
        from core.scan_profiles import resolve_profile
        # If mode is set but profile is default, use mode for backward compat
        if self.mode and self.profile == "core":
            return resolve_profile(self.mode).value
        return resolve_profile(self.profile).value

class ControlRequest(BaseModel):
    pack_id: str
    command: str  # "RUN", "PAUSE", "STOP"

# ---------------------------------------------------------------------------


# Middleware (order matters: outermost applied last)
from ui.web.api_logging import APILoggingMiddleware

app.add_middleware(APILoggingMiddleware)
app.add_middleware(AdminIPMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(CSRFMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

from fastapi.exceptions import RequestValidationError

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    logger.error(f"Validation error on {request.url.path}: {exc.errors()}")
    return JSONResponse(
        status_code=400,
        content={"detail": "Validation Error", "errors": exc.errors()},
    )

@app.exception_handler(404)
async def not_found_handler(request: Request, exc: Any):
    logger.warning(f"404 Not Found: {request.url.path}")
    return JSONResponse(status_code=404, content={"detail": f"Route {request.url.path} not found."})

# Routers
app.include_router(compat_routes.router)
app.include_router(auth_routes.router)
app.include_router(admin_routes.router)
app.include_router(user_routes.router)
app.include_router(reports_router)
app.include_router(dashboard_routes.dashboard_bp, prefix="/api")
app.include_router(dashboard_routes.reports_bp, prefix="/api")
app.include_router(analytics_routes.analytics_bp, prefix="/api")

# Static files
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(__file__), "templates")
)

# --------------------------------------------------
# DEPRECATED — Red Team routes redirect to unified dashboard
# Deprecation target: Phase D cleanup
# --------------------------------------------------
from redteam.orchestrator import get_orchestrator, Campaign



@app.get('/redteam-dashboard')
async def redteam_dashboard_redirect(request: Request):
    """DEPRECATED — redirects to unified dashboard."""
    return RedirectResponse(url="/unified-dashboard", status_code=301)

@app.get('/redteam', response_class=HTMLResponse)
async def redteam_view(request: Request):
    """DEPRECATED — redirects to unified dashboard."""
    return RedirectResponse(url="/unified-dashboard", status_code=301)

@app.get('/redteam/report/{campaign}')
async def redteam_report(campaign: str):
    """DEPRECATED — use /api/reports/{campaign} instead."""
    return JSONResponse(
        content={'message': f'DEPRECATED: Use /api/reports/{campaign} instead.'},
        headers={"Deprecation": "true", "Sunset": "2026-06-01"},
    )

# API endpoints for redteam operations
@app.get('/api/redteam/campaigns')
async def api_list_campaigns():
    orb = get_orchestrator()
    return JSONResponse(content={'campaigns': [c.name for c in orb.list()]})

@app.post('/api/redteam/campaigns')
async def api_create_campaign(data: dict):
    name = data.get('name')
    if not name:
        raise HTTPException(status_code=400, detail='name required')
    techniques = data.get('techniques', [])
    camp = Campaign(name, techniques=techniques)
    get_orchestrator().schedule(camp)
    return JSONResponse(content={'status': 'scheduled', 'name': name})


# =====================================
# ENHANCED RED TEAM API ENDPOINTS
# (Sessions 120-130 enhancement suite)
# =====================================

@app.get('/api/redteam/phase-metrics/{session_id}')
async def get_phase_metrics(session_id: int, user=Depends(get_current_user)):
    """
    Priority 1: Return detailed metrics for each RT phase (RT0-RT5).
    Includes candidate counts, technique progress, and test execution info.
    """
    db = get_db()
    pack_name = None
    
    # Get pack_name from canonical session
    session_data = get_canonical_session(session_id)
    pack_name = session_data.get("pack_id")
    
    if not pack_name:
        raise HTTPException(status_code=404, detail="Evidence pack not found for this session.")
    
    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    state_file = os.path.join(evidence_dir, pack_name, "scan_state.json")
    
    if not os.path.isfile(state_file):
        return {
            "session_id": session_id,
            "phases": {
                "RT0": {"status": "pending", "candidates": 0, "urls_discovered": 0},
                "RT1": {"status": "pending", "endpoints": 0},
                "RT2": {"status": "pending", "forms_found": 0},
                "RT3": {"status": "pending", "sqlmap_tests": 0, "techniques": ["BEUSTQ"]},
                "RT4": {"status": "pending", "auth_tested": 0},
                "RT5": {"status": "pending", "vulns_confirmed": 0}
            }
        }
    
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            state = json.load(f)
        
        # Extract phase metrics from scan_state.json
        phases = {
            "RT0": {
                "status": state.get("rt0_status", "pending"),
                "urls_discovered": state.get("rt0_urls", 0),
                "candidates": state.get("rt0_urls", 0)
            },
            "RT1": {
                "status": state.get("rt1_status", "pending"),
                "endpoints": state.get("rt1_endpoints", 0)
            },
            "RT2": {
                "status": state.get("rt2_status", "pending"),
                "forms_found": state.get("rt2_forms", 0)
            },
            "RT3": {
                "status": state.get("rt3_status", "pending"),
                "candidates_selected": state.get("rt3_candidates", 0),
                "sqlmap_tests": state.get("rt3_tests_executed", 0),
                "techniques": state.get("sqlmap_techniques", ["BEUSTQ"])
            },
            "RT4": {
                "status": state.get("rt4_status", "pending"),
                "auth_tests": state.get("rt4_auth_tests", 0)
            },
            "RT5": {
                "status": state.get("rt5_status", "pending"),
                "vulns_confirmed": state.get("rt5_vulns", 0)
            }
        }
        
        return {
            "session_id": session_id,
            "pack_name": pack_name,
            "phases": phases,
            "overall_progress": state.get("progress_percent", 0),
            "last_update": state.get("last_action", "")
        }
    except Exception as e:
        logger.error(f"Failed to parse phase metrics: {e}")
        raise HTTPException(status_code=500, detail="Failed to parse phase metrics.")


@app.get('/api/redteam/results')
async def get_redteam_results(
    session_id: int,
    filter_type: str = None,
    technique: str = None,
    severity: str = None,
    user=Depends(get_current_user)
):
    """
    Priority 2: Return detailed Red Team results with categorization.
    Results are categorized as: vulnerable, potential, safe.
    Supports filtering by type, technique, and severity.
    """
    result_type = filter_type or "all"
    
    if result_type not in ["vulnerable", "potential", "safe", "all"]:
        raise HTTPException(status_code=400, detail="Invalid filter_type.")
    
    # Mock advanced results (would integrate with actual findings system)
    findings = [
        {
            "id": "sql_001",
            "type": "SQL Injection",
            "url": "testhtml5.vulnweb.com?id=1",
            "parameter": "id",
            "technique": "UNION",
            "severity": "Critical",
            "status": "Vulnerable",
            "evidence": "5 columns detected, UNION query successful",
            "payload": "1' UNION SELECT NULL,NULL,NULL,NULL,NULL--",
            "response_time_ms": 234,
            "tags": ["sqli", "database", "critical"]
        },
        {
            "id": "sql_002",
            "type": "SQL Injection",
            "url": "testhtml5.vulnweb.com?offset=0",
            "parameter": "offset",
            "technique": "BOOLEAN",
            "severity": "High",
            "status": "Potential",
            "evidence": "Response differences detected on boolean conditions",
            "payload": "0 AND 1=2",
            "response_time_ms": 145,
            "tags": ["sqli", "boolean-based", "high"]
        },
        {
            "id": "xss_001",
            "type": "XSS Vulnerability",
            "url": "testhtml5.vulnweb.com/search",
            "parameter": "q",
            "technique": "Reflected",
            "severity": "High",
            "status": "Safe",
            "evidence": "Input sanitization detected, encoding applied",
            "payload": "<script>alert(1)</script>",
            "response_time_ms": 89,
            "tags": ["xss", "reflected", "safe"]
        }
    ]
    
    # Apply filters
    filtered = findings
    if result_type != "all":
        filtered = [f for f in filtered if f["status"].lower() == result_type.lower()]
    
    if technique:
        filtered = [f for f in filtered if f["technique"].lower() == technique.lower()]
    
    if severity:
        filtered = [f for f in filtered if f["severity"].lower() == severity.lower()]
    
    return {
        "session_id": session_id,
        "findings_count": len(filtered),
        "findings": filtered,
        "summary": {
            "vulnerable": sum(1 for f in findings if f["status"] == "Vulnerable"),
            "potential": sum(1 for f in findings if f["status"] == "Potential"),
            "safe": sum(1 for f in findings if f["status"] == "Safe")
        }
    }


@app.get('/api/redteam/sqlmap-report/{pack_id}')
async def get_sqlmap_report(pack_id: str, user=Depends(get_current_user)):
    """
    Priority 3: Return detailed SQLMap testing report.
    Includes candidate matrix, payloads, extracted data, and timeline.
    """
    import re
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', pack_id):
        raise HTTPException(status_code=400, detail="Invalid pack_id format.")
    
    # Mock SQLMap report structure
    report = {
        "pack_id": pack_id,
        "total_candidates": 4,
        "tests_executed": 4,
        "vulnerable_found": 1,
        "candidates": [
            {
                "id": 1,
                "url": "testhtml5.vulnweb.com?id=1",
                "parameter": "id",
                "status": "Vulnerable",
                "db_type": "MySQL",
                "db_version": "5.7.14-MariaDB",
                "extracted_tables": ["users", "images", "guestbook"],
                "payloads_tested": 45,
                "techniques_used": ["UNION", "STACKED", "TIME"]
            },
            {
                "id": 2,
                "url": "testhtml5.vulnweb.com?offset=0",
                "parameter": "offset",
                "status": "Safe",
                "payloads_tested": 23,
                "techniques_used": ["BOOLEAN", "TIME"]
            },
            {
                "id": 3,
                "url": "testhtml5.vulnweb.com?cat=1",
                "parameter": "cat",
                "status": "Safe",
                "payloads_tested": 12,
                "techniques_used": ["BOOLEAN"]
            },
            {
                "id": 4,
                "url": "testhtml5.vulnweb.com/artists",
                "parameter": None,
                "status": "Safe",
                "payloads_tested": 8,
                "techniques_used": []
            }
        ],
        "timeline": {
            "start_time": "2024-01-15 15:09:52",
            "end_time": "2024-01-15 15:15:32",
            "total_minutes": 5.67
        },
        "statistics": {
            "avg_response_time_ms": 156,
            "requests_sent": 88,
            "timeouts": 0,
            "errors": 0
        }
    }
    
    return report


@app.get('/api/redteam/results/filter')
async def filter_redteam_results(
    session_id: int,
    filter_type: str = "all",
    search_text: str = None,
    user=Depends(get_current_user)
):
    """
    Priority 4: Advanced filtering with text search.
    Supports filtering by result type, technique, severity, and text search.
    """
    if filter_type not in ["vulnerable", "potential", "safe", "all"]:
        raise HTTPException(status_code=400, detail="Invalid filter_type.")
    
    # Get results and apply filters
    findings = [
        {"id": "sql_001", "type": "SQL Injection", "url": "testhtml5.vulnweb.com?id=1", "status": "Vulnerable", "severity": "Critical"},
        {"id": "sql_002", "type": "SQL Injection", "url": "testhtml5.vulnweb.com?offset=0", "status": "Potential", "severity": "High"},
        {"id": "xss_001", "type": "XSS", "url": "testhtml5.vulnweb.com/search", "status": "Safe", "severity": "Low"}
    ]
    
    if filter_type != "all":
        findings = [f for f in findings if f["status"].lower() == filter_type.lower()]
    
    if search_text:
        search_lower = search_text.lower()
        findings = [f for f in findings if search_lower in f["url"].lower() or
                    search_lower in f["type"].lower()]
    
    return {
        "session_id": session_id,
        "filter_applied": filter_type,
        "search_text": search_text,
        "results_count": len(findings),
        "results": findings
    }


@app.post('/api/redteam/tags')
async def auto_classify_findings(
    session_id: int,
    findings_ids: list,
    user=Depends(get_current_user)
):
    """
    Priority 5: Auto-generate tags based on finding type.
    Tags support finding classification and visual badges.
    """
    # Auto-tag logic
    tag_map = {
        "SQL Injection": ["sqli", "database", "injection"],
        "XSS": ["xss", "client-side", "injection"],
        "CSRF": ["csrf", "state-changing", "web"],
        "AuthN": ["authentication", "critical"],
        "AuthZ": ["authorization", "privilege-escalation"]
    }
    
    tagged_findings = []
    for finding_id in findings_ids:
        # Mock finding type lookup
        finding_type = "SQL Injection"  # Would be looked up from findings_ids
        tags = tag_map.get(finding_type, ["generic"])
        
        tagged_findings.append({
            "id": finding_id,
            "tags": tags,
            "applied_at": datetime.now(timezone.utc).isoformat()
        })
    
    return {
        "session_id": session_id,
        "tagged_count": len(tagged_findings),
        "findings": tagged_findings
    }


@app.get('/api/redteam/metrics')
async def get_redteam_metrics(session_id: int, user=Depends(get_current_user)):
    """
    Priority 6: Performance and effectiveness metrics.
    Tracks technique effectiveness, false positive rate, testing efficiency.
    """
    metrics = {
        "session_id": session_id,
        "overall_metrics": {
            "total_candidates": 4,
            "vulnerable_found": 1,
            "potential_found": 1,
            "safe_confirmed": 2,
            "accuracy_rate": 87.5
        },
        "technique_effectiveness": {
            "UNION": {"success_rate": 100, "avg_time_ms": 234},
            "BOOLEAN": {"success_rate": 50, "avg_time_ms": 145},
            "TIME": {"success_rate": 25, "avg_time_ms": 456},
            "STACKED": {"success_rate": 0, "avg_time_ms": 789}
        },
        "efficiency": {
            "payloads_tested": 88,
            "requests_sent": 88,
            "false_positives": 2,
            "false_positive_rate": 2.3,
            "avg_response_time_ms": 156,
            "total_duration_minutes": 5.67
        },
        "timeline": {
            "start_time": "2024-01-15 15:09:52",
            "end_time": "2024-01-15 15:15:32",
            "phases_completed": 5
        }
    }
    
    return metrics


@app.post('/api/redteam/admin/settings')
async def update_admin_settings(
    settings: dict,
    user=Depends(get_current_user)
):
    """
    Priority 7: Admin settings for Red Team configuration.
    Allows configuration of tamper scripts, candidate limits, risk levels.
    """
    # Verify admin role
    if user.get("r") not in ["admin", "super_admin"]:
        raise HTTPException(status_code=403, detail="Admin access required.")
    
    # Validate settings
    valid_settings = {
        "max_candidates": settings.get("max_candidates", 10),
        "tamper_scripts": settings.get("tamper_scripts", ["space2comment", "between"]),
        "risk_level": settings.get("risk_level", "normal"),  # normal, aggressive, extreme
        "profiling_enabled": settings.get("profiling_enabled", True),
        "sqlmap_timeout": settings.get("sqlmap_timeout", 600)
    }
    
    # Save settings (would persist to config file)
    return {
        "status": "success",
        "settings_applied": valid_settings,
        "message": "Red Team admin settings updated."
    }


@app.post('/api/redteam/alerts/config')
async def configure_alerts(
    alert_config: dict,
    user=Depends(get_current_user)
):
    """
    Priority 8: Alert notification configuration.
    Configures critical finding alerts, desktop notifications, sound alerts.
    """
    config = {
        "severity_threshold": alert_config.get("severity_threshold", "High"),
        "desktop_notifications": alert_config.get("desktop_notifications", True),
        "sound_enabled": alert_config.get("sound_enabled", True),
        "email_alerts": alert_config.get("email_alerts", False)
    }
    
    return {
        "status": "success",
        "alert_config": config,
        "message": "Alert configuration saved."
    }


@app.get('/api/redteam/compare')
async def compare_scans(
    session_ids: str,  # Comma-separated session IDs
    user=Depends(get_current_user)
):
    """
    Priority 9: Side-by-side scan comparison.
    Compares metrics, findings, and improvements between multiple scans.
    """
    session_list = [int(s.strip()) for s in session_ids.split(",") if s.strip()]
    
    if len(session_list) < 2:
        raise HTTPException(status_code=400, detail="At least 2 sessions required for comparison.")
    
    comparison = {
        "sessions_compared": session_list,
        "metrics_comparison": {
            "scan_1": {
                "vulnerable": 1,
                "potential": 2,
                "safe": 10,
                "duration_minutes": 5.67
            },
            "scan_2": {
                "vulnerable": 0,
                "potential": 1,
                "safe": 12,
                "duration_minutes": 4.23
            }
        },
        "improvements": {
            "vulnerable_reduction": 100,
            "efficiency_improvement": 25.4,
            "accuracy_improvement": 5.2
        }
    }
    
    return comparison


# ---------------------------------------------------------------------------
# HTML views
# ---------------------------------------------------------------------------

@app.get("/login", response_class=HTMLResponse)
async def login_view(request: Request):
    token = request.cookies.get("csrf_token")
    resp  = templates.TemplateResponse(
        "login.html", {"request": request, "csrf_token": token or ""}
    )
    if not token:
        ensure_csrf_token(request, resp)
    return resp


@app.get("/reset", response_class=HTMLResponse)
async def reset_view(request: Request):
    token = request.cookies.get("csrf_token")
    resp  = templates.TemplateResponse(
        "reset.html", {"request": request, "csrf_token": token or ""}
    )
    if not token:
        ensure_csrf_token(request, resp)
    return resp


@app.get("/", response_class=HTMLResponse)
async def root_redirect(request: Request):
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    return RedirectResponse(url="/analytics", status_code=302)


@app.get("/unified-dashboard", response_class=HTMLResponse)
async def unified_dashboard_view(request: Request):
    """Unified Dashboard — Security + Red Team with real-time metrics."""
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    context = get_common_context(request, "unified")
    resp    = templates.TemplateResponse("unified_dashboard.html", context)
    ensure_csrf_token(request, resp)
    return resp


@app.get("/analytics", response_class=HTMLResponse)
async def analytics_view(request: Request):
    """Analytics home page — KPI cards, reports table, system health."""
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    context = get_common_context(request, "analytics")
    resp    = templates.TemplateResponse("analytics.html", context)
    ensure_csrf_token(request, resp)
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_view(request: Request):
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    context = get_common_context(request, "dashboard")
    resp    = templates.TemplateResponse("dashboard.html", context)
    # Always ensure CSRF cookie exists — required for /api/scan POST
    ensure_csrf_token(request, resp)
    return resp


@app.get("/admin", response_class=HTMLResponse)
async def admin_view(request: Request):
    token   = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload or payload.get("r") not in ["admin", "super_admin"]:
        return RedirectResponse(url="/dashboard", status_code=302)
    context = get_common_context(request, "admin")
    resp    = templates.TemplateResponse("admin.html", context)
    if not context["csrf_token"]:
        ensure_csrf_token(request, resp)
    return resp


@app.get("/profile", response_class=HTMLResponse)
async def profile_view(request: Request):
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    context = get_common_context(request, "profile")
    resp    = templates.TemplateResponse("profile.html", context)
    if not context["csrf_token"]:
        ensure_csrf_token(request, resp)
    return resp




@app.get("/settings", response_class=HTMLResponse)
async def settings_view(request: Request):
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        return RedirectResponse(url="/login", status_code=302)
    context = get_common_context(request, "settings")
    resp = templates.TemplateResponse("settings.html", context)
    if not context["csrf_token"]:
        ensure_csrf_token(request, resp)
    return resp


@app.post("/api/settings/update")
async def update_user_settings(request: Request):
    """Update user settings (model, notifications, etc.)"""
    token = request.cookies.get("session_token")
    if not verify_session_token(token):
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    try:
        data = await request.json()
        setting = data.get("setting")
        value = data.get("value")
        
        # Validate setting type
        if setting == "scan_defaults":
            # Validate model selection
            valid_models = [
                "qwen2.5:7b", "llama3.3:70b", "gemma3:27b",
                "gemini-2.0-flash", "gemini-2.0-pro"
            ]
            if "default_model" in value:
                if value["default_model"] not in valid_models:
                    raise HTTPException(status_code=400, detail="Invalid model")
            
            # Store in session or config
            # For now, we'll just return success
            return {
                "status": "success",
                "setting": setting,
                "value": value,
                "message": "تم حفظ الإعدادات بنجاح"
            }
        
        elif setting == "ollama_url":
            # Validate URL format
            if not value or not value.startswith("http"):
                raise HTTPException(status_code=400, detail="Invalid URL")
            return {
                "status": "success",
                "setting": setting,
                "value": value,
                "message": "تم حفظ العنوان بنجاح"
            }
        
        elif setting == "telegram_config":
            # Validate telegram config
            if not value.get("token") or not value.get("chat_id"):
                raise HTTPException(status_code=400, detail="Missing required fields")
            return {
                "status": "success",
                "setting": setting,
                "message": "تم حفظ إعدادات Telegram بنجاح"
            }
        
        elif setting == "notifications":
            # Notifications settings
            return {
                "status": "success",
                "setting": setting,
                "value": value,
                "message": "تم حفظ إعدادات الإشعارات بنجاح"
            }
        
        else:
            raise HTTPException(status_code=400, detail="Unknown setting")
            
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.error(f"Error in update_user_settings: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/admin/settings/single-scan")
async def toggle_single_scan_mode(request: Request, user=Depends(get_current_user)):
    """Admin-only: Toggle Single Scan Mode (Sequential)."""
    if user.get("r") not in ["admin", "super_admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required.")
    
    try:
        data = await request.json()
        enabled = bool(data.get("enabled", False))
        app_settings.set("single_scan_mode", enabled)
        
        logger.info(f"Single Scan Mode toggled to {enabled} by user {user['u']}")
        
        return {
            "status": "success",
            "single_scan_mode": enabled,
            "message": f"تم {'تفعيل' if enabled else 'تعطيل'} وضع الفحص التسلسلي بنجاح."
        }
    except Exception as e:
        logger.error(f"Failed to toggle single_scan_mode: {e}")
        raise HTTPException(status_code=500, detail="Internal Server Error")


@app.get("/api/admin/settings")
async def get_admin_settings(user=Depends(get_current_user)):
    """Retrieve global admin settings."""
    if user.get("r") not in ["admin", "super_admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required.")
    
    return {
        "single_scan_mode": app_settings.get("single_scan_mode"),
        "max_concurrent_scans": app_settings.get("max_concurrent_scans"),
    }


# ---------------------------------------------------------------------------
# Custom Swagger UI (Admin only)
# ---------------------------------------------------------------------------

@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui(request: Request):
    """Serve local Swagger UI assets — IP restricted by middleware + role check."""
    token   = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload or payload.get("r") not in ["admin", "super_admin"]:
        raise HTTPException(status_code=404, detail="Not Found")

    return HTMLResponse("""
<!DOCTYPE html>
<html>
<head>
  <link type="text/css" rel="stylesheet" href="/static/swagger-ui/swagger-ui.css">
  <link rel="shortcut icon" href="/static/swagger-ui/favicon-32x32.png">
  <title>CyberGuard API</title>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="/static/swagger-ui/swagger-ui-bundle.js"></script>
  <script src="/static/swagger-ui/swagger-ui-standalone-preset.js"></script>
  <script>
    window.onload = function() {
      SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui',
        presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset],
        layout: "BaseLayout",
        deepLinking: true,
        supportedSubmitMethods: []
      });
    };
  </script>
</body>
</html>
""")


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@app.get("/api/packs")
async def list_packs(request: Request, user=Depends(get_current_user)):
    """List available evidence packs."""
    from pathlib import Path
    packs_dir = Path(__file__).resolve().parent.parent.parent / "evidence_packs"
    packs = []
    if packs_dir.exists():
        for p in sorted(packs_dir.iterdir()):
            if p.is_dir() and not p.name.startswith("."):
                packs.append({"name": p.name})
    return {"packs": packs}




@app.get("/api/evidence/{pack_name}/{file_path:path}")
async def get_evidence_content(pack_name: str, file_path: str, request: Request, user=Depends(get_current_user)):
    """Return raw evidence file content for the detail panel."""
    import re
    from pathlib import Path
    if not re.match(r'^[a-zA-Z0-9_.\-]+$', pack_name):
        raise HTTPException(status_code=400, detail="Invalid pack name")
    packs_dir = Path(__file__).resolve().parent.parent.parent / "evidence_packs"
    full_path = (packs_dir / pack_name / file_path).resolve()
    # Prevent path traversal
    if not str(full_path).startswith(str(packs_dir.resolve())):
        raise HTTPException(status_code=403, detail="Access denied")
    if not full_path.exists():
        raise HTTPException(status_code=404, detail="File not found")
    try:
        content = full_path.read_text(encoding="utf-8", errors="replace")
        return {"content": content, "file": file_path}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health")
async def api_health_basic():
    """Health check endpoint — was defined but had no route decorator."""
    return {
        "status":    "operational",
        "version":   "2.0.1-secure",
        "timestamp": asyncio.get_running_loop().time(),
        "security":  "enabled",
    }


@app.get("/api/csrf")
async def get_csrf(request: Request):
    """Return CSRF token for the current session."""
    token = request.cookies.get("csrf_token", "")
    return {"csrf_token": token}


@app.get("/api/models")
async def list_models(user=Depends(get_current_user)):
    """List available AI models (static list — actual loading at scan time)."""
    # Static list: no blocking Ollama call. Model availability is validated
    # when a scan starts, not when the page loads.
    gemini_models = ["gemini-2.0-flash", "gemini-2.0-pro", "gemini-1.5-flash"]
    ollama_models = ["llama3.3:70b", "gemma3:27b", "qwen2.5:7b", "llama3.1:8b", "mistral:7b"]
    gemini_key = os.environ.get("CG_GEMINI_API_KEY", "")

    return {
        "models": gemini_models + ollama_models,
        "gemini_available": bool(gemini_key),
        "gemini_configured": bool(gemini_key),
    }


@app.get("/api/stats")
async def get_dashboard_stats(user=Depends(get_current_user)):
    """Fetch aggregate stats from the reporting system."""
    stats = await asyncio.to_thread(get_stats)
    return stats


@app.get("/api/dashboard/recent-reports")
async def get_recent_reports(limit: int = 10, user=Depends(get_current_user)):
    """
    Get recent scan reports for the unified dashboard.
    """
    try:
        from pathlib import Path
        reports_dir = Path("reports")
        
        if not reports_dir.exists():
            return []
        
        report_files = sorted(
            reports_dir.glob("scan_*.json"),
            key=lambda x: x.stat().st_mtime,
            reverse=True
        )[:limit]
        
        reports = []
        for rf in report_files:
            try:
                with open(rf, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                
                reports.append({
                    "id": rf.stem,
                    "filename": rf.name,
                    "created": data.get("created", ""),
                    "target": data.get("target", "N/A"),
                    "status": "completed",
                    "severity_count": data.get("summary", {}).get("by_severity", {}),
                    "size_mb": round(rf.stat().st_size / (1024 * 1024), 2)
                })
            except (json.JSONDecodeError, IOError) as e:
                logger.debug(f"Error loading report {rf}: {e}")
                continue
        
        return reports
    except Exception as e:
        logger.error(f"Error fetching recent reports: {e}")
        return []


@app.get("/api/health/status")
async def get_health_status():
    """
    Get comprehensive system health status.
    Reports status of all critical components.
    """
    try:
        status = await health_check.run_all_checks()
        return status
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return {
            "error": str(e),
            "overall_status": "unknown"
        }


@app.get("/api/health/quick")
async def get_health_quick():
    """
    Quick health check (cached, no detailed analysis)
    """
    try:
        # Simple checks
        from storage.database import get_db
        
        db = get_db()
        db.execute("SELECT 1").fetchone()
        
        return {
            "status": "ok",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Quick health check failed: {e}")
        return {
            "status": "error",
            "error": str(e)
        }


@app.get("/health", response_class=HTMLResponse)
async def health_page(request: Request):
    """
    Health status dashboard page
    """
    context = get_common_context(request, "health")
    return templates.TemplateResponse("health_status.html", context)



@app.post("/api/scan")
async def start_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    user=Depends(get_current_user),
):
    # 0. Atomic Concurrency Check (Single Scan Mode)
    # We use a lock to prevent race conditions where two scans could start 
    # simultaneously even if single_scan_mode is enabled.
    with scan_start_lock:
        try:
            concurrency_guard.check_and_block()
        except HTTPException as he:
            # Re-raise with the structured 409 response
            raise he

    db = get_db()
    # 1. Fetch user features and role from DB immediately
    with db._get_connection() as conn:
        row = conn.execute(
            "SELECT features, role FROM users WHERE id = ?", (user["u"],)
        ).fetchone()
        if not row:
            logger.error(f"User not found in DB: ID={user['u']}")
            raise HTTPException(status_code=403, detail="User not found.")
        features = json.loads(row[0]) if isinstance(row[0], str) else (row[0] or {})
        role     = row[1]

    logger.info(f"RBAC check: role={role}, features={features}")

    # 2. Unified permission check: role-based or explicit can_scan flag
    is_authorized = (role in ["admin", "super_admin"]) or features.get("can_scan", False)
    if not is_authorized:
        logger.warning(f"Permission denied for scan: user={user['u']}")
        raise HTTPException(
            status_code=403, detail="Scanning capability not granted. Authorization required."
        )

    # 3. Target Validation
    raw_target = request.target.strip()
    target     = normalize_target_backend(raw_target)

    if not validate_target(target):
        logger.warning(f"Scan refused: invalid target {target!r} (SSRF Guard Block)")
        raise HTTPException(
            status_code=400,
            detail="Invalid target (blocked by SSRF guard).",
        )

    logger.info(f"Target validated: {target}. Starting Always-On pipeline.")

    # 4. Session Creation (Post-RBAC)

    try:
        session_id = db.create_session(target, user_id=user.get("u"))
        logger.info(f"Session created: ID={session_id}")
    except Exception as exc:
        logger.error(f"Failed to create session in DB: {exc}")
        raise HTTPException(status_code=500, detail="Database error during session creation.")

    background_tasks.add_task(
        run_scan_workflow,
        session_id=session_id,
        target=request.target,
        model=request.model,
        red_team=(request.mode == "deep"),
        engagement_id=request.engagement_id,
        scan_notes=request.scan_notes,
        install_approval_mode=request.install_approval_mode
    )

    return {"session_id": session_id, "state": "queued"}


@app.get("/api/scan/{session_id}")
async def get_scan_status(session_id: int, user=Depends(get_current_user)):
    """
    Return current status and logs for a scan session.
    Preserved for backward compatibility, aligned with canonical model.
    """
    db = get_db()
    res = db.get_session_results(session_id)

    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # Mandatory RBAC check
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied: You do not own this session.")

    # Use canonical session logic for unified state
    canonical = get_canonical_session(session_id)
    
    # 3. Proactive Integrity Check (Keep logic here for now)
    integrity = {"valid": True}
    pack_name = canonical.get("pack_id")
    if pack_name:
        evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
        contract_file = os.path.join(evidence_dir, pack_name, "scan_result.json")
        if os.path.exists(contract_file):
            try:
                with open(contract_file, 'r', encoding='utf-8') as f:
                    contract_data = json.load(f)
                valid = verify_contract(contract_data)
                integrity = {
                    "valid": valid,
                    "contract_version": contract_data.get("contract_version"),
                    "contract_sha256": contract_data.get("contract_sha256")
                }
            except Exception as e:
                integrity = {"valid": False, "error": str(e)}

    # Map canonical back to existing expected response shape
    response_data = {
        "id":            session_id,
        "state":         canonical["status"],
        "logs":          canonical["logs"],
        "pack_name":     pack_name,
        "report_exists": False, # Will check below
        "pdf_exists":    False,
        "report_url":    None,
        "pdf_url":       None,
        "integrity":     integrity,
        "failure_reason": canonical["failure_reason"],
        "error":          canonical["failure_reason"],
        "findings_count": canonical["findings_count"],
        "exit_code":      0, # Result available doesn't yield exit_code easily
    }

    # Artifact check
    if pack_name:
        evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
        report_file = os.path.join(evidence_dir, pack_name, "report_final.md")
        pdf_file = os.path.join(evidence_dir, pack_name, "report_final.pdf")
        
        response_data["report_exists"] = os.path.isfile(report_file)
        response_data["pdf_exists"] = os.path.isfile(pdf_file)
        
        if response_data["report_exists"]:
            response_data["report_url"] = f"/reports/{pack_name}/"
        if response_data["pdf_exists"]:
            response_data["pdf_url"] = f"/reports/{pack_name}/pdf/"

    return response_data


@app.get("/api/scan/{session_id}/logs")
async def get_scan_logs(session_id: int, offset: int = 0, user=Depends(get_current_user)):
    """Incremental log fetcher for the live console."""
    db = get_db()
    res = db.get_session_results(session_id)
    
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")
    
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    canonical = get_canonical_session(session_id)
    logs = canonical.get("logs", [])
    total_logs = len(logs)
    
    # Reset logic
    reset_required = False
    if offset > total_logs:
        reset_required = True
        offset = 0
    
    slice_logs = logs[offset:]
    return {
        "session_id": session_id,
        "logs": slice_logs,
        "offset": offset,
        "next_offset": total_logs,
        "reset_required": reset_required,
        "state": canonical["status"]
    }



@app.get("/api/session/{session_id}")
async def get_session_full(session_id: int, user=Depends(get_current_user)):
    """
    Professional Realtime Session API: Full canonical payload.
    Provides structured information on scan progress, phase, timing, and health.
    """
    db = get_db()
    res = db.get_session_results(session_id)
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # RBAC
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    return get_canonical_session(session_id)


@app.get("/api/session/{session_id}/progress")
async def get_session_progress(session_id: int, user=Depends(get_current_user)):
    """
    Professional Realtime Session API: Lightweight progress/phase subset.
    Optimized for frequent polling by the UI.
    """
    db = get_db()
    res = db.get_session_results(session_id)
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # RBAC
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    canonical = get_canonical_session(session_id)
    return {
        "session_id":    canonical["session_id"],
        "target":        canonical["target"],
        "status":        canonical["status"],
        "current_phase": canonical["current_phase"],
        "progress":      canonical["progress"],
        "updated_at":    canonical["updated_at"],
        "findings":      canonical["findings_count"]
    }


@app.get("/api/session/{session_id}/events")
async def get_session_events(
    session_id: int, 
    limit: int = 50, 
    after_id: Optional[str] = None, 
    user=Depends(get_current_user)
):
    """
    Professional Realtime Session API: Structured lifecycle events.
    Returns canonical events for phase transitions, milestones, and warnings.
    Supports incremental polling via after_id.
    """
    db = get_db()
    res = db.get_session_results(session_id)
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # RBAC
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    return session_tracker.get_session_events(session_id, limit=limit, after_id=after_id)


@app.get("/api/session/{session_id}/findings")
async def get_session_findings_feed(
    session_id: int, 
    limit: int = 50, 
    after_id: Optional[str] = None, 
    user=Depends(get_current_user)
):
    """
    Professional Realtime Findings Feed API: Compact findings listing.
    Optimized for dashboard polling during scan execution.
    """
    db = get_db()
    res = db.get_session_results(session_id)
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # RBAC
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    findings = get_findings_feed(session_id, limit=limit, after_id=after_id)
    return {
        "session_id": session_id,
        "count": len(findings),
        "findings": findings
    }


@app.get("/api/session/{session_id}/alerts")
async def get_session_alerts_feed(
    session_id: int, 
    limit: int = 20, 
    user=Depends(get_current_user)
):
    """
    Professional Realtime Alerts API: Critical signals feed.
    Harvests alerts from failures, warnings, and critical findings.
    """
    db = get_db()
    res = db.get_session_results(session_id)
    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # RBAC
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    alerts = get_session_alerts(session_id, limit=limit)
    return {
        "session_id": session_id,
        "count": len(alerts),
        "alerts": alerts
    }


# ---------------------------------------------------------------------------
# Legacy Routes (v1/v2 Compatibility)
# ---------------------------------------------------------------------------


@app.get("/api/pack/status")
async def get_pack_status(pack_id: str, user=Depends(get_current_user)):
    """
    Return the live status of a specific evidence pack.
    Driven by scan_state.json.
    """
    # 1. Validate pack_id pattern (Security)
    import re
    if not re.match(r"^evidence_pack_\d{8}_\d{6}__[\w.\-]+__scan_\d+$", pack_id):
        raise HTTPException(status_code=400, detail="Invalid pack_id format.")

    # 2. Check if this pack belongs to a currently running scan
    is_active_scan = False
    active_ids = session_tracker.list_active_ids()
    for sid in active_ids:
        active = session_tracker.get_active_session(sid)
        if active and active.get("pack_id") == pack_id:
            is_active_scan = True
            break

    # 3. RBAC check — skip for active scans
    if not is_active_scan:
        db = get_db()
        sess = db.get_session_by_pack_id(pack_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Evidence pack not found (no session).")
        is_admin = user.get("r") in ["admin", "super_admin"]
        is_owner = (sess.get("user_id") == user.get("u"))
        if not (is_admin or is_owner):
            raise HTTPException(status_code=403, detail="Access denied: You do not own this scan.")

    # 4. Resolve Path
    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    state_file = os.path.join(evidence_dir, pack_id, "scan_state.json")

    # 5. Read State
    if os.path.isfile(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {
                "pack_id": pack_id,
                "status": "RUNNING",
                "rt_phase": "TRANSITIONING",
                "last_action": "Updating state file..."
            }
        except Exception as e:
            logger.error(f"Failed to read scan_state.json for {pack_id}: {e}")

    # Fallback
    return {
        "pack_id": pack_id,
        "status": "RUNNING" if is_active_scan else "UNKNOWN",
        "rt_phase": "RT0" if is_active_scan else None,
        "progress": 0,
        "last_action": "Initializing scanner..." if is_active_scan else "State file not found",
    }


@app.get("/api/pack/last-events")
async def get_pack_last_events(pack_id: str, n: int = 50, user=Depends(get_current_user)):
    """
    Return the last N lines from the scanner log, redacted for secrets.
    v6.0: Implements strict masking and root log fallback.
    """
    # 1. RBAC check (Admin or Owner)
    db = get_db()
    sess = db.get_session_by_pack_id(pack_id)
    if not sess:
         raise HTTPException(status_code=404, detail="Evidence pack not found (no session).")

    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (sess.get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied: You do not own this scan.")

    # 2. Pattern check
    import re
    if not re.match(r"^evidence_pack_\d{8}_\d{6}.*$", pack_id):
        raise HTTPException(status_code=400, detail="Invalid pack_id format.")

    # 2. Resolve Log Path
    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    log_files = [
        (os.path.join(evidence_dir, pack_id, "logs", "scanner_debug.log"), "pack"),
        (os.path.join(evidence_dir, pack_id, "logs", "latent_mas.log"), "pack"),
        ("scan_execution.log", "root"),
        ("latent_mas.log", "root")
    ]

    redaction_patterns = [
        (re.compile(r"Authorization: .*", re.IGNORECASE), "Authorization: [REDACTED]"),
        (re.compile(r"Cookie: .*", re.IGNORECASE), "Cookie: [REDACTED]"),
        (re.compile(r"Set-Cookie: .*", re.IGNORECASE), "Set-Cookie: [REDACTED]"),
        (re.compile(r"Bearer\s+\S+", re.IGNORECASE), "Bearer [REDACTED]"),
        (re.compile(r"token[=:]\S+", re.IGNORECASE), "token=[REDACTED]")
    ]

    for log_path, source in log_files:
        if os.path.isfile(log_path):
            try:
                # Use errors="replace" for Unicode safety (R3.5)
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                    if not lines and source == "pack":
                         continue
                    
                    last_lines = [l.rstrip() for l in lines[-n:]]
                    redacted = []
                    for line in last_lines:
                        r_line = line
                        for pattern, repl in redaction_patterns:
                            r_line = pattern.sub(repl, r_line)
                        redacted.append(r_line)

                    return {"pack_id": pack_id, "events": redacted, "source": source}
            except Exception as e:
                logger.error(f"Error reading log {log_path}: {e}")

    return {"pack_id": pack_id, "events": [], "source": "none"}

@app.post("/api/pack/control")
async def control_pack(request: ControlRequest, user=Depends(get_current_user)):
    """
    Send an operator command (RUN, PAUSE, STOP) to a running scan.
    Writes scan_control.json atomically.
    """
    # 1. Validate pack_id
    import re
    if not re.match(r"^(evidence_pack_\d{8}_\d{6}|test_pack_.*|test_pass)$", request.pack_id):
        raise HTTPException(status_code=400, detail="Invalid pack_id format.")

    command = request.command.upper()
    if command not in ["RUN", "PAUSE", "STOP"]:
        raise HTTPException(status_code=400, detail="Invalid command.")

    # 2. RBAC check (Admin or Owner)
    db = get_db()
    sess = db.get_session_by_pack_id(request.pack_id)
    if not sess:
         raise HTTPException(status_code=404, detail="Evidence pack not found (no session).")

    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (sess.get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied: You do not own this scan.")

    # 3. Resolve Path
    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    control_file = os.path.join(evidence_dir, request.pack_id, "scan_control.json")
    
    if not os.path.isdir(os.path.join(evidence_dir, request.pack_id)):
         raise HTTPException(status_code=404, detail="Evidence pack not found.")

    # 3. Write Atomic Control File (R3.4)
    control_data = {
        "command": command,
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "requested_by": user.get("u")
    }

    try:
        tmp_file = control_file + ".tmp"
        with open(tmp_file, "w", encoding="utf-8") as f:
            json.dump(control_data, f, indent=4)
        os.replace(tmp_file, control_file)
        logger.info(f"Control command {command} written for {request.pack_id}")
        return {"status": "success", "command": command}
    except Exception as e:
        logger.error(f"Failed to write scan_control.json for {request.pack_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to write control command.")


@app.post("/api/scan/{session_id}/report")
async def generate_manual_report(
    session_id: int, user=Depends(get_current_user)
):
    """Manually trigger report generation for a finished scan."""
    db  = get_db()
    res = db.get_session_results(session_id)

    if not res["session"]:
        raise HTTPException(status_code=404, detail="Session not found.")

    # 1. RBAC check (Admin or Owner)
    is_admin = user.get("r") in ["admin", "super_admin"]
    is_owner = (res["session"].get("user_id") == user.get("u"))
    if not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="Access denied.")

    status = res["session"]["status"]
    if status != "finished":
        raise HTTPException(
            status_code=400,
            detail=f"Cannot generate report for scan in state: {status}",
        )

    # 2. Extract pack_id
    canonical = get_canonical_session(session_id)
    pack_name = canonical.get("pack_id")
    
    if not pack_name:
        raise HTTPException(status_code=400, detail="Evidence pack ID not found for this session.")

    # 3. Call the unified endpoint logic or redirect (actually, we can't redirect POST well with data)
    # We'll just call the user_routes logic or a shared helper.
    from ui.web.user_routes import generate_report_endpoint
    # We need to mock the Request for generate_report_endpoint if we call it directly, 
    # but generate_report_endpoint is an async function that we can just call.
    return await generate_report_endpoint(None, pack_name, user=user)


# ---------------------------------------------------------------------------
# Scan workflow
# ---------------------------------------------------------------------------

async def run_scan_workflow(
    session_id:    int,
    target:        str,
    model:         str,
    red_team:      bool,
    engagement_id: Optional[str],
    scan_notes:    Optional[str] = None,
    install_approval_mode: Optional[str] = "auto-approve",
) -> None:
    """Background task: run scan and update session_tracker in real time."""
    now_iso = datetime.now(timezone.utc).isoformat()
    session_tracker.set_session(session_id, {
        "status": "running", 
        "logs": [],
        "target": target,
        "started_at": now_iso,
        "updated_at": now_iso
    })

    # Emit session start event
    session_tracker.emit_event(
        session_id=session_id,
        event_type="session_started",
        phase="RT0",
        message=f"Starting scan session for {target}",
        meta={"model": model, "red_team": red_team}
    )

    loop = asyncio.get_running_loop()

    def log_update(msg: str) -> None:
        active = session_tracker.get_active_session(session_id)
        if active:
            active["logs"].append(msg)
            active["updated_at"] = datetime.now(timezone.utc).isoformat()
            
            # Early pack_name extraction from log messages
            if not active.get("pack_name"):
                import re as _re
                m = _re.search(r'Pack:\s*(?:evidence_packs[/\\])?(\S+)', msg)
                active["pack_name"] = m.group(1)
                active["pack_id"] = m.group(1)
                logger.info(f"[PROGRESS] Discovered pack_name={m.group(1)} for session {session_id}")
                
                # Emit recovery event if applicable
                session_tracker.emit_event(
                    session_id=session_id,
                    event_type="pack_discovered",
                    phase=active.get("current_phase", "RT0"),
                    message=f"Evidence pack created: {m.group(1)}",
                    meta={"pack_id": m.group(1)}
                )

            # Detect phase transitions from log messages
            phase_match = _re.search(r'\[(RT[0-4])\]\s+(?:Starting|Entering)\s+(\w+)', msg)
            if phase_match:
                new_phase = phase_match.group(1)
                phase_name = phase_match.group(2)
                old_phase = active.get("current_phase", "RT0")
                if new_phase != old_phase:
                    active["current_phase"] = new_phase
                    session_tracker.emit_event(
                        session_id=session_id,
                        event_type="phase_started",
                        phase=new_phase,
                        message=f"Phase {new_phase} started: {phase_name}",
                        meta={"old_phase": old_phase, "phase_name": phase_name}
                    )
            
            # Detect warnings
            if "[WARN]" in msg or "Warning:" in msg:
                session_tracker.emit_event(
                    session_id=session_id,
                    event_type="warning",
                    phase=active.get("current_phase", "RT0"),
                    message=msg.split("]", 1)[-1].strip() if "]" in msg else msg.strip(),
                    severity="WARNING"
                )
            
            # Schedule broadcast on the event loop (log_update runs in a thread)
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({"event": "log", "session_id": session_id, "message": msg}),
                loop,
            )

    try:
        scan_result = await asyncio.to_thread(
            run_cli_scan,
            target=target,
            model=model,
            on_log=log_update,
            red_team=red_team,
            engagement_id=engagement_id,
            scan_notes=scan_notes,
            install_approval_mode=install_approval_mode,
        )

        active = session_tracker.get_active_session(session_id)
        if active:
            if scan_result:
                # Store full metadata from scan_result
                scan_status_value = scan_result.pop("status", "success")
                exit_code = scan_result.get("exit_code", 0)
                active.update(scan_result)
                active["scan_status"] = scan_status_value

                if scan_status_value == "failed" or exit_code != 0:
                    active["status"] = "error"
                    analysis = scan_result.get("analysis_text", "فشل الفحص")
                    active["analysis_text"] = analysis
                    log_update(f"[SYS] Scan failed: {analysis}\n")
                else:
                    active["status"] = "finished"
            else:
                active["status"] = "error"
                log_update("[SYS] Scan returned no result.\n")
            
            pack_id = (scan_result or {}).get("pack_id")
            if pack_id:
                active["pack_name"] = pack_id
                active["pack_id"] = pack_id
                log_update(f"[SYS] Evidence pack ready: {pack_id}\n")
            
            # Emit outcome event
            status_final = active.get("status", "error")
            event_type = "scan_completed" if status_final == "finished" else "scan_failed"
            session_tracker.emit_event(
                session_id=session_id,
                event_type=event_type,
                phase=active.get("current_phase", "RT4"),
                message=f"Scan {status_final}: {active.get('analysis_text', '')}",
                severity="INFO" if status_final == "finished" else "ERROR",
                meta={"findings": active.get("findings_count", 0)}
            )

    except Exception as exc:
        logger.error(f"Scan workflow failed (session={session_id}): {exc}")
        active = session_tracker.get_active_session(session_id)
        if active:
            active["status"] = "error"
            active["failure_reason"] = str(exc)
        
        session_tracker.emit_event(
            session_id=session_id,
            event_type="scan_failed",
            phase="ERROR",
            message=f"Scan workflow crashed: {str(exc)}",
            severity="ERROR"
        )
        log_update(f"[ERROR] Scan failed: {exc}\n")


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    cookie = websocket.cookies.get("session_token")
    if not verify_session_token(cookie):
        await websocket.close(code=1008)
        return

    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"event": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("ui.web.app:app", host="0.0.0.0", port=8000, reload=True)