"""
User Profile Routes for CyberGuard-AI.
Self-service profile management (Name, Password, Theme) and Report browsing.

CHANGELOG v2:
- Fixed: get_my_profile() used inline lambda row_factory — inconsistent.
         Now uses sqlite3.Row via get_user_by_username() only.
- Fixed: view_report() and download_report_pdf() had path traversal vulnerability.
         pack_name from URL was joined to evidence_dir with no validation.
         Now uses _safe_pack_path() which rejects '..' and path separators.
- Fixed: search_reports() read all files with no result limit — DoS risk.
         Now caps results at MAX_SEARCH_RESULTS (50).
- Added: _safe_pack_path() — resolves and validates pack paths against traversal.
- Added: MAX_SEARCH_RESULTS = 50 constant.
- Changed: JSON field decoding unified via _decode_json_field() helper.
"""

import json
import logging
import os
import re as _re
from datetime import datetime
from io import BytesIO
from typing import Any, Optional

import markdown as md_lib
from fastapi import APIRouter, APIRouter as _AR, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from core.auth import hash_password, verify_password, verify_session_token
from storage.database import get_db
# from ui.reporting_bridge import sync_user_to_reporting (Neutralized)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/user", tags=["user"])

_templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(__file__), "templates")
)

_EVIDENCE_DIR_KEY     = "CG_EVIDENCE_DIR"
_EVIDENCE_DIR_DEFAULT = "./evidence_packs"
MAX_SEARCH_RESULTS    = 50


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class UpdateProfileRequest(BaseModel):
    full_name: str

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

class UpdateThemeRequest(BaseModel):
    theme: str


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------

def login_required(request: Request):
    token   = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return payload


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_evidence_dir() -> str:
    return os.getenv(_EVIDENCE_DIR_KEY, _EVIDENCE_DIR_DEFAULT)


def _safe_pack_path(pack_name: str) -> str:
    """
    Resolve and validate an evidence pack path to prevent directory traversal.

    Rejects pack_name containing '..' or path separators before os.path.join.
    Then confirms the resolved candidate stays strictly inside evidence_dir.

    Returns the resolved absolute directory path.
    Raises HTTPException(400) on invalid input, HTTPException(404) if missing.
    """
    if not pack_name or ".." in pack_name or "/" in pack_name or "\\" in pack_name:
        raise HTTPException(status_code=400, detail="Invalid pack name.")

    evidence_dir = os.path.realpath(_get_evidence_dir())
    candidate    = os.path.realpath(os.path.join(evidence_dir, pack_name))

    if not candidate.startswith(evidence_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid pack name.")

    if not os.path.isdir(candidate):
        raise HTTPException(status_code=404, detail="Evidence pack not found.")

    return candidate


def _decode_json_field(value: Any, default: Any) -> Any:
    """Safely decode a JSON string field; return default on any failure."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return default
    return value if value is not None else default


def _strip_md_symbols(text: str) -> str:
    """Remove Markdown formatting symbols for plain-text PDF output."""
    text = _re.sub(r'^#{1,6}\s+', '', text, flags=_re.MULTILINE)
    text = _re.sub(r'\*\*(.+?)\*\*', r'\1', text)
    text = _re.sub(r'\*(.+?)\*', r'\1', text)
    text = _re.sub(r'`(.+?)`', r'\1', text)
    text = _re.sub(r'^\s*[-*]\s+', '  • ', text, flags=_re.MULTILINE)
    text = _re.sub(r'^\|.*\|$', '', text, flags=_re.MULTILINE)
    text = _re.sub(r'^[\-\|]+$', '', text, flags=_re.MULTILINE)
    text = _re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()


def _extract_target_from_md(md_text: str) -> str:
    """Extract target name from the first Markdown heading line."""
    match = _re.search(r'^#.*?:\s*(.+)$', md_text, _re.MULTILINE)
    return match.group(1).strip() if match else "Unknown"


# ---------------------------------------------------------------------------
# Profile endpoints
# ---------------------------------------------------------------------------

@router.get("/me")
async def get_my_profile(req: Request, user=Depends(login_required)):
    """Return profile data for the authenticated user."""
    db     = get_db()
    u_data = db.get_user_by_username(user.get("u_name", ""))

    if not u_data:
        raise HTTPException(status_code=404, detail="User not found.")

    return {
        "id":          u_data["id"],
        "username":    u_data["username"],
        "full_name":   u_data.get("full_name"),
        "role":        u_data["role"],
        "theme":       u_data.get("theme", "dark"),
        "permissions": _decode_json_field(u_data.get("permissions"), []),
        "features":    _decode_json_field(u_data.get("features"), {}),
    }


@router.post("/me/profile")
async def update_my_profile(
    update: UpdateProfileRequest,
    req: Request,
    user=Depends(login_required),
):
    """Update full_name. Username changes are not permitted here (admin only)."""
    db      = get_db()
    user_id = user["u"]

    db.update_user(user_id, full_name=update.full_name)
    db.log_audit_event(
        "PROFILE_UPDATED", req.client.host,
        user_id=user_id, role=user["r"],
        details={"updates": ["full_name"]},
    )
    return {"status": "updated", "full_name": update.full_name}


@router.post("/me/theme")
async def update_my_theme(
    theme_data: UpdateThemeRequest,
    req: Request,
    user=Depends(login_required),
):
    """Update the UI theme preference for the authenticated user."""
    db = get_db()
    db.update_user(user["u"], theme=theme_data.theme)
    return {"status": "updated", "theme": theme_data.theme}


@router.post("/change-password")
async def change_my_password(
    pwd_data: ChangePasswordRequest,
    req: Request,
    user=Depends(login_required),
):
    """Change password after verifying the current one. Minimum 12 characters."""
    db     = get_db()
    u_data = db.get_user_by_username(user.get("u_name", ""))

    if not u_data:
        raise HTTPException(status_code=404, detail="User not found.")

    if not verify_password(pwd_data.current_password, u_data["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password incorrect.")

    if len(pwd_data.new_password) < 12:
        raise HTTPException(
            status_code=400,
            detail="New password must be at least 12 characters.",
        )

    new_hash = hash_password(pwd_data.new_password)
    db.update_user(user["u"], password_hash=new_hash)
    db.log_audit_event(
        "PASSWORD_CHANGED", req.client.host,
        user_id=user["u"], role=user["r"],
        details={"action": "self_change"},
    )
    return {"status": "success", "message": "Password changed successfully."}


# ---------------------------------------------------------------------------
# Reports router (no /user prefix — mounted at app level)
# ---------------------------------------------------------------------------

@router.get("/reports", include_in_schema=False)
async def reports_redirect():
    return RedirectResponse(url="/reports/", status_code=302)


reports_router = _AR(tags=["reports"])


# 1. List reports
@reports_router.get("/reports/", response_class=HTMLResponse)
async def list_reports(request: Request, user=Depends(login_required)):
    """List all evidence packs that contain a report_final.md, newest first."""
    evidence_dir = _get_evidence_dir()
    reports      = []

    if os.path.isdir(evidence_dir):
        packs = []
        for name in os.listdir(evidence_dir):
            pack_path   = os.path.join(evidence_dir, name)
            report_file = os.path.join(pack_path, "report_final.md")
            if os.path.isdir(pack_path) and os.path.isfile(report_file):
                packs.append((name, os.path.getmtime(report_file)))

        packs.sort(key=lambda x: x[1], reverse=True)

        for pack_name, mtime in packs:
            report_file = os.path.join(evidence_dir, pack_name, "report_final.md")
            try:
                with open(report_file, "r", encoding="utf-8") as f:
                    first_lines = f.read(500)
                target_name = _extract_target_from_md(first_lines)
            except Exception:
                target_name = pack_name

            reports.append({
                "pack_name": pack_name,
                "target":    target_name,
                "created":   datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"),
                "url":       f"/reports/{pack_name}/",
                "pdf_url":   f"/reports/{pack_name}/pdf/",
            })

    return _templates.TemplateResponse("reports_list.html", {
        "request":       request,
        "active_page":   "reports",
        "csrf_token":    request.cookies.get("csrf_token") or "",
        "reporting_url": "/reports/",
        "reports":       reports,
    })


# 2. View report detail
@reports_router.get("/reports/{pack_name}/", response_class=HTMLResponse)
async def view_report(
    request: Request, pack_name: str, user=Depends(login_required)
):
    """Render report_final.md as HTML. Validates pack_name against traversal."""
    pack_path   = _safe_pack_path(pack_name)   # raises 400/404 on bad input
    report_file = os.path.join(pack_path, "report_final.md")

    if not os.path.isfile(report_file):
        raise HTTPException(status_code=404, detail="Report not found.")

    with open(report_file, "r", encoding="utf-8") as f:
        raw_md = f.read()

    html_content = md_lib.markdown(raw_md, extensions=["tables", "fenced_code"])

    return _templates.TemplateResponse("report_detail.html", {
        "request":       request,
        "active_page":   "reports",
        "csrf_token":    request.cookies.get("csrf_token") or "",
        "reporting_url": "/reports/",
        "pack_name":     pack_name,
        "report_html":   html_content,
    })


@reports_router.get("/reports/{pack_name}/pdf/")
async def download_report_pdf(pack_name: str, user=Depends(login_required)):
    """Generate or serve professional PDF report. Validates pack_name."""
    from fastapi.responses import FileResponse
    try:
        from ui.reporting.report_builder import ReportBuilder
        from ui.reporting.pdf_template import ProfessionalReportPDF

        pack_path = _safe_pack_path(pack_name) 
        pdf_path = os.path.join(pack_path, f"security_report_{pack_name}.pdf")

        # If it doesn't exist, build it on the fly
        if not os.path.isfile(pdf_path):
            logger.info("On-the-fly PDF generation requested for %s", pack_name)
            builder = ReportBuilder(pack_path)
            contract = builder.build()
            
            if not contract or not contract.findings:
                raise HTTPException(status_code=422, detail="No findings available to generate report.")
                
            pdf = ProfessionalReportPDF(contract)
            pdf.create_report(pdf_path)

        safe_filename = f"security_report_{pack_name}.pdf"
        
        logger.info("PDF_DOWNLOAD_FILENAME: %s", safe_filename)
        headers = {
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store"
        }
        logger.info("PDF_DOWNLOAD_HEADERS_READY for %s", pack_name)

        return FileResponse(
            path=pdf_path,
            media_type="application/pdf",
            headers=headers
        )
    except HTTPException:
        raise
    except Exception as exc:
        import traceback
        logger.error(f"PDF download/generation failed for {pack_name}: {exc}\n{traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"PDF generation error: {str(exc)}")


# 4. Search reports
@reports_router.get("/reports/search/", response_class=HTMLResponse)
async def search_reports(
    request: Request, q: str = "", user=Depends(login_required)
):
    """
    Search within report_final.md contents.
    Results capped at MAX_SEARCH_RESULTS to prevent DoS on large evidence dirs.
    """
    evidence_dir = _get_evidence_dir()
    results      = []

    if q and os.path.isdir(evidence_dir):
        query_lower = q.lower()
        for name in sorted(os.listdir(evidence_dir), reverse=True):
            if len(results) >= MAX_SEARCH_RESULTS:
                break
            pack_path   = os.path.join(evidence_dir, name)
            report_file = os.path.join(pack_path, "report_final.md")
            if not (os.path.isdir(pack_path) and os.path.isfile(report_file)):
                continue
            try:
                with open(report_file, "r", encoding="utf-8") as f:
                    content = f.read()
                if query_lower not in content.lower():
                    continue
                target_name = _extract_target_from_md(content[:500])
                mtime       = os.path.getmtime(report_file)
                results.append({
                    "pack_name": name,
                    "target":    target_name,
                    "created":   datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"),
                    "url":       f"/reports/{name}/",
                    "pdf_url":   f"/reports/{name}/pdf/",
                })
            except Exception:
                continue

    return _templates.TemplateResponse("reports_list.html", {
        "request":       request,
        "active_page":   "reports",
        "csrf_token":    request.cookies.get("csrf_token") or "",
        "reporting_url": "/reports/",
        "reports":       results,
        "query":         q,
    })


# 5. Generate report
@reports_router.post("/api/report/generate/{pack_name}")
async def generate_report_endpoint(
    request: Request, pack_name: str, user=Depends(login_required)
):
    """Trigger professional report generation using SSoT Builder."""
    from ui.reporting.report_builder import ReportBuilder
    from ui.reporting.pdf_template import ProfessionalReportPDF
    from core.report_generator import save_report_md

    # Strict Pack Name Validation
    if not _re.match(r"^evidence_pack_\d{8}_\d{6}(__.+__scan_\d+)?$", pack_name):
        logger.warning("Generation blocked: Invalid pack name format: %s", pack_name)
        raise HTTPException(status_code=400, detail="Invalid pack name format.")

    logger.info("Generating PDF report for %s", pack_name)

    try:
        pack_path = _safe_pack_path(pack_name)
        
        # 1. Build and Validate Contract (SSoT)
        builder = ReportBuilder(pack_path)
        contract = builder.build()
        
        if not contract or not isinstance(contract.findings, list) or len(contract.findings) == 0:
            logger.warning("Generation aborted for %s: Findings list is empty.", pack_name)
            raise HTTPException(status_code=422, detail="Report generation requires at least one validated finding.")
        
        # 2. Generate PDF
        pdf_path = os.path.join(pack_path, f"security_report_{pack_name}.pdf")
        pdf = ProfessionalReportPDF(contract)
        pdf.create_report(pdf_path)

        # 3. Generate legacy markdown for dashboard compatibility
        legacy_data = {
            "executive_summary": contract.metadata.executive_summary,
            "risk_level": contract.metadata.risk_level,
            "risk_score": contract.metadata.risk_score,
            "ip_address": "N/A",
            "os_guess": "N/A",
            "web_server": "N/A",
            "ports": [], # Legacy placeholder
            "vulnerabilities": [f.dict() for f in contract.findings]
        }
        md_file = save_report_md(legacy_data, contract.metadata.target, pack_path)

        # Update DB if session exists
        db = get_db()
        sess = db.get_session_by_pack_id(pack_name)
        if sess:
            db.update_session(sess["id"], report_path=md_file)

        return {
            "success":    True,
            "pdf_url":    f"/reports/{pack_name}/pdf/",
            "report_url": f"/reports/{pack_name}/",
            "findings":   len(contract.findings)
        }
    except HTTPException:
        raise
    except Exception as exc:
        import traceback
        logger.error(f"Report generation error for {pack_name}: {exc}\n{traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=f"Report generation failed: {str(exc)}")


# 6. Skip report
@reports_router.post("/api/report/skip/{pack_name}")
async def skip_report_endpoint(
    request: Request, pack_name: str, user=Depends(login_required)
):
    """Record that the user chose to skip report generation."""
    pack_path = _safe_pack_path(pack_name)   # raises 400/404 on bad input
    skip_file = os.path.join(pack_path, ".report_skipped")
    try:
        with open(skip_file, "w") as f:
            f.write(datetime.now().isoformat())
    except Exception as exc:
        logger.warning(f"Could not write skip file: {exc}")

    return {"success": True, "skipped": True}