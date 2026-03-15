"""
Dashboard & Report API Routes for CyberGuard-AI Web UI (FastAPI)
Provides endpoints for dashboard data, report viewing, and analysis
"""

import json
import logging
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Query, HTTPException, Request, Depends
from ui.pipeline_bridge import (
    session_tracker,
    list_active_summaries,
    list_recent_summaries
)

logger = logging.getLogger(__name__)

dashboard_bp = APIRouter(prefix="/dashboard", tags=["dashboard"])
reports_bp = APIRouter(prefix="/reports", tags=["reports"])


async def get_current_user(request: Request):
    """Dependency to ensure user is authenticated."""
    from core.auth import verify_session_token
    token = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return payload


class DashboardService:
    """Service to aggregate and serve dashboard metrics."""
    
    REPORTS_DIR = Path("reports")
    
    @staticmethod
    def get_recent_reports(limit: int = 10) -> List[Dict[str, Any]]:
        """Get recent scan reports with metadata."""
        reports = []
        if not DashboardService.REPORTS_DIR.exists():
            logger.debug(f"Reports directory not found: {DashboardService.REPORTS_DIR}")
            return reports
        
        try:
            report_files = sorted(
                DashboardService.REPORTS_DIR.glob("scan_*.json"),
                key=lambda x: x.stat().st_mtime,
                reverse=True
            )[:limit]
            
            for rf in report_files:
                try:
                    with open(rf, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    reports.append({
                        "id": rf.stem,
                        "filename": rf.name,
                        "created": datetime.fromtimestamp(rf.stat().st_mtime).isoformat(),
                        "size_mb": round(rf.stat().st_size / (1024 * 1024), 2),
                        "target": data.get("target", "N/A"),
                        "status": "completed",
                        "summary": data.get("summary", {}),
                    })
                except (json.JSONDecodeError, IOError) as e:
                    logger.error(f"Failed to load report {rf}: {e}")
                    continue
        except Exception as e:
            logger.error(f"Error scanning reports directory: {e}")
        
        return reports

    @staticmethod
    def get_severity_summary() -> Dict[str, int]:
        """Aggregate severity counts from recent reports."""
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "accuracy": 92}
        
        try:
            reports = DashboardService.get_recent_reports(limit=50)
            for report in reports:
                sev = report.get("summary", {}).get("by_severity", {})
                summary["critical"] += sev.get("critical", 0)
                summary["high"] += sev.get("high", 0)
                summary["medium"] += sev.get("medium", 0)
                summary["low"] += sev.get("low", 0)
                summary["info"] += sev.get("info", 0)
        except Exception as e:
            logger.error(f"Error aggregating severity: {e}")
        
        return summary

    @staticmethod
    def get_false_positive_stats() -> Dict[str, Any]:
        """Calculate false positive statistics."""
        stats = {
            "total_findings": 0,
            "fp_count": 0,
            "fp_ratio": 0,
            "accuracy": 92
        }
        
        try:
            reports = DashboardService.get_recent_reports(limit=50)
            for report in reports:
                summary = report.get("summary", {})
                stats["total_findings"] += summary.get("total_findings", 0)
                stats["fp_count"] += summary.get("likely_fps_count", 0)
            
            if stats["total_findings"] > 0:
                stats["fp_ratio"] = round((stats["fp_count"] / stats["total_findings"]) * 100, 1)
                stats["accuracy"] = round(100 - stats["fp_ratio"], 1)
        except Exception as e:
            logger.error(f"Error calculating FP stats: {e}")
        
        return stats


# ============================================================================
# Dashboard Routes
# ============================================================================

@dashboard_bp.get("/summary")
async def get_dashboard_summary():
    """GET /api/dashboard/summary - Return KPI summary."""
    try:
        recent = DashboardService.get_recent_reports(limit=10)
        severity = DashboardService.get_severity_summary()
        fp_stats = DashboardService.get_false_positive_stats()
        
        return {
            "status": "success",
            "data": {
                "recent_reports": recent,
                "severity_summary": severity,
                "fp_stats": fp_stats,
                "kpis": {
                    "total_scans": len(recent),
                    "critical_findings": severity["critical"],
                    "avg_accuracy": fp_stats["accuracy"]
                }
            }
        }
    except Exception as e:
        logger.error(f"Dashboard summary error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/metrics")
async def get_detailed_metrics():
    """GET /api/dashboard/metrics - Detailed metrics for dashboard charts."""
    try:
        severity = DashboardService.get_severity_summary()
        fp_stats = DashboardService.get_false_positive_stats()
        
        return {
            "status": "success",
            "data": {
                "severity_distribution": severity,
                "fp_stats": fp_stats,
                "timestamp": datetime.now().isoformat()
            }
        }
    except Exception as e:
        logger.error(f"Metrics error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/active-scans")
async def get_dashboard_active_scans(user=Depends(get_current_user)):
    """GET /api/dashboard/active-scans - Return compact cards for active scans."""
    try:
        return {
            "status": "success",
            "data": list_active_summaries()
        }
    except Exception as e:
        logger.error(f"Active scans error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/recent-scans")
async def get_dashboard_recent_scans(limit: int = 10, user=Depends(get_current_user)):
    """GET /api/dashboard/recent-scans - Return compact cards for recent scans."""
    try:
        active_ids = session_tracker.list_active_ids()
        return {
            "status": "success",
            "data": list_recent_summaries(limit=limit, active_ids=active_ids)
        }
    except Exception as e:
        logger.error(f"Recent scans error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/overview")
async def get_interactive_dashboard_overview(user=Depends(get_current_user)):
    """
    GET /api/dashboard/overview - Unified aggregation for the interactive dashboard.
    Primary initial-state source for dashboard summary/KPIs.
    """
    try:
        from ui.pipeline_bridge import get_dashboard_overview
        return {
            "status": "success",
            "data": get_dashboard_overview()
        }
    except Exception as e:
        logger.error(f"Dashboard overview error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/trends")
async def get_dashboard_analytics_trends(days: int = 7, user=Depends(get_current_user)):
    """
    GET /api/dashboard/trends - Backend analytics trends.
    Returns daily buckets for activity and risk signals.
    """
    try:
        from ui.pipeline_bridge import get_dashboard_trends
        return {
            "status": "success",
            "data": get_dashboard_trends(days=days)
        }
    except Exception as e:
        logger.error(f"Dashboard trends error: {e}")
        raise HTTPException(status_code=500, detail=str(e))




@dashboard_bp.get("/findings-explorer")
async def get_dashboard_findings_explorer(
    session_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    validation_state: Optional[str] = None,
    candidate_state: Optional[str] = None,
    promotion_gate: Optional[str] = None,
    source_tool: Optional[str] = None,
    known_exploited: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
    sort_by: str = "created_at",
    sort_dir: str = "desc",
    user=Depends(get_current_user)
):
    """
    GET /api/dashboard/findings-explorer - Professional findings explorer.
    Supports filtering, sorting, and pagination for interactive review.
    """
    try:
        from ui.pipeline_bridge import get_findings_explorer
        return {
            "status": "success",
            "data": get_findings_explorer(
                session_id=session_id,
                severity=severity,
                status=status,
                validation_state=validation_state,
                candidate_state=candidate_state,
                promotion_gate=promotion_gate,
                source_tool=source_tool,
                known_exploited=known_exploited,
                limit=limit,
                offset=offset,
                sort_by=sort_by,
                sort_dir=sort_dir
            )
        }
    except Exception as e:
        logger.error(f"Dashboard findings-explorer error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@dashboard_bp.get("/session-detail")
async def get_dashboard_session_detail(session_id: int, user=Depends(get_current_user)):
    """
    GET /api/dashboard/session-detail - Compact scan detail view.
    Returns unified metadata, progress, and summaries for one session.
    """
    try:
        from ui.pipeline_bridge import get_session_detail
        data = get_session_detail(session_id=session_id)
        if not data:
            raise HTTPException(status_code=404, detail="Session not found")
            
        return {
            "status": "success",
            "data": data
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Dashboard session-detail error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Reports Routes
# ============================================================================

@reports_bp.get("/list")
async def list_reports(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0)
):
    """GET /api/reports/list - Paginated report listing."""
    try:
        all_reports = DashboardService.get_recent_reports(limit=limit + offset)
        paginated = all_reports[offset:offset + limit]
        
        return {
            "status": "success",
            "data": {
                "reports": paginated,
                "total": len(all_reports),
                "limit": limit,
                "offset": offset
            }
        }
    except Exception as e:
        logger.error(f"List reports error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@reports_bp.get("/{report_id}")
async def get_report(report_id: str):
    """GET /api/reports/{report_id} - Get full report by ID."""
    try:
        report_path = DashboardService.REPORTS_DIR / f"{report_id}.json"
        
        if not report_path.exists():
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
        
        with open(report_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        return {
            "status": "success",
            "data": {
                "id": report_id,
                **data
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get report error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@reports_bp.get("/{report_id}/findings")
async def get_report_findings(
    report_id: str,
    severity: Optional[str] = Query(None),
    likely_fp: Optional[bool] = Query(None),
    search: Optional[str] = Query(None)
):
    """GET /api/reports/{report_id}/findings - Get findings with filtering."""
    try:
        report_path = DashboardService.REPORTS_DIR / f"{report_id}.json"
        
        if not report_path.exists():
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
        
        with open(report_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        findings = data.get("findings_enhanced", data.get("findings", []))
        
        # Apply filters
        if severity:
            findings = [f for f in findings if f.get("severity", "").lower() == severity.lower()]
        
        if likely_fp is not None:
            findings = [f for f in findings 
                       if f.get("post_filter", {}).get("likely_false_positive", False) == likely_fp]
        
        if search:
            search_lower = search.lower()
            findings = [f for f in findings 
                       if search_lower in f.get("title", "").lower() 
                       or search_lower in f.get("description", "").lower()]
        
        return {
            "status": "success",
            "data": {
                "report_id": report_id,
                "findings": findings,
                "count": len(findings)
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get findings error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@reports_bp.get("/{report_id}/export")
async def export_report(
    report_id: str,
    format: str = Query("json", regex="^(json|csv)$")
):
    """GET /api/reports/{report_id}/export - Export report in format."""
    try:
        report_path = DashboardService.REPORTS_DIR / f"{report_id}.json"
        
        if not report_path.exists():
            raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
        
        with open(report_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        if format == "json":
            return {
                "status": "success",
                "data": data,
                "export_format": "json"
            }
        
        elif format == "csv":
            import csv
            from io import StringIO
            
            output = StringIO()
            findings = data.get("findings_enhanced", data.get("findings", []))
            
            if not findings:
                raise HTTPException(status_code=400, detail="No findings to export")
            
            writer = csv.DictWriter(
                output,
                fieldnames=["title", "severity", "description", "tool"],
                extrasaction="ignore"
            )
            writer.writeheader()
            writer.writerows(findings)
            
            return {
                "status": "success",
                "data": output.getvalue(),
                "export_format": "csv"
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Export error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
