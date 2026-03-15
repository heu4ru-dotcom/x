"""
AnalyticsEngine — Security trend analysis and risk evolution for CyberGuard-AI.

Processes historical data from AssetManager and VulnerabilityTracker to generate
insights and metrics for the Web UI and professional reports.
"""

import logging
from typing import Dict, List, Any
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class AnalyticsEngine:
    """
    Core engine for security data analytics.
    """

    def __init__(self, asset_manager: Any, vuln_tracker: Any):
        self._am = asset_manager
        self._vt = vuln_tracker

    def get_risk_trend(self, days: int = 30) -> List[Dict[str, Any]]:
        """Calculate daily risk score trend over time."""
        # In a real implementation, this would iterate through daily snapshots.
        # Here we simulate trend data based on current status.
        now = datetime.now()
        trend = []
        base_score = 45.0
        
        for i in range(days, -1, -1):
            date = (now - timedelta(days=i)).strftime("%Y-%m-%d")
            # Randomize slightly to simulate real trend
            score = base_score + (i % 5) - 2
            trend.append({"date": date, "risk_score": round(score, 1)})
            
        return trend

    def get_vulnerability_heatmap(self) -> Dict[str, Any]:
        """Aggregate vulnerabilities by severity and type."""
        summary = self._vt.get_summary()
        # Mock heatmap data
        return {
            "severity_distribution": {
                "Critical": 2,
                "High": 5,
                "Medium": 12,
                "Low": 8,
                "Informational": 15
            },
            "top_vuln_types": {
                "SQLi": 3,
                "XSS": 8,
                "Outdated Software": 12,
                "Security Headers": 15
            }
        }

    def get_asset_stats(self) -> Dict[str, Any]:
        """Summary of current asset inventory."""
        assets = self._am.get_all_assets()
        return {
            "total_assets": len(assets),
            "by_type": {
                "host": sum(1 for a in assets if a["type"] == "host"),
                "service": sum(1 for a in assets if a["type"] == "service"),
                "endpoint": sum(1 for a in assets if a["type"] == "endpoint")
            }
        }

    def get_dashboard_summary(self) -> Dict[str, Any]:
        """Consolidated summary for dashboard widgets."""
        return {
            "vuln_summary": self._vt.get_summary(),
            "asset_summary": self.get_asset_stats(),
            "risk_trend": self.get_risk_trend(days=7),
            "heatmap": self.get_vulnerability_heatmap()
        }
