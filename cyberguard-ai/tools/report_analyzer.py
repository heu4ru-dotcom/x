"""
Report Analyzer: CLI tool to parse and analyze scan reports with PostFilter integration.
Provides quick insights into findings, false positive scoring, and recommendations.
"""

import json
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

try:
    from core.post_filter import PostFilter
except Exception:
    PostFilter = None


class ReportAnalyzer:
    """Parse and analyze JSON/Markdown reports with filtering and scoring."""

    def __init__(self, report_path: str, use_filter: bool = True):
        self.report_path = Path(report_path)
        self.use_filter = use_filter
        self.post_filter = PostFilter() if use_filter and PostFilter else None
        self.data = self._load_report()

    def _load_report(self) -> Dict[str, Any]:
        """Load JSON or parse Markdown report."""
        if not self.report_path.exists():
            raise FileNotFoundError(f"Report not found: {self.report_path}")
        
        if self.report_path.suffix == ".json":
            with open(self.report_path, "r", encoding="utf-8") as f:
                return json.load(f)
        elif self.report_path.suffix == ".md":
            # Simple markdown parser (extract tables/lists)
            with open(self.report_path, "r", encoding="utf-8") as f:
                content = f.read()
            return {"raw_content": content, "format": "markdown"}
        else:
            raise ValueError(f"Unsupported format: {self.report_path.suffix}")

    def extract_findings(self) -> List[Dict[str, Any]]:
        """Extract findings from report."""
        findings = self.data.get("findings", [])
        if not findings and "vulnerabilities_data" in self.data:
            try:
                findings = json.loads(self.data["vulnerabilities_data"])
            except Exception:
                findings = []
        return findings

    def analyze(self) -> Dict[str, Any]:
        """Run full analysis: extract, filter, score, and summarize."""
        findings = self.extract_findings()
        
        # Apply PostFilter if enabled
        if self.post_filter:
            findings = self.post_filter.filter_findings(findings)
        
        # Categorize
        by_severity = {"critical": [], "high": [], "medium": [], "low": [], "info": []}
        by_type = {}
        
        true_positives = []
        likely_fps = []
        
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev not in by_severity:
                sev = "info"
            by_severity[sev].append(f)
            
            ftype = f.get("type") or f.get("title", "Unknown")
            if ftype not in by_type:
                by_type[ftype] = []
            by_type[ftype].append(f)
            
            # Split by FP status
            if self.post_filter and f.get("post_filter", {}).get("likely_false_positive"):
                likely_fps.append(f)
            else:
                true_positives.append(f)
        
        return {
            "total_findings": len(findings),
            "by_severity": {k: len(v) for k, v in by_severity.items()},
            "by_type_count": {k: len(v) for k, v in by_type.items()},
            "true_positives_count": len(true_positives),
            "likely_fps_count": len(likely_fps),
            "findings": findings,
            "true_positives": true_positives,
            "likely_fps": likely_fps,
        }

    def print_summary(self):
        """Print a human-readable summary."""
        analysis = self.analyze()
        
        print("\n" + "="*70)
        print("📊 REPORT ANALYSIS SUMMARY")
        print("="*70)
        
        print(f"\nTotal Findings: {analysis['total_findings']}")
        print(f"  🔴 Critical: {analysis['by_severity']['critical']}")
        print(f"  🟠 High:     {analysis['by_severity']['high']}")
        print(f"  🟡 Medium:   {analysis['by_severity']['medium']}")
        print(f"  🟢 Low:      {analysis['by_severity']['low']}")
        print(f"  ℹ️  Info:     {analysis['by_severity']['info']}")
        
        if self.post_filter:
            print(f"\n✅ True Positives: {analysis['true_positives_count']}")
            print(f"❌ Likely False Positives: {analysis['likely_fps_count']}")
            if analysis['likely_fps_count'] > 0:
                fp_ratio = 100 * analysis['likely_fps_count'] / analysis['total_findings']
                print(f"   (FP Ratio: {fp_ratio:.1f}%)")
        
        print(f"\nTop Finding Types:")
        by_type = sorted(analysis['by_type_count'].items(), key=lambda x: -x[1])[:5]
        for ftype, count in by_type:
            print(f"  • {ftype}: {count}")
        
        print("\n" + "="*70)

    def export_filtered(self, output_path: str):
        """Export findings with post-filter annotations to JSON."""
        analysis = self.analyze()
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump({
                "summary": {
                    "total": analysis["total_findings"],
                    "by_severity": analysis["by_severity"],
                    "true_positives": analysis["true_positives_count"],
                    "likely_fps": analysis["likely_fps_count"],
                },
                "findings": analysis["findings"],
            }, f, ensure_ascii=False, indent=2)
        print(f"✅ Exported to: {output_path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python report_analyzer.py <report.json> [--export output.json]")
        sys.exit(1)
    
    report_path = sys.argv[1]
    export_path = None
    
    if "--export" in sys.argv:
        idx = sys.argv.index("--export")
        if idx + 1 < len(sys.argv):
            export_path = sys.argv[idx + 1]
    
    try:
        analyzer = ReportAnalyzer(report_path, use_filter=True)
        analyzer.print_summary()
        
        if export_path:
            analyzer.export_filtered(export_path)
    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
