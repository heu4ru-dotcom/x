import sys
import os
import logging
from datetime import datetime

# Add project root to path
sys.path.append(os.getcwd())

from ui.reporting.schema import (
    SecurityReportContractV2, ScanMetadata, Finding, 
    CoverageMetrics, ToolExecution, EvidenceReference, EvidenceLocator
)
from ui.reporting.pdf_template import ProfessionalReportPDF

# Setup logging to see our diagnostics
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ui.reporting.pdf_template")
logger.setLevel(logging.DEBUG)
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter('%(levelname)s:%(name)s:%(message)s'))
logger.addHandler(handler)

def test_pdf_rendering():
    metadata = ScanMetadata(
        scan_id="VERIF-B5-001",
        target="http://testphp.vulnweb.com/",
        timestamp=datetime.now(),
        pack_name="verif_pack_001",
        status="FINISHED",
        risk_score=8.5,
        risk_level="High",
        executive_summary="تم اكتشاف ثغرات أمنية خطيرة. This scan revealed several critical issues. يُنصح بالمعالجة الفورية"
    )

    findings = [
        Finding(
            id="FND-001",
            title="ثغرة حقن SQL - SQL Injection",
            severity="Critical",
            confidence_label="CONFIRMED",
            evidence_snippet="SELECT * FROM users WHERE id = '1' OR '1'='1'\nGET /listproducts.php?cat=1' OR '1'='1' HTTP/1.1\nHost: testphp.vulnweb.com",
            tool="SQLMap Engine",
            source_file="listproducts.php",
            raw_refs=[EvidenceReference(file="listproducts.php", locator=EvidenceLocator(line_start=10, line_end=12))],
            recommendation="قم باستخدام الاستعلامات المجهزة (Prepared Statements). Use parameterized queries.",
            impact="تسريب قاعدة البيانات بالكامل. Full database compromise.",
            likelihood="High"
        ),
        Finding(
            id="FND-002",
            title="English Only Finding",
            severity="Medium",
            confidence_label="LIKELY",
            evidence_snippet="This is a purely technical snippet with no Arabic characters.\nURL: http://example.com/api/v1/user",
            tool="Discovery Engine",
            source_file="config.js",
            raw_refs=[],
            recommendation="Harden your configuration.",
            impact="Information disclosure.",
            likelihood="Medium"
        )
    ]

    coverage = CoverageMetrics(
        total_requests=150,
        total_errors=2,
        urls_discovered=45,
        parameters_tested=30
    )

    tool_chain = [
        ToolExecution(tool="Discovery", phase="Discovery", status="COMPLETED", duration_sec=12.5),
        ToolExecution(tool="Attack", phase="Attack", status="COMPLETED", duration_sec=45.0)
    ]

    contract = SecurityReportContractV2(
        metadata=metadata,
        findings=findings,
        coverage=coverage,
        tool_chain=tool_chain,
        integrity_hash="deadbeef12345678"
    )

    output_path = os.path.join(os.getcwd(), "tmp", "batch5_verif_report.pdf")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    print(f"Generating PDF to {output_path}...")
    pdf = ProfessionalReportPDF(contract)
    pdf.create_report(output_path)
    
    if os.path.exists(output_path):
        print(f"SUCCESS: PDF generated at {output_path}")
    else:
        print("FAILURE: PDF not generated")

if __name__ == "__main__":
    test_pdf_rendering()
