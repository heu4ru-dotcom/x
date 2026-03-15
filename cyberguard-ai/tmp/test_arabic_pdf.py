
import os
import sys
from datetime import datetime

# Adjust path to include the project root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ui.reporting.pdf_template import ProfessionalReportPDF
from ui.reporting.schema import (
    SecurityReportContractV2, 
    ScanMetadata, 
    CoverageMetrics, 
    ToolExecution, 
    Finding
)

def test_arabic_pdf():
    # 1. Create Mock Data
    metadata = ScanMetadata(
        target="نظام تجربة الاختراق (Penetration Test System)",
        scan_id="SCAN-2026-03-07-AR",
        timestamp=datetime.now(),
        pack_name="evidence_pack_20260307_120000",
        status="FINISHED",
        risk_level="Critical",
        risk_score=9.5,
        executive_summary="هذا تقرير تجريبي للتحقق من دعم اللغة العربية. This is a test report to verify Arabic support. تم اكتشاف ثغرة SQL Injection في صفحة تسجيل الدخول."
    )
    
    coverage = CoverageMetrics(
        urls_discovered=25,
        parameters_tested=110,
        total_requests=1250,
        total_errors=5
    )
    
    tool_chain = [
        ToolExecution(tool="Discovery", phase="RT0", status="SUCCESS", duration_sec=12.5),
        ToolExecution(tool="SQLMap", phase="RT3", status="SUCCESS", duration_sec=450.2)
    ]
    
    findings = [
        # Case 1: Arabic-only text
        Finding(
            id="FIND-001",
            title="ثغرة حقن قواعد البيانات (SQL Injection)",
            severity="Critical",
            confidence_label="CONFIRMED",
            tool="SQLMap",
            impact="تسريب كامل لبيانات المستخدمين وقواعد البيانات الحساسة.",
            recommendation="استخدام Prepared Statements والتحقق من المدخلات.",
            source_file="/api/v1/user/login",
            evidence_snippet="SELECT * FROM users WHERE username = 'admin' --",
            raw_refs=[]
        ),
        # Case 2: Mixed Arabic/English text
        Finding(
            id="FIND-002",
            title="Cross-Site Scripting (XSS) في صفحة الملف الشخصي",
            severity="High",
            confidence_label="LIKELY",
            tool="Manual Research",
            impact="سرقة ملفات تعريف الارتباط (Cookies) الخاصة بالمستخدمين.",
            recommendation="تصفية المخرجات (Output Encoding) لمنع تنفيذ الأكواد.",
            source_file="/profile/edit",
            evidence_snippet="<script>alert('تم اختراقك (Pwned!)');</script>",
            raw_refs=[]
        ),
        # Case 3: English-only technical text
        Finding(
            id="FIND-003",
            title="Exposure of Sensitive Git Directory",
            severity="Medium",
            confidence_label="LEAD",
            tool="Scanner",
            impact="Information leakage regarding project history.",
            recommendation="Restrict access to .git directories in web server config.",
            source_file="/.git/config",
            evidence_snippet="[core]\nrepositoryformatversion = 0\nfilemode = true",
            raw_refs=[]
        )
    ]
    
    contract = SecurityReportContractV2(
        metadata=metadata,
        coverage=coverage,
        tool_chain=tool_chain,
        findings=findings,
        integrity_hash="TEST-HASH-123456",
        contract_version="2.0.0"
    )
    
    # 2. Generate PDF
    output_path = os.path.join(os.path.dirname(__file__), "arabic_test_report.pdf")
    pdf = ProfessionalReportPDF(contract)
    pdf.create_report(output_path)
    
    print(f"Test PDF generated at: {output_path}")
    return output_path

if __name__ == "__main__":
    test_arabic_pdf()
