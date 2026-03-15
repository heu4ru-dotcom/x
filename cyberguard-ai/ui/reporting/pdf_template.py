"""
Professional PDF Template for CyberGuard-AI.
Big-4 / Boutique Security Audit Standard.
Built using fpdf2.
"""

import os
import logging
import re
from datetime import datetime
from fpdf import FPDF

try:
    import arabic_reshaper
    from bidi.algorithm import get_display
    HAS_ARABIC_SUPPORT = True
except ImportError:
    HAS_ARABIC_SUPPORT = False

from ui.reporting.schema import SecurityReportContractV2, Finding

logger = logging.getLogger(__name__)

# Color Palette (Premium Security Style)
COLORS = {
    "PRIMARY": (11, 61, 145),    # #0B3D91 - Deep Security Blue
    "SECONDARY": (21, 101, 192), # #1565C0
    "TEXT": (40, 40, 40),
    "MUTED": (100, 100, 100),
    "BG_LIGHT": (245, 247, 250), # #F5F7FA
    "CRITICAL": (211, 47, 47),   # #D32F2F
    "HIGH": (245, 124, 0),       # #F57C00
    "MEDIUM": (251, 192, 45),    # #FBC02D
    "LOW": (56, 142, 60),        # #388E3C
    "INFO": (84, 110, 122),      # #546E7A
    "BORDER": (220, 220, 220),
}

class ProfessionalReportPDF(FPDF):
    def __init__(self, contract: SecurityReportContractV2):
        # A4: 210 x 297 mm
        super().__init__(orientation="P", unit="mm", format="A4")
        self.contract = contract
        self.set_auto_page_break(auto=True, margin=20)
        # Margins: L/R 18mm, Top/Bottom 20mm
        self.set_left_margin(18)
        self.set_right_margin(18)
        self.set_top_margin(20)
        # Use Arial TTF (Unicode-capable) instead of built-in Helvetica
        self._register_unicode_font()

    def _register_unicode_font(self):
        """Register a Unicode-capable TTF font. Falls back to Helvetica if unavailable."""
        import platform
        font_paths = [
            "C:/Windows/Fonts/arial.ttf",
            "C:/Windows/Fonts/arialbd.ttf",
            "C:/Windows/Fonts/ariali.ttf",
            "C:/Windows/Fonts/arialbi.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
        regular = None
        for p in font_paths:
            if os.path.isfile(p):
                regular = p
                break
        if regular:
            try:
                self.add_font("UniFont", "", regular)
                bold_path = regular.replace("arial.ttf", "arialbd.ttf").replace("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")
                if os.path.isfile(bold_path):
                    self.add_font("UniFont", "B", bold_path)
                italic_path = regular.replace("arial.ttf", "ariali.ttf").replace("DejaVuSans.ttf", "DejaVuSans-Oblique.ttf")
                if os.path.isfile(italic_path):
                    self.add_font("UniFont", "I", italic_path)
                self.primary_font = "UniFont"
                logger.info("PDF: Using Unicode font from %s", regular)
                return
            except Exception as e:
                logger.warning("Failed to load Unicode font %s: %s", regular, e)
        self.primary_font = "Helvetica"
        logger.warning("PDF: Falling back to Helvetica (non-Unicode)")
        
    def header(self):
        if self.page_no() > 1:
            # Top accent bar
            self.set_fill_color(*COLORS["PRIMARY"])
            self.rect(0, 0, 210, 3, "F")
            
            # Small logo/text in header
            self.set_font(self.primary_font, "B", 8)
            self.set_text_color(*COLORS["MUTED"])
            self.set_y(10)
            header_text = f"CyberGuard-AI | Security Assessment: {self.contract.metadata.target}"
            self.cell(0, 5, self.format_rtl_text(header_text), align="R")
            self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font(self.primary_font, "I", 8)
        self.set_text_color(*COLORS["MUTED"])
        self.cell(0, 10, f"CyberGuard-AI Confidential — Page {self.page_no()} of {{nb}}", align="C")

    def safe_text(self, text: str) -> str:
        """Clean text for PDF output. With Unicode font, most chars are supported."""
        if not text:
            return ""
        # Strip control characters (keep newlines and tabs)
        return ''.join(c for c in str(text) if c in '\n\t' or (ord(c) >= 32))

    def should_apply_rtl(self, text: str) -> bool:
        """
        Determines if RTL processing should be applied based on Arabic content
        and non-technical context.
        """
        if not text or not HAS_ARABIC_SUPPORT:
            return False

        # 1. Detect Arabic characters: Unicode block U+0600 - U+06FF
        has_arabic = bool(re.search(r'[\u0600-\u06FF]', text))
        if not has_arabic:
            return False

        # 2. Exclude purely technical/code-like patterns if they dominate
        #    (e.g., URLs, JSON, deep filesystem paths, common HTTP headers)
        tech_patterns = [
            r'^https?://', r'^ftp://',          # URLs
            r'^[a-zA-Z]:\\', r'^/',             # Paths
            r'\{.*\:.*\}', r'\[.*\,.*\]',       # JSON-like
            r'^[A-Z][a-zA-Z0-9\-]+\: ',         # HTTP Headers
            r'^SELECT .* FROM', r'^INSERT INTO' # SQL
        ]
        
        # If it's a short string and matches tech patterns, don't reshape
        if len(text) < 100:
            for p in tech_patterns:
                if re.search(p, text, re.IGNORECASE):
                    return False
        
        return True

    def format_rtl_text(self, text: str) -> str:
        """
        Processes text for RTL/Arabic rendering.
        Reshapes and reorders text only if RTL criteria are met.
        """
        text = self.safe_text(text)
        if not text:
            return ""

        if self.should_apply_rtl(text):
            try:
                # 1. Reshape Arabic letters so they connect correctly
                reshaped_text = arabic_reshaper.reshape(text)
                # 2. Reorder text for RTL display (get_display handles LTR/RTL mix)
                ordered_text = get_display(reshaped_text)
                logger.debug("PDF_RTL_TEXT_APPLIED for text snippet: %s...", text[:30])
                return ordered_text
            except Exception as e:
                logger.warning("Arabic shaping/bidi failed: %s", e)
                return text
        
        return text

    def create_report(self, output_path: str):
        self.alias_nb_pages()
        self.add_cover_page()
        self.add_executive_summary()
        self.add_scan_coverage()
        self.add_findings_section()
        self.output(output_path)

    def add_cover_page(self):
        self.add_page()
        # Full page dark background for cover
        self.set_fill_color(24, 28, 45)
        self.rect(0, 0, 210, 297, "F")
        
        # Large Title
        self.set_y(80)
        self.set_text_color(255, 255, 255)
        self.set_font(self.primary_font, "B", 34)
        self.cell(0, 20, "CyberGuard-AI", ln=True, align="C")
        
        self.set_font(self.primary_font, "", 22)
        self.cell(0, 15, "Security Assessment Report", ln=True, align="C")
        
        # Accent Line
        self.set_draw_color(100, 200, 255)
        self.set_line_width(1)
        self.line(60, self.get_y() + 5, 150, self.get_y() + 5)
        
        # Details Block
        self.set_y(160)
        self.set_font(self.primary_font, "", 12)
        details = [
            ("TARGET", self.contract.metadata.target),
            ("SCAN ID", self.contract.metadata.scan_id),
            ("DATE", self.contract.metadata.timestamp.strftime("%Y-%m-%d %H:%M")),
            ("CLASSIFICATION", "CONFIDENTIAL / INTERNAL USE")
        ]
        
        for label, val in details:
            self.set_font(self.primary_font, "B", 10)
            self.set_text_color(180, 180, 180)
            self.set_x(60)
            self.cell(40, 8, label, align="L")
            self.set_font(self.primary_font, "", 11)
            self.set_text_color(255, 255, 255)
            self.cell(0, 8, self.format_rtl_text(val), ln=True, align="L")

        # Risk Badge on Cover
        self.set_y(220)
        risk_color = COLORS.get(self.contract.metadata.risk_level.upper(), COLORS["INFO"])
        self.set_fill_color(*risk_color)
        self.set_x(85)
        self.set_font(self.primary_font, "B", 14)
        self.cell(40, 12, f"RISK: {self.contract.metadata.risk_level.upper()}", fill=True, align="C", border=0)

    def add_executive_summary(self):
        self.add_page()
        self.set_text_color(*COLORS["PRIMARY"])
        self.set_font(self.primary_font, "B", 20)
        self.cell(0, 15, "1. Executive Summary", ln=True)
        self.set_draw_color(*COLORS["PRIMARY"])
        self.set_line_width(0.5)
        self.line(18, self.get_y(), 192, self.get_y())
        self.ln(10)
        
        # Narrative
        self.set_text_color(*COLORS["TEXT"])
        self.set_font(self.primary_font, "", 11)
        self.multi_cell(0, 6, self.format_rtl_text(self.contract.metadata.executive_summary))
        self.ln(12)
        
        # Stats Table
        self.set_font(self.primary_font, "B", 14)
        self.cell(0, 10, "Severity Distribution", ln=True)
        self.ln(4)
        
        # Header for mini-table
        self.set_fill_color(*COLORS["PRIMARY"])
        self.set_text_color(255, 255, 255)
        self.set_font(self.primary_font, "B", 10)
        self.cell(40, 8, " Severity", fill=True, border=1)
        self.cell(30, 8, " Count", fill=True, border=1, align="C")
        self.cell(104, 8, " Impact Overview", fill=True, border=1, align="C")
        self.ln()
        
        stats = {}
        for f in self.contract.findings:
            s = f.severity.upper()
            stats[s] = stats.get(s, 0) + 1
            
        severities = [
            ("CRITICAL", "Immediate exploitation potential, direct risk to core assets."),
            ("HIGH", "Significant risk, requires prompt remediation."),
            ("MEDIUM", "Conditional risk, requires attention in dev cycle."),
            ("LOW", "Minor security hygiene or best-practice issues."),
            ("INFO", "Informational findings or environment details.")
        ]
        
        self.set_text_color(*COLORS["TEXT"])
        self.set_font(self.primary_font, "", 10)
        for s_name, impact in severities:
            count = stats.get(s_name, 0)
            color = COLORS.get(s_name, COLORS["INFO"])
            
            # Severity Label with color dot/indicator
            self.set_fill_color(*color)
            self.cell(5, 8, "", fill=True, border="LTB")
            self.set_fill_color(255, 255, 255)
            self.cell(35, 8, f" {s_name}", border="RTB")
            
            # Count
            self.cell(30, 8, str(count), border=1, align="C")
            
            # Impact
            self.set_font(self.primary_font, "", 9)
            self.cell(104, 8, impact, border=1)
            self.set_font(self.primary_font, "", 10)
            self.ln()

    def add_scan_coverage(self):
        self.add_page()
        self.set_text_color(*COLORS["PRIMARY"])
        self.set_font(self.primary_font, "B", 20)
        self.cell(0, 15, "2. Scan Coverage & Methodology", ln=True)
        self.ln(5)
        
        # Discovery Metrics Grid
        self.set_fill_color(*COLORS["BG_LIGHT"])
        self.set_draw_color(*COLORS["BORDER"])
        
        metrics = [
            ("URLs Discovered", str(self.contract.coverage.urls_discovered)),
            ("Parameters Tested", str(self.contract.coverage.parameters_tested)),
            ("Total Requests", str(self.contract.coverage.total_requests)),
            ("Communication Errors", str(self.contract.coverage.total_errors))
        ]
        
        for i, (label, val) in enumerate(metrics):
            self.set_fill_color(*COLORS["BG_LIGHT"])
            self.rect(self.get_x(), self.get_y(), 80, 15, "F")
            self.set_font(self.primary_font, "B", 9)
            self.set_text_color(*COLORS["MUTED"])
            self.text(self.get_x() + 5, self.get_y() + 6, label)
            self.set_font(self.primary_font, "B", 14)
            self.set_text_color(*COLORS["PRIMARY"])
            self.text(self.get_x() + 5, self.get_y() + 12, val)
            
            if i % 2 == 1:
                self.ln(18)
            else:
                self.set_x(self.get_x() + 90)
        
        self.ln(10)
        
        # Tool Chain Table
        self.set_font(self.primary_font, "B", 14)
        self.set_text_color(*COLORS["TEXT"])
        self.cell(0, 10, "Executed Security Modules", ln=True)
        self.ln(2)
        
        self.set_fill_color(*COLORS["PRIMARY"])
        self.set_text_color(255, 255, 255)
        self.set_font(self.primary_font, "B", 10)
        self.cell(60, 10, " Tool / Phase", fill=True, border=1)
        self.cell(50, 10, " Status", fill=True, border=1, align="C")
        self.cell(64, 10, " Execution Duration", fill=True, border=1, align="C")
        self.ln()
        
        self.set_text_color(*COLORS["TEXT"])
        self.set_font(self.primary_font, "", 10)
        for t in self.contract.tool_chain:
            self.cell(60, 8, f" {t.tool}", border=1)
            self.cell(50, 8, t.status, border=1, align="C")
            self.cell(64, 8, f"{t.duration_sec:.2f}s", border=1, align="C")
            self.ln()

    def add_findings_section(self):
        self.add_page()
        self.set_text_color(*COLORS["PRIMARY"])
        self.set_font(self.primary_font, "B", 20)
        self.cell(0, 15, "3. Detailed Findings", ln=True)
        self.ln(5)
        
        # Sort findings: Critical -> Info
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(self.contract.findings, key=lambda x: sev_order.get(x.severity.upper(), 99))
        
        for f in sorted_findings:
            if self.get_y() > 220: # Start new page if near bottom
                self.add_page()
            
            sev = f.severity.upper()
            color = COLORS.get(sev, COLORS["INFO"])
            
            # --- Finding Header Card ---
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.set_font(self.primary_font, "B", 12)
            # Severity Badge + Title
            title_text = f"  [{sev}] {f.title}"
            self.cell(0, 10, self.format_rtl_text(title_text), ln=True, fill=True)
            
            # Metadata Row (Sub-header)
            self.set_fill_color(240, 242, 245)
            self.set_text_color(*COLORS["TEXT"])
            self.set_font(self.primary_font, "B", 9)
            self.cell(30, 7, " Confidence:", fill=True, border="LTB")
            self.set_font(self.primary_font, "", 9)
            self.cell(40, 7, f.confidence_label, border="TB")
            self.set_font(self.primary_font, "B", 9)
            self.cell(30, 7, " Likelihood:", fill=True, border="TB")
            self.set_font(self.primary_font, "", 9)
            self.cell(30, 7, self.format_rtl_text(f.likelihood or "N/A"), border="TB")
            self.set_font(self.primary_font, "B", 9)
            self.cell(20, 7, " Module:", fill=True, border="TB")
            self.set_font(self.primary_font, "", 9)
            self.cell(0, 7, f.tool, ln=True, border="RTB")
            
            # --- Description / Impact ---
            self.ln(3)
            self.set_font(self.primary_font, "B", 10)
            self.cell(0, 7, "Impact Analysis:", ln=True)
            self.set_font(self.primary_font, "", 10)
            self.multi_cell(0, 5, self.format_rtl_text(f.impact or "Direct impact to endpoint integrity and data confidentiality."))
            
            self.ln(2)
            self.set_font(self.primary_font, "B", 10)
            self.cell(0, 7, "Recommendation:", ln=True)
            self.set_font(self.primary_font, "", 10)
            self.multi_cell(0, 5, self.format_rtl_text(f.recommendation))
            
            # --- Evidence (Code Block Style) ---
            self.ln(3)
            self.set_fill_color(30, 31, 35)
            self.set_text_color(100, 200, 100) # Terminal Green
            self.set_font(self.primary_font, "", 9)
            
            # Note: Evidence text itself gets RTL if it contains Arabic, 
            # but usually it doesn't. should_apply_rtl protects technical snippets.
            snippet = self.format_rtl_text(f.evidence_snippet[:300]) # Extra safety truncation
            if len(f.evidence_snippet) > 300: snippet += "\n[... truncated]"
            
            # Background Rect for code
            start_y = self.get_y()
            # Estimate height: count lines based on characters per line (~80 chars at 9pt)
            code_text = f"Source: {f.source_file}\n\n{snippet}"
            est_lines = sum(max(1, (len(line) // 80) + 1) for line in code_text.split('\n'))
            h = (est_lines * 4.5) + 4
            
            self.set_fill_color(30, 31, 35)
            self.set_text_color(100, 200, 100) # Terminal Green
            self.set_font(self.primary_font, "", 9)
            self.rect(self.get_x(), start_y, 174, h, "F")
            self.set_y(start_y + 2)
            self.multi_cell(0, 4.5, code_text)
            
            self.set_text_color(*COLORS["TEXT"])
            self.ln(10)
            self.set_line_width(0.2)
            self.set_draw_color(*COLORS["BORDER"])
            self.line(18, self.get_y(), 192, self.get_y())
            self.ln(5)

    def add_appendix(self):
        # Optional integrity and appendix info
        self.add_page()
        self.set_text_color(*COLORS["PRIMARY"])
        self.set_font(self.primary_font, "B", 20)
        self.cell(0, 15, "4. Appendix & Data Integrity", ln=True)
        self.ln(5)
        
        self.set_font(self.primary_font, "", 11)
        self.multi_cell(0, 6, "This report confirms to CyberGuard-AI Zero Hallucination Standard. Every finding is backed by collected evidence hashable against the source discovery packs.")
        self.ln(10)
        
        self.set_font(self.primary_font, "B", 10)
        self.cell(50, 8, "Integrity Hash (SHA256):")
        self.set_font("Courier", "", 9)
        self.cell(0, 8, self.contract.integrity_hash, ln=True)
        
        self.set_font(self.primary_font, "B", 10)
        self.cell(50, 8, "Contract Version:")
        self.set_font(self.primary_font, "", 10)
        self.cell(0, 8, self.contract.contract_version, ln=True)
        
        logger.info("PDF_GENERATED_SUCCESSFULLY for report: %s", self.contract.metadata.scan_id)
