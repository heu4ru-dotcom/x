"""
Report Generator for CyberGuard-AI
Generates PDF and Markdown reports.
"""

import os
import logging
from typing import Dict, Any, List
from datetime import datetime
from fpdf import FPDF

logger = logging.getLogger(__name__)

class ReportGenerator:
    """
    Generates security reports in multiple formats.
    """
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = output_dir
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)
            
    def generate_markdown(self, session_data: Dict[str, Any]) -> str:
        """Create a Markdown report."""
        session = session_data['session']
        report_content = session_data['report']['content_md'] if session_data.get('report') else "No report generated."
        
        md_file = os.path.join(self.output_dir, f"report_{session['id']}_{session['target'].replace('.', '_')}.md")
        
        with open(md_file, "w", encoding="utf-8") as f:
            f.write(report_content)
            
        return md_file
        
    def generate_pdf(self, session_data: Dict[str, Any]) -> str:
        """Create a PDF report."""
        session = session_data['session']
        report_content = session_data['report']['content_md'] if session_data.get('report') else "No report data."
        
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", size=12)
        
        pdf.cell(200, 10, txt=f"CyberGuard-AI Security Report", ln=True, align='C')
        pdf.cell(200, 10, txt=f"Target: {session['target']}", ln=True, align='L')
        pdf.cell(200, 10, txt=f"Date: {session['start_time']}", ln=True, align='L')
        pdf.ln(10)
        
        # Simple markdown to PDF (very basic for now)
        for line in report_content.split('\n'):
            # Replace common MD characters for PDF
            line = line.replace('###', '').replace('##', '').replace('#', '').replace('**', '')
            pdf.multi_cell(0, 5, txt=line)
            
        pdf_file = os.path.join(self.output_dir, f"report_{session['id']}_{session['target'].replace('.', '_')}.pdf")
        pdf.output(pdf_file)
        
        return pdf_file

def get_report_generator() -> ReportGenerator:
    return ReportGenerator()
