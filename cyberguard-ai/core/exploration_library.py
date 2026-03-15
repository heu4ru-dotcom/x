
"""
Exploration Action Library for CyberGuard-AI
Provides deterministic, safe, and evidence-producing tasks for the forced exploration mode.
"""

from typing import List, Dict, Any

class ExplorationActionLibrary:
    """
    Static library of safe exploration actions suitable for automated execution.
    These tasks are designed to be low-risk (recon/fingerprinting) and high-evidence.
    """

    @staticmethod
    def get_exploration_tasks(iteration: int, target_url: str, target_host: str) -> List[Dict[str, Any]]:
        """
        Returns a list of exploration tasks tailored to the current iteration.
        
        Args:
            iteration (int): Current scan iteration (0-indexed).
            target_url (str): Base URL for web tools (e.g. https://example.com:8000).
            target_host (str): Hostname for network tools (e.g. example.com).
            
        Returns:
            List[Dict]: List of action dictionaries (tool, args, etc.)
        """
        
        # RT1: Base Recon (Iteration 1)
        if iteration == 1:
            return [
                {
                    "phase": "RT1",
                    "task_id": "rt1_security_headers",
                    "tool": "curl_security_headers",
                    "command": f"curl -I -L -k {target_url}",
                    "description": "RT1: Audit security headers (CSP, HSTS, XFO)",
                    "category": "security_audit"
                },
                {
                    "phase": "RT1",
                    "task_id": "rt1_robots_fetch",
                    "tool": "curl_robots",
                    "command": f"curl -s -L -k {target_url}/robots.txt",
                    "description": "RT1: Check for robots.txt exclusions",
                    "category": "discovery"
                },
                {
                    "phase": "RT1",
                    "task_id": "rt1_sitemap_fetch",
                    "tool": "curl_sitemap",
                    "command": f"curl -s -L -k {target_url}/sitemap.xml",
                    "description": "RT1: Check for sitemap.xml",
                    "category": "discovery"
                },
                {
                    "phase": "RT1",
                    "task_id": "rt1_nmap_safe",
                    "tool": "nmap_scripts_safe",
                    "command": f"nmap --script=http-title,http-headers,ssl-cert -p 80,443 {target_host}",
                    "description": "RT1: Safe Nmap scripts for HTTP title and headers",
                    "category": "recon"
                }
            ]
        
        # RT2: Enumeration (Iteration 2)
        elif iteration == 2:
            return [
                 {
                    "phase": "RT2",
                    "task_id": "rt2_http_options",
                    "tool": "curl_options",
                    "command": f"curl -X OPTIONS -I -k {target_url}",
                    "description": "RT2: Check allowed HTTP methods",
                    "category": "recon"
                },
                {
                    "phase": "RT2",
                    "task_id": "rt2_admin_head",
                    "tool": "curl_auth_check",
                    "command": f"curl -I -k {target_url}/admin",
                    "description": "RT2: Check for common admin path (HEAD only)",
                    "category": "discovery"
                },
                 {
                    "phase": "RT2",
                    "task_id": "rt2_login_head",
                    "tool": "curl_login_check",
                    "command": f"curl -I -k {target_url}/login",
                    "description": "RT2: Check for common login path (HEAD only)",
                    "category": "discovery"
                },
                {
                    "phase": "RT2",
                    "task_id": "rt2_home_html",
                    "tool": "curl_home_body",
                    "command": f"curl -s -L -k {target_url}/",
                    "description": "RT2: Fetch homepage HTML for JS analysis",
                    "category": "content_analysis"
                }
            ]
            
        # RT3: Weakness Validation (or deeper enumeration)
        elif iteration == 3:
             return [
                 {
                    "phase": "RT3",
                    "task_id": "rt3_ssl_enum",
                    "tool": "nmap_ssl_enum",
                    "command": f"nmap --script=ssl-enum-ciphers -p 443 {target_host}",
                    "description": "RT3: Enumerate SSL ciphers (Safe)",
                    "category": "vuln_scan"
                 },
                 {
                    "phase": "RT3",
                    "task_id": "rt3_sqlmap_forms",
                    "tool": "sqlmap_forms",
                    "command": f"sqlmap -u {target_url} --forms --batch --random-agent --level=1 --risk=1",
                    "description": "RT3: Check for SQL Injection in forms (utilizes discovered_forms_inventory if available)",
                    "category": "active_exploit",
                    "use_discovered_forms": True
                 }
             ]
            
        # Default / Fallback
        return []

    @staticmethod
    def get_task_by_name(name: str, target: str) -> Dict[str, Any]:
        """Retrieve a specific task config by name if needed."""
        # Implementation for specific ad-hoc task retrieval
        pass
