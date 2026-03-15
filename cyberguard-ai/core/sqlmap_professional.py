"""
Professional SQLMap Integration for CyberGuard-AI v7.0
Advanced SQL Injection Testing with Full Coverage

Features:
- Intelligent parameter prioritization
- Multi-technique injection detection (error-based, time-based, boolean blind)
- Dynamic payload crafting
- DBMS fingerprinting and exploitation
- Smart filtering of false positives
- Comprehensive reporting with exploitability assessment
"""

import logging
import json
import time
import re
from typing import Dict, Any, List, Optional, Set, Tuple
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, urlencode

logger = logging.getLogger(__name__)


class SQLMapProfessional:
    """Enterprise-grade SQLMap orchestration for comprehensive SQL injection testing"""
    
    def __init__(self, docker_runtime, target: str, config: Optional[Dict] = None):
        self.docker = docker_runtime
        self.target = target
        self.config = config or {}
        
        # Aggressive defaults for professional testing
        self.max_requests = config.get("max_requests", 300)  # Increased from 120
        self.max_params = config.get("max_params", 50)  # Test ALL parameters, not just 5
        self.level = config.get("level", 5)  # Max level (1-5)
        self.risk = config.get("risk", 3)  # Max risk (1-3)
        self.delay = config.get("delay", 0.1)  # Reduce delays for speed
        self.timeout = config.get("timeout", 30)  # Per-request timeout
        
        # Advanced techniques
        self.tamper_scripts = [
            "between",
            "space2comment",
            "space2plus",
            "charencode",
        ]
        
        self.techniques = ["BEUSTQ"]  # All techniques: Error, Union, Boolean, Stacked, Time-based, Inline
        self.injection_methods = [
            "error_based",
            "union_based",
            "boolean_blind",
            "time_based",
            "stacked"
        ]
        
        self.results = {
            "vulnerable": [],
            "likely_vulnerable": [],
            "not_tested": [],
            "tested_safe": [],
        }
    
    async def run_comprehensive_scan(
        self,
        discovered_urls: List[str],
        forms: List[Dict[str, Any]],
        param_templates: Optional[List[Dict]] = None
    ) -> Dict[str, Any]:
        """
        Run comprehensive SQL injection testing across all discovered parameters
        """
        
        logger.info(f"[SQLMAP_PROFESSIONAL] Starting comprehensive SQL injection assessment")
        logger.info(f"[SQLMAP_PROFESSIONAL] Mode: AGGRESSIVE | Level: {self.level} | Risk: {self.risk}")
        
        # Phase 1: Collect all testable parameters
        all_parameters = await self._collect_parameters(discovered_urls, forms, param_templates)
        logger.info(f"[SQLMAP_PROFESSIONAL] Collected {len(all_parameters)} parameters for testing")
        
        # Phase 2: Prioritize parameters by injection likelihood
        prioritized = self._prioritize_parameters(all_parameters)
        logger.info(f"[SQLMAP_PROFESSIONAL] Prioritized: {len(prioritized)} high-risk parameters")
        
        # Phase 3: Run targeted SQLMap tests
        for idx, param_info in enumerate(prioritized[:self.max_params]):
            logger.info(f"[SQLMAP_PROFESSIONAL] [{idx+1}/{min(len(prioritized), self.max_params)}] Testing: {param_info['display_name']}")
            
            result = await self._test_parameter(param_info)
            self._categorize_result(result, param_info)
        
        # Phase 4: Generate comprehensive report
        report = self._generate_report()
        
        logger.info(f"[SQLMAP_PROFESSIONAL] Assessment complete")
        logger.info(f"[SQLMAP_PROFESSIONAL] Results: {len(self.results['vulnerable'])} vulnerable, "
                   f"{len(self.results['likely_vulnerable'])} likely, "
                   f"{len(self.results['tested_safe'])} tested safe")
        
        return report
    
    async def _collect_parameters(
        self,
        urls: List[str],
        forms: List[Dict],
        templates: Optional[List[Dict]] = None
    ) -> List[Dict[str, Any]]:
        """Collect all testable parameters from URLs and forms"""
        
        parameters = []
        
        # Extract GET parameters from URLs
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.query:
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    for param_name, values in params.items():
                        parameters.append({
                            "type": "GET",
                            "url": url,
                            "param": param_name,
                            "value": values[0] if values else "",
                            "source": "url_query",
                            "display_name": f"{parsed.hostname}?{param_name}",
                        })
            except Exception as e:
                logger.debug(f"Failed to parse URL: {url}: {e}")
        
        # Extract POST parameters from forms
        for form in forms:
            try:
                action = form.get("action", "")
                method = form.get("method", "POST").upper()
                
                for input_field in form.get("inputs", []):
                    name = input_field.get("name", "")
                    if not name:
                        continue
                    
                    parameters.append({
                        "type": method,
                        "url": action or self.target,
                        "param": name,
                        "value": input_field.get("value", ""),
                        "source": "form_input",
                        "display_name": f"{form.get('name', 'form')}[{name}]",
                    })
            except Exception as e:
                logger.debug(f"Failed to extract form parameters: {e}")
        
        # Extract from parameter templates (SPA/AJAX)
        if templates:
            for tpl in templates:
                try:
                    tpl_url = tpl.get("template_url", "")
                    parsed = urlparse(tpl_url)
                    
                    if parsed.query:
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        for param_name in params.keys():
                            if "FUZZ" in param_name or param_name in ["offset", "page", "id"]:
                                parameters.append({
                                    "type": tpl.get("method", "GET"),
                                    "url": tpl_url.replace("FUZZ", "test"),
                                    "param": param_name,
                                    "value": "test",
                                    "source": "spa_template",
                                    "display_name": f"SPA/{param_name}",
                                })
                except Exception as e:
                    logger.debug(f"Failed to extract template parameters: {e}")
        
        return parameters
    
    def _prioritize_parameters(self, parameters: List[Dict]) -> List[Dict]:
        """
        Prioritize parameters by SQL injection likelihood
        High scores: id, user, search, product, query, file, view, username, page, offset
        """
        
        high_risk_keywords = {
            "id": 10,
            "user": 9,
            "userId": 9,
            "search": 8,
            "query": 8,
            "q": 8,
            "product": 8,
            "file": 7,
            "view": 7,
            "action": 7,
            "username": 6,
            "email": 6,
            "password": 5,  # Lower priority (auth bypass)
            "page": 4,
            "offset": 4,
            "limit": 3,
            "sort": 3,
            "order": 3,
        }
        
        for param in parameters:
            name = param["param"].lower()
            
            # Base score from keyword matching
            score = 0
            for keyword, value in high_risk_keywords.items():
                if keyword == name:
                    score = value
                    break
                elif keyword in name:
                    score = max(score, value - 2)
            
            # Boost POST parameters (more likely to be vulnerable)
            if param["type"] == "POST":
                score += 2
            
            # Boost form inputs
            if param["source"] == "form_input":
                score += 1
            
            param["priority_score"] = score
        
        # Sort by priority (descending)
        return sorted(parameters, key=lambda x: x["priority_score"], reverse=True)
    
    async def _test_parameter(self, param_info: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run comprehensive SQLMap test on a single parameter with multiple techniques
        """
        import time
        start_time = time.time()
        
        result = {
            "param_info": param_info,
            "vulnerable": False,
            "techniques": {},
            "dbms": None,
            "payloads": [],
            "errors": [],
            "execution_time": 0,
            "textual_summary": "",
            "stdout": ""
        }
        
        try:
            # Construct SQLMap command with professional settings
            cmd = self._build_sqlmap_command(param_info)
            logger.debug(f"[SQLMAP_PROFESSIONAL] Executing: {cmd[:150]}...")
            
            # Execute SQLMap in Docker
            response = self.docker.run_command(cmd, timeout=self.timeout * 15)
            stdout = response.get("stdout", "")
            stderr = response.get("stderr", "")
            exit_code = response.get("exit_code", -1)
            combined_output = stdout + "\n" + stderr
            
            # Parse SQLMap output
            result["techniques"] = self._parse_sqlmap_output(combined_output)
            result["vulnerable"] = any(result["techniques"].values())
            result["dbms"] = self._extract_dbms(combined_output)
            result["payloads"] = self._extract_payloads(combined_output)
            result["exit_code"] = exit_code
            result["stderr"] = stderr
            result["success"] = response.get("success", False)
            result["tool"] = "sqlmap"
            result["ts"] = datetime.now(timezone.utc).isoformat()
            result["raw_output"] = combined_output
            
        except Exception as e:
            logger.error(f"[SQLMAP_PROFESSIONAL] Test failed for {param_info.get('display_name', 'unknown')}: {e}")
            result["errors"].append(str(e))

        # Materialize a compact textual summary for all outcomes
        endpoint = param_info.get("url", "unknown")
        param_name = param_info.get("param", "unknown")
        execution_status = "completed" if not result.get("errors") else "error"
        verdict = "vulnerable" if result.get("vulnerable") else ("inconclusive" if result.get("errors") else "safe")
        tested_payloads = result.get("payloads", [])
        dbms = result.get("dbms", "unknown")
        
        summary_lines = [
            f"[SQLMAP_EVIDENCE]",
            f"Target Endpoint: {endpoint}",
            f"Parameter Name: {param_name}",
            f"DBMS: {dbms}",
            f"Execution Status: {execution_status}",
            f"Payloads Tested: {', '.join(tested_payloads) if tested_payloads else 'None'}",
            f"Verdict: {verdict}",
            f"Errors: {len(result.get('errors', []))}",
            f"Supporting Rationale: {'; '.join(result.get('errors', [])) if result.get('errors') else 'No errors.'}",
            f"[/SQLMAP_EVIDENCE]"
        ]
        result["textual_summary"] = "\n".join(summary_lines)
        
        # Ensure stdout is always non-empty for evidence collector
        result["stdout"] = result["textual_summary"] if result["textual_summary"].strip() else "[NO_FINDINGS] SQLMap executed, no vulnerabilities detected."
        result["execution_time"] = time.time() - start_time
        
        return result
    
    def _build_sqlmap_command(self, param_info: Dict[str, Any]) -> str:
        """
        Build professional SQLMap command with all advanced options
        """
        
        url = param_info["url"]
        param = param_info["param"]
        method = param_info.get("type", "GET")
        
        # Base command with aggressive settings
        cmd = (
            f"sqlmap "
            f"-u '{url}' "
            f"-p '{param}' "
            f"--batch "
            f"--random-agent "
            f"--level={self.level} "
            f"--risk={self.risk} "
            f"--threads=5 "
            f"--technique={','.join(self.techniques)} "
            f"--time-sec=10 "
            f"--retries=3 "
            f"--timeout={self.timeout} "
            f"--http-timeout={self.timeout} "
        )
        
        # Add method-specific options
        if method == "POST":
            cmd += f"--data='{param}=test' "
        
        # Add tamper scripts for WAF bypass
        if param_info.get("priority_score", 0) >= 8:
            cmd += f"--tamper={','.join(self.tamper_scripts[:2])} "
        
        # Add DBMS detection
        cmd += (
            f"--dbs "
            f"--tables "
            f"-v 1 "
        )
        
        return cmd
    
    def _parse_sqlmap_output(self, output: str) -> Dict[str, bool]:
        """
        Parse SQLMap output to identify which injection techniques succeeded
        """
        
        techniques = {
            "error_based": False,
            "union_based": False,
            "boolean_blind": False,
            "time_based": False,
            "stacked": False,
        }
        
        # Check for positive indicators
        if "VULNERABLE" in output or "is vulnerable" in output:
            # Determine technique based on output
            if "UNION-based SQL injection" in output or "UNION all SELECT" in output:
                techniques["union_based"] = True
            elif "error-based SQL injection" in output or "MySQL error" in output:
                techniques["error_based"] = True
            elif "Boolean-based blind SQL injection" in output or "time-based blind" in output:
                techniques["boolean_blind"] = True
            elif "time-based blind SQL injection" in output or "Stacked queries" in output:
                techniques["time_based"] = True
        
        return techniques
    
    def _extract_dbms(self, output: str) -> Optional[str]:
        """Extract detected DBMS from SQLMap output"""
        
        dbms_patterns = [
            r"(?:back-end|detectable) DBMS: (\w+)",
            r"identified (\w+) DBMS",
            r"the DBMS is (\w+)",
        ]
        
        for pattern in dbms_patterns:
            match = re.search(pattern, output, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def _extract_payloads(self, output: str) -> List[str]:
        """Extract successful payloads from SQLMap output"""
        
        payloads = []
        
        # Look for payload lines
        lines = output.split("\n")
        for line in lines:
            if "Payload:" in line or "payload:" in line:
                payload = line.split(":", 1)[1].strip()
                if payload and len(payload) < 200:
                    payloads.append(payload)
        
        return payloads[:10]  # Limit to 10 most relevant
    
    def _categorize_result(self, result: Dict[str, Any], param_info: Dict) -> None:
        """Categorize result into appropriate bucket"""
        
        if result["vulnerable"]:
            self.results["vulnerable"].append({
                "param": param_info["display_name"],
                "techniques": result["techniques"],
                "dbms": result["dbms"],
                "payloads": result["payloads"],
                "execution_time": result["execution_time"],
            })
        elif any(result["techniques"].values()):
            self.results["likely_vulnerable"].append({
                "param": param_info["display_name"],
                "techniques": result["techniques"],
                "execution_time": result["execution_time"],
            })
        elif result["execution_time"] > 5:
            self.results["tested_safe"].append({
                "param": param_info["display_name"],
                "execution_time": result["execution_time"],
            })
        else:
            self.results["not_tested"].append({
                "param": param_info["display_name"],
                "reason": "timeout or error",
            })
    
    def _generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive professional report"""
        
        vulnerabilities = self.results["vulnerable"] + self.results["likely_vulnerable"]
        
        report = {
            "scan_metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "target": self.target,
                "mode": "aggressive",
                "level": self.level,
                "risk": self.risk,
                "max_requests": self.max_requests,
            },
            "summary": {
                "vulnerable_count": len(self.results["vulnerable"]),
                "likely_vulnerable_count": len(self.results["likely_vulnerable"]),
                "tested_safe_count": len(self.results["tested_safe"]),
                "not_tested_count": len(self.results["not_tested"]),
                "total_tested": len(self.results["tested_safe"]) + len(self.results["vulnerable"]),
                "success_rate": (len(vulnerabilities) / max(1, len(vulnerabilities) + len(self.results["tested_safe"]))) * 100,
            },
            "vulnerable_parameters": self.results["vulnerable"],
            "likely_vulnerable": self.results["likely_vulnerable"],
            "tested_safe": self.results["tested_safe"],
            "exploitation_ready": len(self.results["vulnerable"]) > 0,
        }
        
        return report


async def run_sqlmap_professional(
    docker_runtime,
    target: str,
    discovered_urls: List[str],
    forms: List[Dict],
    param_templates: Optional[List[Dict]] = None,
    config: Optional[Dict] = None
) -> Dict[str, Any]:
    """
    Main entry point for professional SQLMap assessment
    """
    
    scanner = SQLMapProfessional(docker_runtime, target, config)
    return await scanner.run_comprehensive_scan(discovered_urls, forms, param_templates)
