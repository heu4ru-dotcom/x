"""
FuzzingEngine — Targeted parameter testing engine for CyberGuard-AI.

Implements multiple fuzzing strategies:
  - Dictionary fuzzing (common payloads/bypass strings)
  - Mutation fuzzing (via PayloadMutator)
  - Parameter pollution
  - JSON and multipart body fuzzing

Orchestrates sending requests and checking for vulnerability indicators.
"""

import asyncio
import logging
import json
import re
import time
from typing import List, Dict, Any, Optional, Callable
from core.payload_mutator import PayloadMutator
from core.vulnerability_detector import VulnerabilityDetector
from core.attack_models import AttackCandidate, AttackSignal

logger = logging.getLogger(__name__)

class FuzzingEngine:
    """
    Manages fuzzing tasks for specific endpoints and parameters.
    """

    def __init__(self, request_fn: Callable):
        """
        Args:
            request_fn: Async function to send HTTP requests.
                        Must accept (url, method, params, headers, body)
        """
        self._request_fn = request_fn
        self._mutator = PayloadMutator()
        self._detector = VulnerabilityDetector()
        self._max_payloads = 10

    async def fuzz_candidate(self, candidate: AttackCandidate, base_url: str) -> List[AttackSignal]:
        """
        Execute targeted probes for a promoted attack candidate.
        """
        signals = []
        
        # 1. Establish Baseline
        try:
            baseline = await self._send_probe(base_url, candidate.method, candidate.param_name, candidate.location, candidate.sample_value or "1")
            if baseline.get("status"):
                logger.info("RT3_BASELINE_CAPTURE: collected")
            else:
                logger.warning("RT3_BASELINE_CAPTURE: failed (reason: unknown_response)")
        except Exception as e:
            logger.error(f"RT3_BASELINE_CAPTURE: failed (reason: {e})")
            baseline = {"status": 0, "text": "", "headers": {}}
        
        # 2. Run Strategy-Specific Probes
        for atype in candidate.attack_types:
            payloads = self._mutator.get_payloads(atype, count=3)
            for payload in payloads:
                resp = await self._send_probe(base_url, candidate.method, candidate.param_name, candidate.location, payload)
                
                # Analyze Response
                signal = self._analyze_probe_response(candidate, atype, payload, resp, baseline)
                if signal:
                    signals.append(signal)
                    
        return signals

    async def _send_probe(self, url: str, method: str, param: str, location: str, value: str) -> Dict[str, Any]:
        """Helper to send a single probe request."""
        params = {}
        body = None
        
        if location == "query":
            params = {param: value}
        elif location in ("form", "xhr"):
            body = {param: value}
        elif location == "body":
            # For JSON bodies, we might need more complex merging, but for now simple
            body = {param: value}

        try:
            return await self._request_fn(
                url=url,
                method=method,
                params=params,
                body=json.dumps(body) if location == "body" else body,
                headers={"Content-Type": "application/json"} if location == "body" else {}
            )
        except Exception as e:
            logger.debug(f"Probe failed: {e}")
            return {"status": 0, "text": "", "headers": {}, "error": str(e)}

    def _analyze_probe_response(self, candidate: AttackCandidate, atype: str, payload: str, resp: Dict[str, Any], baseline: Dict[str, Any]) -> Optional[AttackSignal]:
        """Detect indicators of vulnerability in probe response."""
        status = resp.get("status", 0)
        text = resp.get("text", "")
        headers = resp.get("headers", {})
        
        reflection_found = payload in text
        error_found = any(err in text.lower() for err in ["sql syntax", "mysql_fetch", "base64_decode", "thrown in", "stack trace"])
        
        # Calculate confidence
        confidence = 0.0
        evidence = ""
        
        if atype == "echo_test" and reflection_found:
            confidence = 0.5
            evidence = "Payload reflected in response body"
        elif atype == "xss" and reflection_found:
            # Check for script tag or similar
            if any(k in text for k in ["<script", "alert(", "onload="]):
                confidence = 0.9
                evidence = "XSS payload reflected with active tags"
            else:
                confidence = 0.6
                evidence = "XSS payload reflected partially"
        elif atype == "sqli":
            if error_found:
                confidence = 0.8
                evidence = "Database error induced by payload"
            elif status != baseline.get("status") and status >= 500:
                confidence = 0.4
                evidence = "Status code changed to 5xx on SQLi payload"
        elif atype == "open_redirect":
            loc = headers.get("Location") or headers.get("location")
            if loc and "google.com" in loc: # Assuming payload used google.com
                confidence = 1.0
                evidence = f"Open redirect confirmed to {loc}"
        elif atype == "path_traversal":
            if "root:x:0:0" in text or "[extensions]" in text:
                confidence = 1.0
                evidence = "Sensitive file content leak detected"

        if confidence > 0.3:
            baseline_text = baseline.get("text", "")
            test_text = resp.get("text", "")
            return AttackSignal(
                candidate_id=candidate.candidate_id,
                payload=payload,
                baseline_status=baseline.get("status", 0),
                test_status=status,
                baseline_len=len(baseline_text) if baseline_text is not None else 0,
                test_len=len(test_text) if test_text is not None else 0,
                baseline_reflected=payload in baseline_text if (payload and baseline_text) else False,
                test_reflected=payload in test_text if (payload and test_text) else False,
                reflection_found=reflection_found,
                error_found=error_found,
                signal_type=atype,
                confidence=confidence,
                evidence=evidence
            )
        return None

    async def fuzz_parameter(
        self, 
        base_url: str, 
        method: str, 
        param_name: str, 
        param_type: str,
        base_params: Dict[str, str] = None,
        vuln_types: List[str] = None
    ) -> List[Dict[str, Any]]:
        """Legacy compatibility method (re-implemented using new logic)."""
        # Map back to new candidate model for internal execution
        from core.attack_models import AttackCandidate
        temp_cand = AttackCandidate(
            candidate_id=f"legacy_{param_name}",
            endpoint=base_url,
            method=method,
            param_name=param_name,
            location=param_type,
            discovery_sources=["legacy_fuzz"],
            source_count=1,
            evidence_count=1,
            confidence="medium",
            high_priority=False,
            attack_types=vuln_types or ["sqli", "xss"],
            preferred_engine="fuzzing_engine",
            sample_value=base_params.get(param_name, "") if base_params else "",
            priority_score=10.0
        )
        signals = await self.fuzz_candidate(temp_cand, base_url)
        # Convert signals back to dicts for legacy consumers
        return [{"type": s.signal_type, "severity": "high" if s.confidence > 0.8 else "medium", "evidence": s.evidence, "payload": s.payload} for s in signals]
