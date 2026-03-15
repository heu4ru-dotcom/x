"""
Semantic Adapter for CyberGuard-AI.

Uses a local LLM (Ollama) to automatically parse unknown tool outputs
into structured Observations. Acts as a fallback when no manual
ToolAdapter exists for a given security tool.

This adapter does NOT replace manual adapters (nmap, curl, sqlmap) —
it only activates for tools without a dedicated adapter.
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set

from core.tool_adapters.base import ToolAdapter
from core.observations import ObservationType, create_observation

logger = logging.getLogger(__name__)

# Valid observation types the LLM is allowed to produce
_ALLOWED_TYPES = {t.value for t in ObservationType}

# System prompt for the LLM — instructs it to return structured JSON only
_SYSTEM_PROMPT = """You are a security tool output parser. Convert the raw tool output below into a JSON array of observations.

Each observation MUST have these exact fields:
{
  "type": "PORT_OPEN|HTTP_STATUS|VULNERABLE_PARAMETER|DBMS_FINGERPRINT|PATH_DISCOVERED|SERVICE_BANNER|HTTP_HEADER|ROBOTS_RULE|PARAM_DISCOVERED",
  "subject": "<target or service identifier>",
  "key": "<what was found>",
  "value": "<the actual value>",
  "line_number": <approximate line number in the output>
}

RULES:
1. Return ONLY a JSON array. No explanation, no markdown, no code fences.
2. Only extract facts that are explicitly stated in the output.
3. Do NOT invent, guess, or hallucinate any information.
4. If the output contains no security-relevant findings, return an empty array: []
5. Keep values short and factual.
"""


class SemanticAdapter(ToolAdapter):
    """
    LLM-powered fallback adapter for unknown security tools.
    
    Uses the project's ModelLoader (Ollama backend) to parse raw tool
    output into Observation dicts. Falls back gracefully if the LLM is
    unavailable or returns invalid output.
    """

    def __init__(self, model_loader=None):
        self._model_loader = model_loader

    @property
    def name(self) -> str:
        return "semantic"

    def set_model_loader(self, loader) -> None:
        """Inject the model loader (called by tools.py at registration time)."""
        self._model_loader = loader

    def prepare(self, context: Dict[str, Any]) -> Dict[str, Any]:
        # Semantic adapter doesn't prepare commands — it only parses output
        return context

    def execute(self, runtime, prepared: Dict[str, Any]) -> Dict[str, Any]:
        # Execution is handled by the caller
        pass

    def parse(
        self,
        pack_dir: str,
        raw_path: str,
        stdout: str,
        target_host: str = "",
    ) -> List[Dict[str, Any]]:
        """
        Parse raw tool output using LLM inference.
        
        Args:
            pack_dir: Evidence pack directory.
            raw_path: Relative path to the raw output file.
            stdout: The raw tool output text.
            target_host: Optional target hostname for observation metadata.
        
        Returns:
            List of validated observation dicts.
        """
        if not self._model_loader:
            logger.warning("[SEMANTIC] No model_loader available. Skipping semantic parsing.")
            return []

        # Truncate very long outputs to avoid token overflow
        max_chars = 4000
        truncated = stdout[:max_chars]
        if len(stdout) > max_chars:
            truncated += f"\n\n[... truncated {len(stdout) - max_chars} chars ...]"

        prompt = f"{_SYSTEM_PROMPT}\n\n--- RAW TOOL OUTPUT ---\n{truncated}\n--- END ---"

        try:
            response = self._model_loader.generate(prompt, max_tokens=2000)
        except Exception as e:
            logger.error(f"[SEMANTIC] LLM generation failed: {e}")
            return []

        # Extract JSON from response (handle LLM wrapping it in markdown fences)
        observations = self._parse_llm_response(response, raw_path, target_host)
        logger.info(f"[SEMANTIC] Parsed {len(observations)} observations from LLM output")
        return observations

    def _parse_llm_response(
        self,
        response: str,
        raw_path: str,
        target_host: str,
    ) -> List[Dict[str, Any]]:
        """
        Extract and validate observations from the LLM's text response.
        Handles common LLM output quirks (markdown fences, extra text).
        """
        # Strip markdown code fences if present
        cleaned = response.strip()
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

        # Try to find a JSON array in the response
        try:
            raw_list = json.loads(cleaned)
        except json.JSONDecodeError:
            # Fallback: try to find [...] anywhere in the text
            match = re.search(r"\[.*\]", cleaned, re.DOTALL)
            if match:
                try:
                    raw_list = json.loads(match.group(0))
                except json.JSONDecodeError:
                    logger.warning("[SEMANTIC] Failed to parse LLM response as JSON")
                    return []
            else:
                logger.warning("[SEMANTIC] No JSON array found in LLM response")
                return []

        if not isinstance(raw_list, list):
            logger.warning(f"[SEMANTIC] LLM returned {type(raw_list).__name__}, expected list")
            return []

        validated: List[Dict[str, Any]] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue

            obs_type_str = item.get("type", "")
            if obs_type_str not in _ALLOWED_TYPES:
                logger.debug(f"[SEMANTIC] Skipping unknown type: {obs_type_str}")
                continue

            try:
                obs = create_observation(
                    obs_type=ObservationType(obs_type_str),
                    subject=str(item.get("subject", "")),
                    key=str(item.get("key", "")),
                    value=str(item.get("value", "")),
                    file_path=raw_path,
                    line_start=int(item.get("line_number", 1)),
                    line_end=int(item.get("line_number", 1)),
                    target_host=target_host,
                )
                if obs:
                    validated.append(obs)
            except (ValueError, TypeError) as e:
                logger.debug(f"[SEMANTIC] Observation creation failed: {e}")
                continue

        return validated

    def supported_observation_types(self) -> Set[str]:
        """Semantic adapter can potentially produce any observation type."""
        return _ALLOWED_TYPES
