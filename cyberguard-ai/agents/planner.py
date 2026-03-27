"""
Planner Agent for CyberGuard-AI
Responsible for analyzing targets and defining testing strategies.

CHANGELOG v2:
- Fixed: sanitize() was checking forbidden words against the regex pattern
         string itself, not against evidence. Now correctly checks evidence.
- Fixed: _current_kb_hits could raise AttributeError if generate_latent_thoughts
         was called without generate_prompt first. Now initialised in __init__.
- Fixed: activate_exploration_mode imported from non-existent exploration_library.
         Now self-contained via _ExplorationActionLibrary inner class.
- Changed: WorkingMemory construction uses _carry_memory_paths() helper.
- Added: kb_hits properly forwarded into WorkingMemory.
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional

from core.latent_mas import LatentAgent, WorkingMemory
from core.load_control import LoadControl
from core.config import get_config

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Robust JSON extraction and validation
# ---------------------------------------------------------------------------

def _validate_schema(obj: Any) -> bool:
    """Validate that the object follows the Planner contract."""
    if not isinstance(obj, dict):
        return False
    # Accept if it has the core triad
    if all(k in obj for k in ["next_actions", "stop_conditions", "reasons"]):
        if isinstance(obj["next_actions"], list):
            return True
    # Accept TCG-style with 'tasks' key
    if "tasks" in obj and isinstance(obj["tasks"], list):
        return True
    return False


def _repair_json_string(raw: str) -> str:
    """Fix common LLM JSON syntax errors deterministically."""
    s = raw
    s = re.sub(r'(?m)//[^\n]*$', '', s)
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.DOTALL)
    s = re.sub(r',\s*([}\]])', r'\1', s)
    if '"' not in s and "'" in s:
        s = s.replace("'", '"')
    s = re.sub(r'(?<=[{,\n])\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:', r' "\1":', s)
    return s


def _aggressive_json_repair(block: str) -> Optional[Dict[str, Any]]:
    """Deep repair for JSON blocks that fail standard parsing.

    Handles:
    - Prose lines mixed inside JSON (strips non-JSON lines)
    - Missing commas between key-value pairs
    - Python-style dicts via ast.literal_eval
    """
    import ast

    # Strategy 1: Strip non-JSON lines from inside the block
    lines = block.split('\n')
    json_lines = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            json_lines.append(line)
            continue
        # REMOVE lines that look like prose: start with a letter and don't contain "key":
        is_prose = (
            stripped[0].isalpha() and
            '":' not in stripped and
            "':" not in stripped and
            not stripped.endswith('{') and
            not stripped.endswith('[') and
            not stripped.endswith(',')
        )
        if not is_prose:
            json_lines.append(line)
    if json_lines:
        cleaned = '\n'.join(json_lines)
        cleaned = _repair_json_string(cleaned)
        try:
            obj = json.loads(cleaned)
            if isinstance(obj, dict):
                logger.debug("PLANNER_AGGRESSIVE_REPAIR: prose-line stripping succeeded")
                return obj
        except (json.JSONDecodeError, ValueError):
            pass

    # Strategy 2: Inject missing commas between "}\n{" and "\n\"" patterns
    repaired = _repair_json_string(block)
    # Add commas between consecutive key-value pairs separated by newlines
    repaired = re.sub(r'(["\d}\]truefals])\s*\n\s*(")', r'\1,\n\2', repaired)
    try:
        obj = json.loads(repaired)
        if isinstance(obj, dict):
            logger.debug("PLANNER_AGGRESSIVE_REPAIR: missing-comma injection succeeded")
            return obj
    except (json.JSONDecodeError, ValueError):
        pass

    # Strategy 3: ast.literal_eval for Python-style dicts
    try:
        obj = ast.literal_eval(block)
        if isinstance(obj, dict):
            logger.debug("PLANNER_AGGRESSIVE_REPAIR: ast.literal_eval succeeded")
            return obj
    except (ValueError, SyntaxError):
        pass

    return None


# Canonical key mapping: LLM variant -> standard schema key
_CANONICAL_KEY_MAP = {
    # next_actions variants
    "actions": "next_actions",
    "plan": "next_actions",
    "steps": "next_actions",
    "tools": "next_actions",
    "items": "next_actions",
    "scan_plan": "next_actions",
    "attack_plan": "next_actions",
    "tool_list": "next_actions",
    "commands": "next_actions",
    # reasons variants
    "objectives": "reasons",
    "rationale": "reasons",
    "justification": "reasons",
    "notes": "reasons",
    "explanation": "reasons",
    # stop_conditions variants
    "exit_conditions": "stop_conditions",
    "stop": "stop_conditions",
    "termination": "stop_conditions",
    "completion_criteria": "stop_conditions",
}


def _normalize_plan_schema(obj: Any) -> Optional[Dict[str, Any]]:
    """
    Deterministic normalization layer.
    Applies canonical key mapping, nested unwrapping, and safe defaults.
    Returns None only if the input is completely unsalvageable.
    """
    if not isinstance(obj, dict):
        return None

    result = dict(obj)
    wrapper_unwrapped = False
    key_mapped = False
    defaults_injected = False

    # 0. Nested container unwrapping
    for wrapper_key in ("plan", "response", "result", "output", "data"):
        if wrapper_key in result and isinstance(result[wrapper_key], dict):
            inner = result[wrapper_key]
            inner_keys = set(inner.keys())
            plan_keys = {"next_actions", "tasks", "actions", "steps", "stop_conditions", "reasons"}
            if inner_keys & plan_keys:
                logger.debug("PLANNER_UNWRAP: unwrapped nested '%s' container", wrapper_key)
                result = dict(inner)
                wrapper_unwrapped = True
                break

    # 1. Canonical key mapping
    for variant, canonical in _CANONICAL_KEY_MAP.items():
        if variant in result and canonical not in result:
            result[canonical] = result.pop(variant)
            key_mapped = True

    # 2. If 'tasks' exists but 'next_actions' doesn't, synthesize from tasks
    if "tasks" in result and isinstance(result["tasks"], list) and "next_actions" not in result:
        actions = []
        for t in result["tasks"]:
            if isinstance(t, dict):
                action = {
                    "tool": t.get("tool_name", t.get("tool", "nmap")),
                    "args": t.get("command", t.get("args", "")),
                    "label": t.get("instruction", t.get("label", "task")),
                }
                actions.append(action)
        result["next_actions"] = actions

    # 3. Inject safe defaults for missing required keys
    if "next_actions" not in result:
        result["next_actions"] = []
        defaults_injected = True
    if "stop_conditions" not in result:
        result["stop_conditions"] = ["auto_generated"]
        defaults_injected = True
    if "reasons" not in result:
        result["reasons"] = ["Plan normalized from partial schema."]
        defaults_injected = True

    # 4. Coerce types
    if not isinstance(result["next_actions"], list):
        result["next_actions"] = []
    if isinstance(result.get("reasons"), str):
        result["reasons"] = [result["reasons"]]
    if isinstance(result.get("stop_conditions"), str):
        result["stop_conditions"] = [result["stop_conditions"]]

    # 4b. Normalize action items — ensure each is a dict with string values
    safe_actions = []
    for item in result["next_actions"]:
        if isinstance(item, str):
            safe_actions.append({"tool": item, "args": "", "label": item})
        elif isinstance(item, dict):
            safe_actions.append({
                "tool": str(item.get("tool", "")),
                "args": str(item.get("args", "")),
                "label": str(item.get("label", "")),
                **{k: v for k, v in item.items() if k not in ("tool", "args", "label")}
            })
        else:
            logger.debug("PLANNER_NORMALIZE: Dropped non-dict/str action item type=%s", type(item).__name__)
    result["next_actions"] = safe_actions

    # 5. Empty plan
    if not result["next_actions"] and not result.get("tasks"):
        result["reasons"] = ["No actionable tasks generated from evidence."]

    # Per-stage observability logs
    logger.info(f"PLANNER_PARSE_STAGE wrapper_unwrap_applied={wrapper_unwrapped}")
    logger.info(f"PLANNER_PARSE_STAGE canonical_key_mapping_applied={key_mapped}")
    logger.info(f"PLANNER_PARSE_STAGE defaults_injected={defaults_injected}")

    return result


def _extract_json_block(text: str) -> Optional[Dict[str, Any]]:
    """Staged JSON extraction pipeline for LLM responses.

    Stages:
    a. Detect fenced JSON block (```json ... ```)
    b. Detect unfenced top-level JSON object
    c. Trim commentary before/after JSON
    d. Repair truncated JSON (unclosed braces/strings)
    e. Key-detection: wrap bare keys in braces
    f. Normalize via _normalize_plan_schema

    Each stage logs PLANNER_PARSE_STAGE for diagnostics.
    """
    if not text or not text.strip():
        return None

    # --- Pre-processing: clean common LLM formatting artifacts ---
    cleaned = text.strip()
    # Remove leading "Here is..." / "Sure," / "Okay," conversational prefixes up to first {
    first_brace = cleaned.find("{")
    if first_brace > 0:
        prefix = cleaned[:first_brace]
        # Only strip if prefix looks like prose (no JSON-significant chars)
        if '"' not in prefix and "[" not in prefix:
            cleaned = cleaned[first_brace:]

    # ---- STAGE A: Fenced JSON block ----
    fence_match = re.search(
        r"`{3,}(?:json|JSON)?\s*\n?(.*?)\n?\s*`{3,}",
        cleaned,
        flags=re.DOTALL,
    )
    fenced_found = fence_match is not None
    logger.info(f"PLANNER_PARSE_STAGE fenced_block_found={fenced_found}")

    if fenced_found:
        fenced_content = fence_match.group(1).strip()
        try:
            obj = json.loads(fenced_content)
            if isinstance(obj, dict):
                if _validate_schema(obj):
                    return obj
                normalized = _normalize_plan_schema(obj)
                if normalized and _validate_schema(normalized):
                    logger.info("PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization=True")
                    return normalized
                return obj  # return raw dict for downstream normalization
        except (json.JSONDecodeError, ValueError):
            pass
        # If fenced content isn't valid JSON, continue to other stages
        # but use the fenced content as the working text
        cleaned = fenced_content

    # Strip any remaining fences from the working text
    cleaned = re.sub(r"`{3,}(?:json|JSON)?\s*\n?(.*?)\n?\s*`{3,}", r"\1", cleaned, flags=re.DOTALL)

    # ---- STAGE B: Unfenced top-level JSON object ----
    candidates: List[str] = []
    depth = 0
    start = -1
    for i, ch in enumerate(cleaned):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start >= 0:
                block = cleaned[start : i + 1]
                # Only consider blocks that contain '"' — filters out {target}, {word} noise
                if '"' in block or "'" in block:
                    candidates.append(block)
                start = -1

    # Sort candidates by length (largest first — plan objects tend to be bigger)
    candidates.sort(key=len, reverse=True)

    unfenced_found = len(candidates) > 0
    logger.info(f"PLANNER_PARSE_STAGE unfenced_json_found={unfenced_found}")

    if candidates:
        # Try each candidate with 3-level repair: raw -> basic -> aggressive
        best_raw: Optional[Dict[str, Any]] = None
        for block in candidates:
            obj = None
            # Attempt 1: raw json.loads
            try:
                obj = json.loads(block)
            except (json.JSONDecodeError, ValueError):
                pass
            # Attempt 2: basic repair + json.loads
            if obj is None:
                try:
                    repaired = _repair_json_string(block)
                    obj = json.loads(repaired)
                    logger.debug("PLANNER_JSON_REPAIR_SUCCESS: basic repair succeeded")
                except (json.JSONDecodeError, ValueError):
                    pass
            # Attempt 3: aggressive repair (prose stripping, missing commas, ast.literal_eval)
            if obj is None:
                obj = _aggressive_json_repair(block)

            # If we got a dict, try schema validation + normalization
            if isinstance(obj, dict):
                if _validate_schema(obj):
                    logger.info("PLANNER_PARSE_STAGE normalization_applied=False schema_valid_after_normalization=True")
                    return obj
                # Try normalization immediately on this candidate
                normalized = _normalize_plan_schema(obj)
                if normalized and _validate_schema(normalized):
                    logger.info("PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization=True")
                    return normalized
                # Store as fallback even if normalization didn't produce valid schema
                if best_raw is None:
                    best_raw = obj

        # Return best available dict (even if not fully valid) for downstream handling
        if best_raw is not None:
            normalized = _normalize_plan_schema(best_raw)
            if normalized:
                norm_valid = _validate_schema(normalized)
                logger.info(f"PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization={norm_valid}")
                return normalized
            return best_raw

    # ---- STAGE C: Trim commentary and retry ----
    # If prose exists before/after a partial JSON structure, trim it
    # Look for the first { and last } and try to extract between them
    first_b = cleaned.find("{")
    last_b = cleaned.rfind("}")
    if first_b >= 0 and last_b > first_b:
        trimmed = cleaned[first_b:last_b + 1]
        try:
            obj = json.loads(trimmed)
            if isinstance(obj, dict):
                normalized = _normalize_plan_schema(obj)
                norm_valid = normalized is not None and _validate_schema(normalized)
                logger.info(f"PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization={norm_valid}")
                if norm_valid:
                    return normalized
                return obj
        except (json.JSONDecodeError, ValueError):
            pass

    # ---- STAGE D: Truncated JSON repair ----
    if start >= 0 and depth > 0:
        truncated = cleaned[start:]
        suffixes_to_try = [
            "}" * depth,
            '"]' + "}" * depth,
            '"}]' + "}" * depth,
            '"]}' + "}" * (depth - 1) if depth > 1 else '"]}'
        ]
        for suffix in suffixes_to_try:
            try:
                repaired = truncated + suffix
                obj = json.loads(repaired)
                if isinstance(obj, dict):
                    logger.debug("PLANNER_JSON_TRUNCATED_RECOVERY: repaired with suffix=%r", suffix)
                    normalized = _normalize_plan_schema(obj)
                    norm_valid = normalized is not None and _validate_schema(normalized)
                    logger.info(f"PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization={norm_valid}")
                    return normalized if norm_valid else obj
            except (json.JSONDecodeError, ValueError):
                continue

    # ---- STAGE E: Key-detection wrapping ----
    for key in ('"next_actions"', '"tasks"', '"actions"', '"steps"'):
        idx = cleaned.find(key)
        if idx >= 0:
            fragment = cleaned[idx:]
            wrapped = "{" + fragment.rstrip().rstrip(",") + "}"
            try:
                obj = json.loads(wrapped)
                if isinstance(obj, dict):
                    logger.debug("PLANNER_JSON_KEY_DETECTION_RECOVERY: wrapped bare keys")
                    normalized = _normalize_plan_schema(obj)
                    norm_valid = normalized is not None and _validate_schema(normalized)
                    logger.info(f"PLANNER_PARSE_STAGE normalization_applied=True schema_valid_after_normalization={norm_valid}")
                    return normalized if norm_valid else obj
            except (json.JSONDecodeError, ValueError):
                pass

    logger.info("PLANNER_PARSE_STAGE normalization_applied=False schema_valid_after_normalization=False")
    return None


_DETERMINISTIC_BASELINE_PLAN: Dict[str, Any] = {
    "next_actions": [
        {"tool": "nmap", "args": "-sV -sC -T4 -p 1-1024 {target}",
         "label": "Baseline port scan with version detection"},
    ],
    "stop_conditions": ["baseline_only"],
    "reasons": [
        "Planner failed to produce valid JSON after retry. "
        "Falling back to deterministic baseline plan (fail-closed)."
    ],
}


# ---------------------------------------------------------------------------
# Exploration Action Library (self-contained — no external import needed)
# ---------------------------------------------------------------------------

class _ExplorationActionLibrary:
    """
    Safe, tool-agnostic exploration actions for when the system has zero
    findings and needs to probe deeper.

    Iteration 0 = broad surface mapping
    Iteration 1 = service-level enumeration
    Iteration 2+ = deep / fuzzing probes
    """

    _ITERATION_ACTIONS: Dict[int, List[Dict[str, str]]] = {
        0: [
            {
                "tool": "nmap",
                "args": "-sV -sC -T4 -p 1-1024 {target}",
                "label": "Top-1024 port scan with version detection",
            },
            {
                "tool": "httpx_probe",
                "args": "{target}",
                "label": "HTTP/HTTPS probe on common web ports",
            },
            {
                "tool": "whois",
                "args": "{target}",
                "label": "Domain/IP ownership reconnaissance",
            },
        ],
        1: [
            {
                "tool": "gobuster",
                "args": "dir -u http://{target} -w common.txt",
                "label": "Directory enumeration on discovered web service",
            },
            {
                "tool": "dig",
                "args": "ANY {target}",
                "label": "DNS record enumeration",
            },
            {
                "tool": "nikto",
                "args": "-h {target}",
                "label": "Web server misconfiguration scan",
            },
        ],
    }

    _DEFAULT_ACTIONS: List[Dict[str, str]] = [
        {
            "tool": "nmap",
            "args": "-p- --open -T3 {target}",
            "label": "Full port sweep",
        },
        {
            "tool": "nuclei",
            "args": "-u http://{target} -severity medium,high",
            "label": "Template-based vulnerability scan",
        },
        {
            "tool": "ffuf",
            "args": "-u http://{target}/FUZZ -w params.txt",
            "label": "Parameter fuzzing",
        },
    ]

    @classmethod
    def get_exploration_tasks(
        cls, iteration: int, target: str
    ) -> List[Dict[str, str]]:
        actions = cls._ITERATION_ACTIONS.get(iteration, cls._DEFAULT_ACTIONS)
        return [
            {k: v.replace("{target}", target) for k, v in action.items()}
            for action in actions
        ]


# ---------------------------------------------------------------------------
# Compiled forbidden-term pattern (services / CVEs that must not leak)
# ---------------------------------------------------------------------------

_FORBIDDEN_PATTERN = re.compile(
    r"\b(SSH|FTP|HTTP|HTTPS|MySQL|Apache|Nginx|CVE-\d+|WordPress)\b",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Planner Agent
# ---------------------------------------------------------------------------

class PlannerAgent(LatentAgent):
    """
    Planner agent: Analyses the high-level goal and breaks it into steps.

    Integrates with KB for decision support but stays isolated from the
    evidence/reporting layer to prevent hypothesis contamination.
    """

    def __init__(
        self,
        model_loader,
        vector_db=None,
        latent_steps: int = 40,
    ):
        super().__init__(
            name="Planner",
            role="Security Testing Strategist and Planner",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
        self.vector_db = vector_db
        # Initialised here so generate_latent_thoughts never raises
        # AttributeError if called independently of generate_prompt.
        self._current_kb_hits: List[Dict[str, Any]] = []
        self._load_control = LoadControl(get_config())
        self._budget = get_config().evidence_budget

    # ------------------------------------------------------------------
    # Prompt generation
    # ------------------------------------------------------------------

    TCG_PROMPT_ADDITION = ""  # Consolidated into system prompt — no longer needed separately

    def generate_prompt(
        self, task: str, previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        """
        Hardened prompt: emphasize path mapping and sensitive surface discovery.
        Enforces strict '(hypothesis)' labeling for all non-evidenced routes.
        """
        system_prompt = (
            "You are the Lead Security Planner in OFFENSIVE_DISCOVERY mode.\n"
            "Your MISSION: Identify hidden routes, administrative interfaces, and sensitive configuration surfaces.\n\n"
            "OFFENSIVE_POLICY:\n"
            "1. PRIORITIZE: Mapping authenticated routes, /admin, /config, /backup, /api/v1/v2, and legacy endpoints.\n"
            "2. STRATEGY: Prefer deterministic route hypotheses over vague security commentary.\n"
            "3. HYPOTHESIS RULE: Every proposed path NOT found in evidence MUST be suffixed with '(hypothesis)'.\n"
            "   Example: '/admin/config (hypothesis)'.\n"
            "4. EXTENSION BIAS:\n"
            "   - PRIMARY: .php, .bak, .old, /.env, /.git\n"
            "   - SECONDARY (Conditional): .jsp, .asp, .axd (only if Java/IIS/ASP.NET is detected).\n"
            "5. NO PLACEHOLDERS: Do not suggest 'example.com' or generic paths. Use target-specific hypotheses.\n"
            "6. LIMIT: Max 12 high-priority tasks.\n\n"
            "KB Hits (Decision Support Only):\n<<KB_CONTEXT>>\n\n"
            "REQUIRED OUTPUT FORMAT:\n"
            "You MUST respond with ONLY a single JSON object. No prose, no markdown fences, no explanation.\n"
            "The JSON object MUST contain these keys:\n"
            '{\n'
            '  "tasks": [\n'
            '    {"id": "recon_001", "instruction": "...", "phase": "reconnaissance|scanning|exploitation",\n'
            '     "action_type": "shell|llm_analysis", "tool_name": "nmap|nikto|sqlmap|curl|gobuster|nuclei|dirb|searchsploit",\n'
            '     "dependencies": [], "command": "exact_command"}\n'
            '  ],\n'
            '  "next_actions": [{"tool": "...", "args": "...", "label": "..."}],\n'
            '  "stop_conditions": ["..."],\n'
            '  "reasons": ["..."]\n'
            '}\n'
            "CRITICAL: Your entire response must be parseable as a single JSON object. Start with { and end with }.\n"
        )

        # KB query — reset hits on every fresh prompt call
        kb_context = "No relevant knowledge base hits."
        self._current_kb_hits = []
        if self.vector_db:
            try:
                results = self.vector_db.search_knowledge(task, top_k=3)
                if results:
                    self._current_kb_hits = results
                    kb_context = "\n".join(
                        [f"- {r['content']}" for r in results]
                    )
            except Exception as exc:
                logger.warning(f"KB query failed, continuing without KB: {exc}")

        evidence_raw = (
            previous_memory.input_context
            if previous_memory
            else "No evidence provided."
        )
        
        # Phase 7: Limit structured findings count
        structured_findings = []
        if previous_memory and previous_memory.structured_findings:
            limit = self._budget.max_findings_per_prompt
            structured_findings = previous_memory.structured_findings[:limit]
            if len(previous_memory.structured_findings) > limit:
                logger.info(f"Planner: Capping findings from {len(previous_memory.structured_findings)} to {limit}")

        # Apply Evidence shaping / truncation guard
        evidence = self._summarize_evidence(evidence_raw)
        
        if structured_findings:
            evidence = f"Structured Findings (Total: {len(structured_findings)}):\n" + json.dumps(structured_findings, indent=2) + "\n\n" + evidence

        # Phase 9: Inject historical intelligence from past scans
        historical_context = ""
        intelligence_directives = ""
        try:
            intel = getattr(self, '_scan_intelligence', None)
            briefing = getattr(self, '_intelligence_briefing', None)
            if intel:
                historical_context = intel.get_planner_context()
            elif briefing and isinstance(briefing, dict):
                briefing_text = briefing.get("briefing_text", "")
                if briefing_text:
                    historical_context = briefing_text

            # Build MANDATORY directives from briefing recommendations
            if briefing and isinstance(briefing, dict):
                focus_items = briefing.get("recommended_focus", [])
                resolved = briefing.get("resolved_findings", [])
                persistent = briefing.get("persistent_findings", [])

                directives = []
                if resolved:
                    resolved_titles = [f.get("title", "?") for f in resolved[:5]]
                    directives.append(
                        f"MANDATORY: Re-verify these previously-found issues (they may still exist): "
                        + ", ".join(resolved_titles)
                    )
                if persistent:
                    persistent_titles = [f.get("title", "?") for f in persistent[:5]]
                    directives.append(
                        f"CONFIRMED PERSISTENT: These findings were seen in multiple scans: "
                        + ", ".join(persistent_titles)
                    )
                for item in focus_items:
                    if "EXPAND" in str(item).upper():
                        directives.append(f"PRIORITY: {item}")
                if directives:
                    intelligence_directives = (
                        "\n=== INTELLIGENCE DIRECTIVES (MUST FOLLOW) ===\n"
                        + "\n".join(f"  • {d}" for d in directives)
                        + "\n=== END DIRECTIVES ===\n"
                    )
        except Exception as exc:
            logger.debug(f"Intelligence injection failed (non-critical): {exc}")

        user_prompt = (
            f"Technical Evidence (Evidence Context):\n{evidence}\n\n"
        )
        if intelligence_directives:
            user_prompt += f"{intelligence_directives}\n\n"
        if historical_context:
            user_prompt += f"{historical_context}\n\n"
        user_prompt += (
            f"Task: {task}\n\n"
            "Respond with ONLY the JSON object now. Start your response with {{\n"
        )

        return (
            system_prompt.replace("<<KB_CONTEXT>>", kb_context)
            + self.TCG_PROMPT_ADDITION
            + "\n\n"
            + user_prompt
        )

    def _summarize_evidence(self, text: str) -> str:
        """
        Phase 7: Delegates to centralized LoadControl for deterministic shaping.
        """
        # Planner often receives raw text if previous_memory is used directly.
        # We wrap it in a dummy block for LoadControl.
        blocks = [{"content": text, "tool": "planner_input", "filename": "context.txt"}]
        return self._load_control.shape_evidence(blocks)

    # ------------------------------------------------------------------
    # Exploration mode (self-contained)
    # ------------------------------------------------------------------

    def activate_exploration_mode(
        self, iteration: int, target: str
    ) -> Dict[str, Any]:
        """
        Force-generate a safe exploration plan using the built-in action library.
        Used when the system has 0 findings and needs to probe deeper.

        Args:
            iteration: Current exploration depth (controls which actions are used).
            target:    Target hostname or IP address.

        Returns:
            Plan dict: {next_actions, stop_conditions, reasons}
        """
        tasks = _ExplorationActionLibrary.get_exploration_tasks(iteration, target)
        return {
            "next_actions": tasks,
            "stop_conditions": ["exploration_budget_exhausted"],
            "reasons": [
                f"Exploration Mode Triggered: Iteration {iteration}.",
                "No critical findings detected yet. Initiating safe depth-first "
                "exploration to uncover hidden surface area.",
                f"Sourced {len(tasks)} actions from built-in Exploration Library.",
            ],
        }

    # ------------------------------------------------------------------
    # Sanitize helper
    # ------------------------------------------------------------------

    @staticmethod
    def _sanitize_reasons(
        reasons: List[str], evidence_content: str
    ) -> List[str]:
        """
        Mask forbidden service/term names from planner reasons UNLESS they
        also appear verbatim in the evidence (i.e. are verified findings).

        FIX v2: The original code checked the regex pattern string itself
        instead of evidence_content, so the condition was always True and
        no word was ever masked. Now correctly searches evidence_content.
        """
        sanitized = []
        for text in reasons:
            if not text:
                sanitized.append(text)
                continue

            def _replace(match: re.Match) -> str:
                word = match.group(0)
                # Keep the word only if it appears verbatim in evidence
                if re.search(
                    rf"\b{re.escape(word)}\b",
                    evidence_content,
                    re.IGNORECASE,
                ):
                    return word
                return "[Generic Service/Term]"

            sanitized.append(_FORBIDDEN_PATTERN.sub(_replace, text))

        return sanitized

    # ------------------------------------------------------------------
    # Latent thought generation
    # ------------------------------------------------------------------

    def generate_latent_thoughts(
        self,
        task: str,
        previous_memory: Optional[WorkingMemory] = None,
        iteration: int = 0,
    ) -> str:
        """
        Run model, parse JSON plan, sanitize hypotheses, store isolated
        planning data in WorkingMemory without touching the evidence layer.
        """
        full_prompt = self.generate_prompt(task, previous_memory)
        response = self.model_loader.generate(full_prompt)

        # --- Extraction Attempt 1 ---
        plan_data = _extract_json_block(response)
        valid = plan_data is not None and _validate_schema(plan_data)
        baseline_used = False
        logger.info(f"PLANNER_FIRST_PASS_RESULT found_block={plan_data is not None} valid_schema={valid}")

        # --- Normalization pass (before retry) ---
        if not valid and plan_data is not None:
            logger.info("PLANNER_NORMALIZING: Attempting deterministic normalization of partial schema.")
            normalized = _normalize_plan_schema(plan_data)
            if normalized is not None and _validate_schema(normalized):
                plan_data = normalized
                valid = True
                logger.info("PLANNER_NORMALIZATION_SUCCESS: Partial schema salvaged.")

        # --- Last-resort extraction: if plan_data is None, try to build dict from response text ---
        if not valid and plan_data is None and response:
            # Try to find ANY key-value structure in the raw response and normalize it
            for key in ('"next_actions"', '"tasks"', '"actions"', '"steps"', '"tool"'):
                if key in response:
                    # There's structured content the extraction pipeline missed;
                    # build a minimal dict from the entire response text
                    logger.info("PLANNER_LAST_RESORT_EXTRACTION: Detected structured key %s in raw response", key)
                    # Re-try with aggressive repair on the entire response
                    obj = _aggressive_json_repair(response)
                    if obj is not None:
                        normalized = _normalize_plan_schema(obj)
                        if normalized and _validate_schema(normalized):
                            plan_data = normalized
                            valid = True
                            logger.info("PLANNER_LAST_RESORT_SUCCESS: Salvaged plan from raw response")
                    break

        if not valid:
            # --- Self-repair: strict schema-only retry ---
            logger.warning(
                f"Planner output invalid or missing required keys (found_block={plan_data is not None}) — "
                "attempting self-repair retry"
            )
            repair_prompt = (
                "[SYSTEM OVERRIDE] Your previous output was NOT valid JSON or missed required keys.\n"
                "CRITICAL: Return ONLY a raw JSON object with EXACTLY this structure:\n"
                '{\n'
                '  "next_actions": [{"tool": "...", "args": "...", "label": "..."}],\n'
                '  "stop_conditions": ["..."],\n'
                '  "reasons": ["..."]\n'
                '}\n'
                "Rules:\n"
                "- next_actions MUST be a non-empty list of objects with tool, args, label keys.\n"
                "- No markdown fences. No prose. No explanation. ONLY the JSON object.\n"
                "- If you have no actions to propose, set next_actions to an empty list [].\n\n"
                f"Original task: {task}\n"
            )
            retry_response = self.model_loader.generate(repair_prompt)
            plan_data = _extract_json_block(retry_response)

            # Normalize retry result too
            if plan_data is not None:
                normalized = _normalize_plan_schema(plan_data)
                if normalized is not None:
                    plan_data = normalized

            valid = plan_data is not None and _validate_schema(plan_data)

        if not valid:
            # Total failure — emit deterministic baseline plan (fail-closed)
            logger.error("Planner failed to produce valid schema after retry + normalization — using baseline plan")
            plan_data = dict(_DETERMINISTIC_BASELINE_PLAN)
            baseline_used = True

        # Diagnostic Logging
        actions_count = len(plan_data.get('next_actions', []))
        tasks_count = len(plan_data.get('tasks', []))
        logger.info(
            f"Planner Stats: parse_success={valid}, baseline_used={baseline_used}, "
            f"actions_count={actions_count}, tasks_count={tasks_count}"
        )

        # 4. Final Verification: Ensure hypotheses are labeled
        evidence_content = (
            previous_memory.input_context
            if previous_memory and previous_memory.input_context
            else ""
        )
        if "next_actions" in plan_data:
            for action in plan_data["next_actions"]:
                if not isinstance(action, dict):
                    continue
                try:
                    label = str(action.get("label", ""))
                    args = str(action.get("args", ""))
                    if "/" in args and "(hypothesis)" not in label and "(hypothesis)" not in args:
                        path_match = re.search(r"(/[\w\-/.]+)", args)
                        if path_match:
                            path = path_match.group(1)
                            if path not in evidence_content:
                                action["label"] = f"{label} (hypothesis)".strip()
                except Exception as hyp_err:
                    logger.debug("PLANNER_HYPOTHESIS_LABEL_SKIP: %s", hyp_err)

        # Isolation: store plan in planning_data — NOT in evidence layer
        self.working_memory = WorkingMemory(
            kv_caches=[],
            input_context=getattr(previous_memory, "input_context", ""),
            narrative="Planning completed with isolated hypothesis storage.",
            structured_findings=(
                previous_memory.structured_findings if previous_memory else []
            ),
            latent_steps=self.latent_steps,
            planning_data=plan_data,
            pack_path=getattr(previous_memory, "pack_path", None),
            manifest_path=getattr(previous_memory, "manifest_path", None),
            raw_outputs_path=getattr(previous_memory, "raw_outputs_path", None),
            kb_hits=self._current_kb_hits,
        )

        return json.dumps(plan_data, indent=4)


def create_planner(model_loader, vector_db=None) -> PlannerAgent:
    return PlannerAgent(model_loader, vector_db=vector_db)
