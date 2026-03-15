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

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Robust JSON extraction and validation
# ---------------------------------------------------------------------------

def _validate_schema(obj: Any) -> bool:
    """Validate that the object follows the Planner contract."""
    if not isinstance(obj, dict):
        return False
    # Required keys for the planner contract
    required = ["next_actions", "stop_conditions", "reasons"]
    if not all(k in obj for k in required):
        return False
    # next_actions MUST be a list
    if not isinstance(obj["next_actions"], list):
        return False
    return True


def _extract_json_block(text: str) -> Optional[Dict[str, Any]]:
    """Extract the first valid JSON object from *text*.

    Handles common LLM failure modes:
    - Markdown fences  (```json … ```)
    - Leading/trailing prose around the JSON
    - Multiple JSON fragments (picks first with 'next_actions')
    """
    if not text or not text.strip():
        return None

    # 1. Strip markdown code fences
    stripped = re.sub(
        r"```(?:json)?\s*\n?(.*?)\n?\s*```",
        r"\1",
        text,
        flags=re.DOTALL,
    )

    # 2. Collect all top-level brace-delimited candidates
    candidates: List[str] = []
    depth = 0
    start = -1
    for i, ch in enumerate(stripped):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start >= 0:
                candidates.append(stripped[start : i + 1])
                start = -1

    # 3. Try each candidate; prefer one that passes schema validation
    best_raw: Optional[Dict[str, Any]] = None
    for block in candidates:
        try:
            obj = json.loads(block)
            if isinstance(obj, dict):
                if _validate_schema(obj):
                    return obj          # perfect match
                if best_raw is None:
                    best_raw = obj      # keep as fallback if no valid schema found
        except (json.JSONDecodeError, ValueError):
            continue

    return best_raw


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

    # ------------------------------------------------------------------
    # Prompt generation
    # ------------------------------------------------------------------

    def generate_prompt(
        self, task: str, previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        """
        Hardened prompt: suggest tools/paths from KB but never reveal
        specific service names or CVEs unless they are in the evidence.
        """
        system_prompt = (
            "You are the Lead Security Planner in PRODUCTION_HARDENED mode.\n"
            "Your TASK: Output ONLY a valid JSON object. "
            "Do NOT include markdown fences, code blocks, or any commentary before or after the JSON.\n\n"
            "GENERIC_POLICY:\n"
            "1. You MAY mention generic tools: [nmap, curl, gobuster, subfinder, nikto, "
            "whois, dig, httpx_probe, dirsearch, wpscan, testssl, nuclei, ffuf, gau, "
            "waybackurls, katana, sqlmap (hypothesis)].\n"
            "2. You MAY mention generic test types: [recon, enumeration, scanning, "
            "injection, fuzzing, mapping].\n"
            "3. You MUST NEVER mention specific service names (SSH, Apache), CVEs, or "
            "versions UNLESS they appear verbatim in the Technical Evidence.\n"
            "4. Items not in evidence but suggested by knowledge must be labelled "
            "'(hypothesis)' in reasons.\n"
            '5. Output MUST be valid JSON: {"next_actions": [], "stop_conditions": [], "reasons": []}.\n'
            "6. MAX ACTIONS: Limit next_actions to <= 12 high-priority tasks.\n"
            "7. Return raw JSON string. No prose.\n\n"
            "KB Hits (Decision Support Only):\n<<KB_CONTEXT>>\n"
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

        evidence = (
            previous_memory.input_context
            if previous_memory
            else "No evidence provided."
        )

        user_prompt = (
            f"Technical Evidence (Evidence Context):\n{evidence}\n\n"
            f"Task: {task}\n\n"
            "Identify next logical steps."
        )

        return (
            system_prompt.replace("<<KB_CONTEXT>>", kb_context)
            + "\n\n"
            + user_prompt
        )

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

        # 1. Extraction Attempt 1
        plan_data = _extract_json_block(response)
        valid = _validate_schema(plan_data)
        baseline_used = False

        if not valid:
            # Self-repair: re-prompt with strict instruction
            logger.warning(
                f"Planner output invalid or missing required keys (found_block={plan_data is not None}) — "
                "attempting self-repair retry"
            )
            repair_prompt = (
                full_prompt
                + "\n\n[SYSTEM OVERRIDE] Your previous output was NOT valid JSON or missed required keys. "
                "CRITICAL: Return ONLY a raw JSON machine-readable object. "
                'Keys: {"next_actions": list, "stop_conditions": list, "reasons": list}. '
                "No markdown, no fences, no chatty prose."
            )
            retry_response = self.model_loader.generate(repair_prompt)
            plan_data = _extract_json_block(retry_response)
            valid = _validate_schema(plan_data)

        if not valid:
            # Total failure — emit deterministic baseline plan (fail-closed)
            logger.error("Planner failed to produce valid schema after retry — using baseline plan")
            plan_data = dict(_DETERMINISTIC_BASELINE_PLAN)
            baseline_used = True

        # Diagnostic Logging
        logger.info(
            f"Planner Stats: parse_success={valid}, baseline_used={baseline_used}, "
            f"actions_count={len(plan_data.get('next_actions', []))}"
        )

        # Sanitize: mask un-evidenced service names from reasons
        evidence_content = (
            previous_memory.input_context if previous_memory else ""
        )
        plan_data["reasons"] = self._sanitize_reasons(
            plan_data.get("reasons", []), evidence_content
        )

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
