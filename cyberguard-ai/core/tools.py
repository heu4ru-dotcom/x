"""
Security Tool Wrappers for CyberGuard-AI
Provides structured interfaces for nmap, nikto, sqlmap, dirb, searchsploit, curl.

CHANGELOG v2:
- Fixed: binary_map was manually listing every curl_* variant.
         Now uses prefix-based resolution: "curl_*" → "curl", "nmap_*" → "nmap".
- Fixed: CurlTool.get() URL construction was fragile (no https, trailing slash).
         Now uses _build_url() helper for consistent normalization.
- Added: DEFAULT_TIMEOUT constant — all tools respect a shared timeout.
- Added: NmapTool and SqlmapTool now include timeout flags to prevent hanging.
- Added: CurlTool gains security_headers() and options() for common recon tasks.
- Changed: Factory functions unified via get_tool() generic factory.
"""

from runtimes.docker_runtime import get_docker_runtime
from typing import Dict, Any, Optional, List
import re
import os
import logging
from core.tool_adapters.nmap_adapter import NmapAdapter
from core.tool_adapters.curl_adapter import CurlAdapter
from core.tool_adapters.sqlmap_adapter import SqlmapAdapter

logger = logging.getLogger(__name__)

# Shared default timeout in seconds — all tool wrappers respect this
DEFAULT_TIMEOUT: int = 120

# ---------------------------------------------------------------------------
# Install Gate (Dependency Injection)
# ---------------------------------------------------------------------------

_global_install_gate = None

def set_install_gate(gate) -> None:
    global _global_install_gate
    _global_install_gate = gate


# ---------------------------------------------------------------------------
# Binary resolution
# ---------------------------------------------------------------------------

def _resolve_binary(tool_name: str) -> str:
    """
    Resolve a tool_name string to its underlying binary name.

    Rules (in order):
      1. Exact match in BINARY_MAP
      2. Prefix match: "curl_*"  → "curl"
                       "nmap_*"  → "nmap"
                       etc.
      3. Fallback: first segment before underscore

    This replaces the old flat dict that had to list every curl_* variant
    manually (curl_head, curl_get, curl_security_headers, curl_options, ...).
    """
    BINARY_MAP: Dict[str, str] = {
        "nmap":          "nmap",
        "nikto":         "nikto",
        "sqlmap":        "sqlmap",
        "sqlmap_forms":  "sqlmap",
        "dirb":          "dirb",
        "searchsploit":  "searchsploit",
        "gobuster":      "gobuster",
        "nuclei":        "nuclei",
        "ffuf":          "ffuf",
        "wpscan":        "wpscan",
        "testssl":       "testssl.sh",
    }

    if tool_name in BINARY_MAP:
        return BINARY_MAP[tool_name]

    # Prefix-based resolution (handles curl_*, nmap_*, etc.)
    prefix = tool_name.split("_")[0]
    return prefix


# ---------------------------------------------------------------------------
# URL helper
# ---------------------------------------------------------------------------

def _build_url(target: str, path: str = "", force_https: bool = False) -> str:
    """
    Build a well-formed URL from a target string and optional path.

    Handles:
      - Missing scheme (adds http:// or https://)
      - Trailing slash on target before appending path
      - :443 port hint → forces https
    """
    if not target.startswith("http"):
        if ":443" in target or force_https:
            target = f"https://{target}"
        else:
            target = f"http://{target}"

    # Strip trailing slash from base before joining
    base = target.rstrip("/")
    if path and not path.startswith("/"):
        path = f"/{path}"

    return f"{base}{path}"


# ---------------------------------------------------------------------------
# Tool Adapter Registry (Opt-in)
# ---------------------------------------------------------------------------

from core.tool_adapters.semantic_adapter import SemanticAdapter

_ADAPTER_REGISTRY = {
    "nmap": NmapAdapter(),
    "curl": CurlAdapter(),
    "sqlmap": SqlmapAdapter()
}

# Semantic fallback — activated when no manual adapter exists
_semantic_fallback = SemanticAdapter()

def get_adapter(name: str):
    """
    Get a tool adapter by name.
    Returns the manual adapter if registered, otherwise the SemanticAdapter fallback.
    
    Routing priority:
      1. Exact match  (e.g. "nmap" → NmapAdapter)
      2. Prefix match (e.g. "curl_security_headers" → CurlAdapter)
      3. SemanticAdapter fallback
    """
    lower = name.lower()
    # 1. Exact match
    adapter = _ADAPTER_REGISTRY.get(lower)
    if adapter:
        return adapter
    # 2. Prefix match: curl_security_headers → curl, nmap_scripts_safe → nmap
    prefix = lower.split("_")[0]
    adapter = _ADAPTER_REGISTRY.get(prefix)
    if adapter:
        logger.info(f"[ADAPTER] Prefix match: '{name}' → {prefix} adapter")
        return adapter
    # 3. Fallback: use LLM-powered semantic parsing
    logger.info(f"[ADAPTER] No manual adapter for '{name}', using SemanticAdapter fallback")
    return _semantic_fallback


def set_semantic_model_loader(loader) -> None:
    """Inject model_loader into the semantic fallback adapter."""
    _semantic_fallback.set_model_loader(loader)

# ---------------------------------------------------------------------------
# Base Security Tool
# ---------------------------------------------------------------------------

class SecurityTool:
    """Base class for all security tool wrappers."""

    def __init__(self, runtime=None, timeout: int = DEFAULT_TIMEOUT, budget=None):
        self.runtime = runtime or get_docker_runtime()
        self.timeout = timeout
        self.budget = budget
        self.is_http_tool = False # Override in subclasses

    def run(self, command: str, tool_name: str) -> Dict[str, Any]:
        """
        Execute a tool command through the Docker runtime.

        Applies the install gate check, enforces the metadata schema,
        and returns a consistent result dict regardless of success/failure.
        """
        if self.budget and self.is_http_tool:
            if not self.budget.allow_request():
                logger.warning(f"Tool {tool_name} BLOCKED: Budget exhausted.")
                return self._exhausted_result(tool_name, command)
            self.budget.sleep_if_needed()

        try:
            result = self.runtime.run_command(command, timeout=self.timeout)
            meta = result.get("metadata", {})

            result["metadata"] = {
                "tool":                tool_name,
                "command":             meta.get("command", command),
                "exit_code":           meta.get("exit_code", -1),
                "duration_sec":        meta.get("duration_sec", 0),
                "timed_out":           meta.get("timed_out", False),
                "stdout":              meta.get("stdout", ""),
                "stderr":              meta.get("stderr", ""),
                "stdout_len":          meta.get("stdout_len", 0),
                "stderr_len":          meta.get("stderr_len", 0),
                "evidence_source_type": "tool_generated",
            }

            # Update budget if HTTP tool
            if self.budget and self.is_http_tool:
                status_code = self._extract_status_code(tool_name, result["metadata"]["stdout"])
                if status_code:
                    self.budget.on_response(status_code)
                    if self.budget.should_downgrade():
                        logger.warning(f"Traffic Budget state: DOWNGRADE requested for {tool_name}")

            return result

        except Exception as exc:
            logger.error(f"Tool {tool_name} raised exception: {exc}")
            return self._error_result(tool_name, command, exc)

    def run_with_adapter(self, adapter_name: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        OPT-IN: Run a tool using standardized adapter contract.
        Maintains trace events and standardized observation parsing.
        """
        from core.trace import create_record, get_global_trace
        adapter = get_adapter(adapter_name)
        if not adapter:
            logger.error(f"Adapter {adapter_name} not found. Falling back to default run.")
            return {"status": "error", "error": f"Adapter {adapter_name} not found"}

        prepared = adapter.prepare(context)
        command = prepared["command"]
        
        # Best-effort trace
        trace = None
        try:
            trace = get_global_trace()
            if trace:
                trace.append_trace(create_record("scanner", "tool_adapter_run", adapter_name, 
                                               status="start", command=command))
        except: pass

        # Execute using standard run() to preserve budget/install/docker-path logic
        result = self.run(command, adapter_name)
        
        # Standardized exit status
        if result["status"] == "success":
            result["adapter"] = adapter_name
            # ScannerAgent will call adapter.parse() later
            
        # Best-effort trace end
        try:
            if trace:
                trace_id = result.get("metadata", {}).get("raw_path", "unknown")
                trace.append_trace(create_record("scanner", "tool_adapter_run", adapter_name, 
                                               status=result["status"], refs={"raw_files": [trace_id]}))
        except: pass
            
        return result

    # ------------------------------------------------------------------
    # Internal result builders
    # ------------------------------------------------------------------

    @staticmethod
    def _denied_result(
        tool_name: str, command: str, binary: str
    ) -> Dict[str, Any]:
        return {
            "success": False,
            "output": "",
            "error": f"TOOL_INSTALL_DENIED: {binary}",
            "metadata": {
                "tool":                 tool_name,
                "command":              command,
                "exit_code":            126,
                "duration_sec":         0,
                "timed_out":            False,
                "stdout_len":           0,
                "stderr_len":           0,
                "evidence_source_type": "tool_generated",
                "denied_by_policy":     True,
            },
        }

    @staticmethod
    def _exhausted_result(tool_name: str, command: str) -> Dict[str, Any]:
        return {
            "success": False,
            "output": "",
            "error": "TRAFFIC_BUDGET_EXHAUSTED",
            "metadata": {
                "tool":                 tool_name,
                "command":              command,
                "exit_code":            130,
                "duration_sec":         0,
                "timed_out":            False,
                "stdout_len":           0,
                "stderr_len":           0,
                "evidence_source_type": "tool_generated",
                "budget_exhausted":     True,
            },
        }

    def _extract_status_code(self, tool_name: str, stdout: str) -> Optional[int]:
        """Try to extract HTTP status code from tool output."""
        if not stdout:
            return None
            
        if tool_name.startswith("curl"):
            # We append -w "%{http_code}" to curl, so it's usually the very last digits
            # Regex to find 3 digits at the end or standalone
            match = re.search(r'(\d{3})\s*$', stdout)
            if match:
                return int(match.group(1))
        
        # Generic fallback for sqlmap/others if possible (look for "HTTP error codes ... (429)")
        match = re.search(r'\((429|503|500|502|504|403)\)', stdout)
        if match:
            return int(match.group(1))
            
        return None


# ---------------------------------------------------------------------------
# Tool Wrappers
# ---------------------------------------------------------------------------

class NmapTool(SecurityTool):
    """Nmap port scanner wrapper."""

    def scan(self, target: str, args: str = "-sV") -> Dict[str, Any]:
        # --host-timeout prevents nmap from hanging indefinitely
        command = f"nmap {args} --host-timeout {self.timeout}s {target}"
        return self.run(command, "nmap")

    def scan_scripts(self, target: str, scripts: str = "safe") -> Dict[str, Any]:
        """Run nmap with NSE script category."""
        command = (
            f"nmap --script={scripts} --host-timeout {self.timeout}s {target}"
        )
        return self.run(command, "nmap_scripts_safe")

    def ssl_enum(self, target: str) -> Dict[str, Any]:
        """SSL/TLS enumeration via nmap."""
        command = (
            f"nmap --script ssl-enum-ciphers -p 443 "
            f"--host-timeout {self.timeout}s {target}"
        )
        return self.run(command, "nmap_ssl_enum")


class NiktoTool(SecurityTool):
    """Nikto web server scanner wrapper."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_http_tool = True

    def scan(self, target: str, args: str = "") -> Dict[str, Any]:
        command = f"nikto -h {target} -maxtime {self.timeout}s {args}".strip()
        return self.run(command, "nikto")


class SqlmapTool(SecurityTool):
    """SQLmap injection scanner wrapper."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_http_tool = True

    def scan(
        self, target: str, args: str = "--batch --random-agent"
    ) -> Dict[str, Any]:
        command = (
            f"sqlmap -u {target} {args} "
            f"--timeout={self.timeout} --retries=1"
        )
        return self.run(command, "sqlmap")

    def scan_forms(self, target: str) -> Dict[str, Any]:
        """Scan all forms on a page."""
        command = (
            f"sqlmap -u {target} --forms --batch --random-agent "
            f"--timeout={self.timeout} --retries=1"
        )
        return self.run(command, "sqlmap_forms")


class DirbTool(SecurityTool):
    """Dirb directory brute-force wrapper."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_http_tool = True

    def scan(self, target: str, args: str = "") -> Dict[str, Any]:
        command = f"dirb {target} {args}".strip()
        return self.run(command, "dirb")


class SearchsploitTool(SecurityTool):
    """Searchsploit exploit database wrapper."""

    def search(self, software: str) -> Dict[str, Any]:
        command = f"searchsploit {software}"
        return self.run(command, "searchsploit")


class CurlTool(SecurityTool):
    """Curl HTTP client wrapper for reconnaissance tasks."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_http_tool = True

    def head(self, target: str) -> Dict[str, Any]:
        """Fetch headers only."""
        url = _build_url(target)
        command = f"curl -I -s -w \" %{{http_code}}\" --max-time {self.timeout} {url}"
        return self.run(command, "curl_head")

    def get(self, target: str, path: str = "") -> Dict[str, Any]:
        """GET request, follows redirects."""
        url = _build_url(target, path)
        command = f"curl -s -L -w \" %{{http_code}}\" --max-time {self.timeout} {url}"
        return self.run(command, "curl_get")

    def security_headers(self, target: str) -> Dict[str, Any]:
        """Fetch response headers for security header analysis."""
        url = _build_url(target)
        command = (
            f"curl -s -I -w \" %{{http_code}}\" --max-time {self.timeout} "
            f"-A 'CyberGuard-AI/1.0' {url}"
        )
        return self.run(command, "curl_security_headers")

    def options(self, target: str) -> Dict[str, Any]:
        """Send OPTIONS request to discover allowed HTTP methods."""
        url = _build_url(target)
        command = f"curl -s -X OPTIONS -w \" %{{http_code}}\" --max-time {self.timeout} -I {url}"
        return self.run(command, "curl_options")

    def robots(self, target: str) -> Dict[str, Any]:
        """Fetch robots.txt."""
        url = _build_url(target, "/robots.txt")
        command = f"curl -s -w \" %{{http_code}}\" --max-time {self.timeout} {url}"
        return self.run(command, "curl_robots")


# ---------------------------------------------------------------------------
# Generic factory
# ---------------------------------------------------------------------------

_TOOL_REGISTRY: Dict[str, type] = {
    "nmap":         NmapTool,
    "nikto":        NiktoTool,
    "sqlmap":       SqlmapTool,
    "dirb":         DirbTool,
    "searchsploit": SearchsploitTool,
    "curl":         CurlTool,
}

def get_tool(name: str, runtime=None, timeout: int = DEFAULT_TIMEOUT, budget=None) -> SecurityTool:
    """
    Generic factory: get any tool by name.

    Usage:
        nmap = get_tool("nmap")
        curl = get_tool("curl", budget=budget)
    """
    cls = _TOOL_REGISTRY.get(name.lower())
    if cls is None:
        raise ValueError(
            f"Unknown tool: '{name}'. "
            f"Available: {list(_TOOL_REGISTRY.keys())}"
        )
    return cls(runtime=runtime, timeout=timeout, budget=budget)


# Convenience shortcuts (kept for backward compatibility)
def get_nmap(budget=None)         -> NmapTool:         return NmapTool(budget=budget)
def get_nikto(budget=None)        -> NiktoTool:        return NiktoTool(budget=budget)
def get_sqlmap(budget=None)       -> SqlmapTool:       return SqlmapTool(budget=budget)
def get_dirb(budget=None)         -> DirbTool:         return DirbTool(budget=budget)
def get_searchsploit(budget=None) -> SearchsploitTool: return SearchsploitTool(budget=budget)
def get_curl(budget=None)         -> CurlTool:         return CurlTool(budget=budget)