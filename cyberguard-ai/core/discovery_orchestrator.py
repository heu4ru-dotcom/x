"""
Discovery Orchestrator for CyberGuard-AI
Smart Discovery + Knowledge-Driven Enumeration (v2)

[CANONICAL OWNER: parameter_candidates.json, discovery_pipeline_metrics.json]

7-phase discovery with KB integration, auto-install, hard budget per phase,
multi-signal soft-404 detection, scope guard, and contract adapter layer.

PHASES:
  0: Baseline & Fingerprint
  1: HTML Crawl (delegates to existing RouteDiscoveryAgent)
  2: JS & SPA Intelligence + Sourcemap Hunting
  3: Headless Network Harvest (optional)
  4: Intelligent Path Enumeration (optional)
  5: Forms & Params Map
  6: Coverage Consolidation
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Set, Tuple, FrozenSet
from urllib.parse import urljoin, urlparse, urlencode, parse_qs

import requests

from core.parameter_extractor import ParameterExtractor, ParameterCandidate
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# v7.0: Import audit and validation
try:
    from core.audit_trail import AuditTrail
    from core.validation_layer import RigorousValidator, ValidationReport
    from core.multi_vector_analyzer import MultiVectorAnalyzer
    AUDIT_AVAILABLE = True
except ImportError:
    AUDIT_AVAILABLE = False
    logger.warning("Audit/validation modules not available")

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_USER_AGENT = "CyberGuard-AI/3.0 (Discovery Orchestrator; Passive)"

# Allowed tools for auto-install
_INSTALL_ALLOWLIST: FrozenSet[str] = frozenset([
    "playwright", "node", "ffuf", "dirsearch",
    "katana", "gau", "httpx",
])

# URL params to strip during canonicalization
_TRACKING_PARAMS: FrozenSet[str] = frozenset([
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "ref", "source", "mc_cid", "mc_eid",
])

# Static extensions to skip
_STATIC_EXTS: FrozenSet[str] = frozenset([
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".avi", ".pdf", ".zip",
    ".gz", ".tar", ".bz2",
])

# Max query variants per base path (loop guard)
_MAX_QUERY_VARIANTS = 5

# Origin constants
ORIGIN_HTML     = "EVIDENCE_HTML"
ORIGIN_JS       = "EVIDENCE_JS"
ORIGIN_XHR      = "EVIDENCE_XHR"
ORIGIN_ENUM     = "EVIDENCE_ENUM"
ORIGIN_SITEMAP  = "EVIDENCE_SITEMAP"
ORIGIN_ROBOTS   = "EVIDENCE_ROBOTS"
ORIGIN_KB_HINT  = "KB_HINT"

# High-priority params for inventory
_HIGH_PRIORITY_PARAMS: FrozenSet[str] = frozenset([
    "id", "user", "q", "search", "page", "sort", "redirect",
    "next", "url", "file", "path", "token", "cmd", "exec", "view",
])

# JS secrets patterns for suspects
_JS_SECRETS_RE = re.compile(
    r"""(?:api[_-]?key|secret|token|password|auth|credentials)\s*[:=]\s*['"]([^'"]{8,})['"]""",
    re.IGNORECASE,
)

# Sourcemap directive
_SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)')

# ---------------------------------------------------------------------------
# Adaptive Scan Strategy — Technology-specific discovery paths
# ---------------------------------------------------------------------------

_TECH_STRATEGIES: Dict[str, Dict[str, Any]] = {
    "wordpress": {
        "paths": [
            "/wp-json/wp/v2/users", "/wp-json/wp/v2/posts", "/wp-json/wp/v2/pages",
            "/wp-json/wp/v2/categories", "/wp-json/wp/v2/tags", "/wp-json/wp/v2/comments",
            "/wp-json/wp/v2/media", "/wp-json/wp/v2/types", "/wp-json/wp/v2/statuses",
            "/wp-json/wp/v2/taxonomies", "/wp-json/wp/v2/settings",
            "/wp-json/", "/wp-json/oembed/1.0", "/wp-json/wp/v2/search",
            "/xmlrpc.php", "/wp-login.php", "/wp-admin/",
            "/wp-admin/admin-ajax.php", "/wp-admin/install.php",
            "/wp-content/uploads/", "/wp-content/plugins/", "/wp-content/themes/",
            "/wp-includes/", "/wp-cron.php", "/wp-config.php.bak",
            "/readme.html", "/license.txt", "/wp-trackback.php",
            "/?author=1", "/?feed=rss2", "/wp-json/wp/v2/users?per_page=100",
        ],
        "priority_checks": ["wp_user_enum", "xmlrpc_methods", "plugin_enum", "theme_enum"],
        "js_patterns": [r"wp-includes", r"wp-content/plugins", r"wp-emoji"],
    },
    "django": {
        "paths": [
            "/admin/", "/admin/login/", "/admin/logout/",
            "/api/", "/api/v1/", "/api/v2/", "/api/schema/",
            "/static/", "/static/admin/", "/media/",
            "/__debug__/", "/__debug__/sql/", "/__debug__/template/",
            "/accounts/login/", "/accounts/signup/", "/accounts/password/reset/",
            "/sitemap.xml", "/robots.txt", "/.well-known/security.txt",
            "/api/swagger/", "/api/redoc/", "/api/openapi.json",
            "/graphql/", "/graphql/graphiql/",
            "/health/", "/status/", "/metrics/",
            "/django-admin/", "/dj-rest-auth/", "/rest-auth/",
        ],
        "priority_checks": ["debug_mode", "admin_panel", "ssti", "csrf_bypass"],
        "js_patterns": [r"csrfmiddlewaretoken", r"django"],
    },
    "laravel": {
        "paths": [
            "/api/", "/api/user", "/api/login", "/api/register",
            "/storage/", "/storage/logs/", "/vendor/",
            "/telescope/", "/horizon/", "/nova/",
            "/_debugbar/", "/_debugbar/assets/stylesheets",
            "/.env", "/.env.backup", "/.env.local",
            "/config/app.php", "/public/", "/artisan",
            "/storage/framework/sessions/", "/storage/logs/laravel.log",
            "/api/documentation", "/docs/api", "/sanctum/csrf-cookie",
            "/broadcasting/auth", "/oauth/authorize", "/oauth/tokens",
        ],
        "priority_checks": ["debug_bar", "telescope", "env_exposure", "log_exposure"],
        "js_patterns": [r"laravel", r"csrf-token", r"sanctum"],
    },
    "react": {
        "paths": [
            "/_next/data/", "/_next/static/", "/_next/image",
            "/static/js/", "/static/css/", "/static/media/",
            "/manifest.json", "/asset-manifest.json", "/service-worker.js",
            "/api/", "/api/auth/", "/api/users", "/api/config",
            "/.next/", "/build/", "/precache-manifest*.js",
            "/sockjs-node/", "/__nextapi/",
            "/api/auth/session", "/api/auth/signin", "/api/auth/csrf",
            "/_error", "/404", "/500",
        ],
        "priority_checks": ["source_maps", "api_routes", "env_exposure"],
        "js_patterns": [r"__NEXT_DATA__", r"react-dom", r"_app", r"webpack"],
        "force_headless": True,
    },
    "angular": {
        "paths": [
            "/assets/", "/assets/config/", "/assets/i18n/",
            "/api/", "/api/v1/", "/api/config",
            "/ngsw.json", "/ngsw-worker.js", "/manifest.webmanifest",
            "/3rdpartylicenses.txt", "/index.html",
            "/environments/environment.ts", "/environments/environment.prod.ts",
        ],
        "priority_checks": ["source_maps", "api_routes", "config_exposure"],
        "js_patterns": [r"ng-version", r"angular", r"ng-app", r"@angular"],
        "force_headless": True,
    },
    "vue": {
        "paths": [
            "/static/js/", "/static/css/",
            "/api/", "/api/v1/", "/api/config",
            "/manifest.json", "/precache-manifest.js",
            "/.env.local", "/.env.production",
        ],
        "priority_checks": ["source_maps", "api_routes"],
        "js_patterns": [r"vue-router", r"vuex", r"v-bind"],
        "force_headless": True,
    },
    "php": {
        "paths": [
            "/phpinfo.php", "/info.php", "/test.php",
            "/phpmyadmin/", "/pma/", "/myadmin/",
            "/.htaccess", "/.htpasswd", "/php.ini",
            "/server-status", "/server-info",
            "/cgi-bin/", "/cgi-bin/printenv.pl",
            "/config.php", "/config.php.bak", "/config.inc.php",
            "/includes/", "/include/", "/lib/",
            "/uploads/", "/files/", "/tmp/",
            "/database.sql", "/db.sql", "/dump.sql",
            "/composer.json", "/composer.lock",
        ],
        "priority_checks": ["phpinfo_exposure", "phpmyadmin", "config_files", "lfi"],
        "js_patterns": [],
    },
    "asp.net": {
        "paths": [
            "/web.config", "/Web.config",
            "/elmah.axd", "/trace.axd", "/glimpse.axd",
            "/bin/", "/App_Data/", "/App_Code/",
            "/api/", "/api/values", "/api/help",
            "/swagger/", "/swagger/ui", "/swagger/v1/swagger.json",
            "/hangfire/", "/signalr/", "/signalr/hubs",
            "/_vti_bin/", "/_vti_cnf/",
            "/Scripts/", "/Content/", "/Bundles/",
            "/Account/Login", "/Account/Register",
        ],
        "priority_checks": ["elmah_exposure", "web_config", "trace_axd", "viewstate"],
        "js_patterns": [r"__doPostBack", r"__VIEWSTATE", r"aspnetcore"],
    },
    "express": {
        "paths": [
            "/api/", "/api/v1/", "/api/health", "/api/status",
            "/api/users", "/api/auth/login", "/api/auth/register",
            "/api/config", "/api/docs", "/api/swagger.json",
            "/graphql", "/graphql/playground",
            "/socket.io/", "/ws/",
            "/.env", "/package.json", "/node_modules/",
            "/public/", "/uploads/", "/static/",
        ],
        "priority_checks": ["env_exposure", "graphql_introspection", "package_json"],
        "js_patterns": [r"express", r"socket.io"],
    },
    "spring": {
        "paths": [
            "/actuator", "/actuator/health", "/actuator/env", "/actuator/info",
            "/actuator/beans", "/actuator/mappings", "/actuator/configprops",
            "/actuator/metrics", "/actuator/loggers", "/actuator/heapdump",
            "/actuator/threaddump", "/actuator/scheduledtasks",
            "/api/", "/api/v1/", "/api/v2/",
            "/swagger-ui/", "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs",
            "/h2-console/", "/console/",
            "/jolokia/", "/jolokia/list",
            "/trace", "/dump", "/autoconfig",
        ],
        "priority_checks": ["actuator_exposure", "h2_console", "jolokia", "heapdump"],
        "js_patterns": [r"spring", r"thymeleaf"],
    },
}


# ---------------------------------------------------------------------------
# Profile definitions
# ---------------------------------------------------------------------------

@dataclass
class PhaseBudget:
    """Hard limits for a single phase."""
    max_requests: int
    max_seconds: float
    max_new_urls: int
    # Runtime tracking
    requests_used: int = 0
    start_time: float = 0.0
    urls_added: int = 0

    def start(self):
        self.start_time = time.time()

    def allow_request(self) -> bool:
        if self.requests_used >= self.max_requests:
            return False
        if time.time() - self.start_time > self.max_seconds:
            return False
        return True

    def allow_url(self) -> bool:
        return self.urls_added < self.max_new_urls

    def on_request(self):
        self.requests_used += 1

    def on_url(self):
        self.urls_added += 1

    def stop_reason(self) -> Optional[str]:
        if self.requests_used >= self.max_requests:
            return "PHASE_REQUESTS_EXCEEDED"
        if self.start_time and time.time() - self.start_time > self.max_seconds:
            return "PHASE_TIME_EXCEEDED"
        if self.urls_added >= self.max_new_urls:
            return "PHASE_URLS_EXCEEDED"
        return None


# Phase budget profiles: {profile: {phase_num: PhaseBudget_args}}
_PROFILES = {
    "standard": {
        0: (30, 60, 50),
        1: (60, 120, 150),
        2: (80, 180, 200),
        3: (100, 300, 400),
        4: (80, 240, 150),
        5: (40, 120, 50),
        6: (0, 30, 99999),
    },
    "deep": {
        0: (15, 45, 30),
        1: (400, 300, 1500),
        2: (150, 120, 500),
        3: (100, 180, 200),
        4: (500, 300, 500),
        5: (0, 10, 99999),
        6: (0, 10, 99999),
    },
    "insane": {
        0: (20, 60, 50),
        1: (800, 600, 4000),
        2: (300, 180, 1000),
        3: (200, 300, 500),
        4: (2000, 600, 2000),
        5: (0, 10, 99999),
        6: (0, 10, 99999),
    },
}

# Profile-aware config defaults (applied if key is missing/None in config)
_PROFILE_DEFAULTS = {
    "standard": {
        "enable_headless": False,
        "enable_dir_enum": False,
        "max_minutes": 15,
        "max_query_variants": 5,
        "max_urls": 200,
        "depth": 2,
        "max_recursive_rounds": 1,
        "saturation_new_url_pct": 0.05,
    },
    "deep": {
        "enable_headless": True,
        "enable_dir_enum": True,
        "max_minutes": 30,
        "max_query_variants": 10,
        "max_urls": 1500,
        "depth": 3,
        "max_recursive_rounds": 3,
        "saturation_new_url_pct": 0.05,
    },
    "insane": {
        "enable_headless": True,
        "enable_dir_enum": True,
        "max_minutes": 60,
        "max_query_variants": 20,
        "max_urls": 5000,
        "depth": 4,
        "max_recursive_rounds": 5,
        "saturation_new_url_pct": 0.03,
    },
}


def _get_phase_budget(profile: str, phase: int) -> PhaseBudget:
    p = _PROFILES.get(profile, _PROFILES["standard"])
    args = p.get(phase, (0, 10, 99999))
    return PhaseBudget(max_requests=args[0], max_seconds=args[1], max_new_urls=args[2])


# ---------------------------------------------------------------------------
# Soft-404 Detector
# ---------------------------------------------------------------------------

@dataclass
class Soft404Fingerprint:
    """Baseline fingerprint for soft-404 detection."""
    status: int = 0
    content_length_min: int = 0
    content_length_max: int = 0
    body_hash: str = ""
    title: str = ""
    markers: List[str] = field(default_factory=list)
    samples: List[Dict[str, Any]] = field(default_factory=list)


class Soft404Detector:
    """Multi-signal soft-404 detection with tolerance."""

    _RANDOM_PATHS = [
        "/cg_probe_xk7q2m_404_a",
        "/cg_probe_j9h3fn_404_b",
        "/cg_probe_p2w8rv_404_c",
    ]

    _MARKER_WORDS = ["not found", "404", "does not exist", "page not found",
                     "no existe", "nicht gefunden", "introuvable"]

    def __init__(self, session: requests.Session, base_url: str):
        self._session = session
        self._base_url = base_url
        self.fingerprint: Optional[Soft404Fingerprint] = None

    def probe(self) -> Soft404Fingerprint:
        """Send 3 random probes and build baseline fingerprint."""
        statuses, lengths, hashes, titles, all_markers = [], [], [], [], []
        samples = []

        for path in self._RANDOM_PATHS:
            url = urljoin(self._base_url, path)
            try:
                resp = self._session.get(url, timeout=5, allow_redirects=True)
                body = resp.text[:5000]
                body_hash = hashlib.md5(body.encode("utf-8", errors="replace")).hexdigest()
                title_m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                title = title_m.group(1).strip()[:100] if title_m else ""
                markers = [w for w in self._MARKER_WORDS if w in body.lower()]

                statuses.append(resp.status_code)
                lengths.append(len(resp.content))
                hashes.append(body_hash)
                titles.append(title)
                all_markers.extend(markers)

                samples.append({
                    "url": url,
                    "status": resp.status_code,
                    "length": len(resp.content),
                    "hash": body_hash,
                    "title": title,
                    "markers": markers,
                })
            except Exception as e:
                logger.debug(f"Soft-404 probe failed for {url}: {e}")

        if not statuses:
            self.fingerprint = Soft404Fingerprint()
            return self.fingerprint

        # Build consensus fingerprint
        most_common_status = max(set(statuses), key=statuses.count)
        self.fingerprint = Soft404Fingerprint(
            status=most_common_status,
            content_length_min=int(min(lengths) * 0.9) if lengths else 0,
            content_length_max=int(max(lengths) * 1.1) if lengths else 0,
            body_hash=max(set(hashes), key=hashes.count) if hashes else "",
            title=max(set(titles), key=titles.count) if titles else "",
            markers=list(set(all_markers)),
            samples=samples,
        )
        return self.fingerprint

    def classify(self, status: int, content: bytes, body_text: str) -> str:
        """Classify a response as legitimate, soft404_suspect, or soft404_confirmed."""
        if self.fingerprint is None:
            return "legitimate"

        fp = self.fingerprint
        signals = 0

        # Signal 1: Status match
        if status == fp.status and status != 404:
            signals += 1

        # Signal 2: Content length within range
        cl = len(content)
        if fp.content_length_min <= cl <= fp.content_length_max and fp.content_length_max > 0:
            signals += 1

        # Signal 3: Body similarity
        body_prefix = body_text[:5000]
        if fp.body_hash:
            current_hash = hashlib.md5(body_prefix.encode("utf-8", errors="replace")).hexdigest()
            if current_hash == fp.body_hash:
                signals += 1
            elif fp.samples:
                ref_body = fp.samples[0].get("_body_prefix", "")
                if ref_body and SequenceMatcher(None, ref_body, body_prefix).ratio() > 0.85:
                    signals += 1

        # Signal 4: Marker words
        lower_body = body_prefix.lower()
        if any(m in lower_body for m in fp.markers):
            signals += 1

        if signals >= 3:
            return "soft404_confirmed"
        elif signals >= 2:
            return "soft404_suspect"
        return "legitimate"


# ---------------------------------------------------------------------------
# Discovered Endpoint
# ---------------------------------------------------------------------------

@dataclass
class DiscoveredEndpoint:
    url: str
    path: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    origin: str = ORIGIN_HTML
    confidence: str = "medium"
    source_url: str = ""
    kb_assisted: bool = False
    soft404: str = "legitimate"


# ---------------------------------------------------------------------------
# Discovery Orchestrator
# ---------------------------------------------------------------------------

class DiscoveryOrchestrator:
    """
    7-phase Discovery Orchestrator with KB integration, auto-install,
    hard budget per phase, and full output contract.
    """

    def __init__(
        self,
        config,
        collector,
        budget=None,
        vector_db=None,
        install_gate=None,
        runtime=None,
        auth=None,
    ):
        self.config = config
        self.collector = collector
        self.auth = auth
        self.global_budget = budget
        self.vector_db = vector_db
        self.install_gate = install_gate
        self.runtime = runtime

        # ── BULLETPROOF CONFIG ENFORCEMENT ──
        # Read config.yaml directly as authoritative source of truth.
        # This bypasses any stale .pyc, broken merge, or wrong singleton.
        self._enforce_discovery_config()

        # Unified Extraction Engine
        self.extractor = ParameterExtractor()
        self.parameter_results: List[ParameterCandidate] = []

        # Profile
        self.profile = getattr(config.discovery, "profile", "standard") or "standard"
        if self.profile not in _PROFILES:
            self.profile = "standard"

        # Target state
        self.target_url: str = ""
        self.target_host: str = ""
        self.target_scheme: str = "https"

        # Collected data
        self.discovered_urls: Dict[str, DiscoveredEndpoint] = {}   # canonical -> endpoint
        self.discovered_forms: List[Dict] = []
        self.parameter_results: List[ParameterCandidate] = []      # Batch 1 candidates
        self.discovered_assets: List[Dict] = []
        self.sourcemaps_found: List[Dict] = []
        self.js_secrets_suspects: List[Dict] = []
        self.rejected_external: List[str] = []
        self.spa_markers: List[str] = []
        self._phase0_html_body: str = ""  # Stored by Phase 0 for Phase 5 parsing
        self.install_log: List[Dict] = []
        self.kb_updates: List[Dict] = []
        self.phases_completed: List[str] = []
        self.phase_metrics: Dict[str, Dict] = {}

        # Counters
        self._pages_crawled: int = 0
        self._js_urls_count: int = 0
        self._sitemap_count: int = 0
        self._robots_rules: int = 0
        self._dedup_dropped: int = 0
        self._soft404_hits: int = 0

        # Soft-404
        self.soft404: Optional[Soft404Detector] = None
        self.soft404_fingerprint: Optional[Soft404Fingerprint] = None

        # Loop guard: tracks {base_path -> set_of_query_signatures}
        self._query_variants: Dict[str, Set[FrozenSet]] = {}

        # HTTP session
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": _USER_AGENT})
        self._session.verify = False

        # Discovery plan steps (logged to artifact)
        self._plan_steps: List[Dict] = []

        # Stop reason
        self._stop_reason: str = "COMPLETED"
        self._phase_stop_reasons: Dict[str, str] = {}

        # Fingerprint
        self.fingerprint: Dict[str, Any] = {}

        # Adaptive scan strategy (populated after Phase 0)
        self._scan_strategy: Dict[str, Any] = {}

        # Recursive discovery loop
        self._discovery_rounds: int = 0
        self._round_metrics: List[Dict] = []
        self._max_rounds: int = int(getattr(
            config.discovery, "max_recursive_rounds",
            _PROFILE_DEFAULTS.get(self.profile, {}).get("max_recursive_rounds", 1)
        ) or 1)
        self._saturation_pct: float = float(getattr(
            config.discovery, "saturation_new_url_pct",
            _PROFILE_DEFAULTS.get(self.profile, {}).get("saturation_new_url_pct", 0.05)
        ) or 0.05)


        # Config enforcement already handled by _enforce_discovery_config() above

        # Overall timer
        self._max_minutes = getattr(config.discovery, "max_minutes", _PROFILE_DEFAULTS.get(self.profile, {}).get("max_minutes", 15)) or 15
        self._start_time: float = 0.0

        # Policy state (intent vs config)
        self.headless_requested_by_strategy: bool = False
        self.headless_allowed_by_config: bool = getattr(config.discovery, "enable_headless", False)

        # Diagnostic: log effective orchestrator config at init
        p1_budget = _get_phase_budget(self.profile, 1)
        logger.info(
            f"ORCHESTRATOR_INIT profile={self.profile} "
            f"depth={getattr(config.discovery, 'depth', '?')} "
            f"max_urls={getattr(config.discovery, 'max_urls', '?')} "
            f"max_minutes={self._max_minutes} "
            f"max_rounds={self._max_rounds} "
            f"headless={self.headless_allowed_by_config} "
            f"phase1_budget=(reqs={p1_budget.max_requests}, "
            f"secs={p1_budget.max_seconds}, urls={p1_budget.max_new_urls})"
        )

    def _enforce_discovery_config(self):
        """
        Bulletproof config enforcement.
        Reads config.yaml directly as authoritative source and forces
        values onto self.config.discovery. This prevents ANY upstream
        corruption (stale .pyc, broken merge, wrong singleton) from
        causing shallow fallbacks.
        """
        import yaml as _yaml
        from pathlib import Path as _Path

        yaml_path = _Path(__file__).resolve().parents[1] / "config.yaml"
        yaml_discovery = {}

        if yaml_path.exists():
            try:
                with open(yaml_path, "r", encoding="utf-8") as f:
                    raw = _yaml.safe_load(f) or {}
                yaml_discovery = raw.get("discovery", {})
                logger.info(
                    f"CONFIG_FILE_LOADED path={yaml_path} "
                    f"discovery.depth={yaml_discovery.get('depth', '?')} "
                    f"discovery.max_urls={yaml_discovery.get('max_urls', '?')} "
                    f"discovery.topk_params={yaml_discovery.get('topk_params', '?')} "
                    f"discovery.profile={yaml_discovery.get('profile', '?')}"
                )
            except Exception as e:
                logger.error(f"CONFIG_FILE_LOAD_FAILED path={yaml_path}: {e}")
        else:
            logger.warning(f"CONFIG_FILE_NOT_FOUND path={yaml_path}")

        # Enforcement keys: yaml value wins if present and is correct type
        _ENFORCEMENT_KEYS = {
            "depth":              {"type": int, "fallback": 10},
            "max_urls":           {"type": int, "fallback": 5000},
            "topk_params":        {"type": int, "fallback": 25},
            "max_async_workers":  {"type": int, "fallback": 12},
            "enable_headless":    {"type": bool, "fallback": True},
            "profile":            {"type": str, "fallback": "deep"},
            "max_minutes":        {"type": int, "fallback": 240},
            "max_recursive_rounds": {"type": int, "fallback": 5},
            "enable_dir_enum":    {"type": bool, "fallback": True},
            "max_query_variants": {"type": int, "fallback": 10},
        }

        disc = self.config.discovery
        enforced = []

        for key, spec in _ENFORCEMENT_KEYS.items():
            # Priority: yaml_discovery > current config > fallback
            yaml_val = yaml_discovery.get(key)
            current_val = getattr(disc, key, None)

            # Determine if current value is valid
            current_valid = isinstance(current_val, spec["type"])

            if yaml_val is not None and isinstance(yaml_val, spec["type"]):
                # YAML value exists and is correct type — enforce it
                if current_val != yaml_val:
                    setattr(disc, key, yaml_val)
                    enforced.append(f"{key}:{current_val}->{yaml_val}")
            elif not current_valid:
                # Current value is wrong type (e.g. empty AttrDict) — use fallback
                setattr(disc, key, spec["fallback"])
                enforced.append(f"{key}:{current_val!r}->fallback:{spec['fallback']}")

        if enforced:
            logger.warning(f"CONFIG_ENFORCEMENT applied: {', '.join(enforced)}")

        # Log the final effective config after enforcement
        logger.info(
            f"CONFIG_DISCOVERY_EFFECTIVE "
            f"profile={getattr(disc, 'profile', '?')} "
            f"depth={getattr(disc, 'depth', '?')} "
            f"max_urls={getattr(disc, 'max_urls', '?')} "
            f"topk_params={getattr(disc, 'topk_params', '?')} "
            f"headless={getattr(disc, 'enable_headless', '?')} "
            f"workers={getattr(disc, 'max_async_workers', '?')} "
            f"max_minutes={getattr(disc, 'max_minutes', '?')} "
            f"config_source=yaml_enforced"
        )

    def _emit_phase_status(self, phase_num: int, ran: bool, reason: str,
                           req_count: int = 0, elapsed: float = 0.0,
                           urls_added: int = 0, extra: Optional[Dict] = None):
        """Emit phase_status_phaseN.json for per-phase accountability."""
        status = {
            "phase": phase_num,
            "ran": ran,
            "reason": reason,
            "req_count": req_count,
            "elapsed_sec": round(elapsed, 2),
            "urls_added": urls_added,
        }
        if extra:
            status.update(extra)
        self._save_json(f"phase_status_phase{phase_num}.json", status)

    # ------------------------------------------------------------------
    # Scope Guard
    # ------------------------------------------------------------------

    def _is_in_scope(self, url: str) -> bool:
        """Unified scope check — rejects external domains."""
        parsed = urlparse(url)
        host = parsed.netloc.lower()
        target = self.target_host.lower()
        if host == target:
            return True
        allow_sub = getattr(self.config.discovery, "allow_subdomains", False)
        if allow_sub and host.endswith("." + target):
            return True
        return False

    # ------------------------------------------------------------------
    # URL Canonicalization + Loop Guard
    # ------------------------------------------------------------------

    def _canonicalize(self, url: str) -> str:
        """Strict URL canonicalization."""
        parsed = urlparse(url)
        # Strip fragment
        path = parsed.path or "/"
        # Remove trailing slash except root
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        # Sort and filter query params
        qs = parse_qs(parsed.query, keep_blank_values=True)
        filtered = {k: v for k, v in qs.items() if k.lower() not in _TRACKING_PARAMS}
        sorted_qs = urlencode(sorted(filtered.items()), doseq=True)
        # Rebuild
        canon = f"{parsed.scheme}://{parsed.netloc.lower()}{path}"
        if sorted_qs:
            canon += f"?{sorted_qs}"
        return canon

    def _check_loop_guard(self, url: str) -> bool:
        """Returns True if URL is allowed (not a loop/explosion)."""
        parsed = urlparse(url)
        base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        qs = parse_qs(parsed.query, keep_blank_values=True)
        param_sig = frozenset(qs.keys())

        if base_path not in self._query_variants:
            self._query_variants[base_path] = set()

        if param_sig in self._query_variants[base_path]:
            return True  # Exact same param combo — dedup handled elsewhere

        if len(self._query_variants[base_path]) >= _MAX_QUERY_VARIANTS:
            return False  # Too many variants for this path

        self._query_variants[base_path].add(param_sig)
        return True

    # ------------------------------------------------------------------
    # Add URL helper
    # ------------------------------------------------------------------

    def _add_url(self, url: str, origin: str, source: str,
                 method: str = "GET", params: Optional[List[str]] = None,
                 kb_assisted: bool = False, phase_budget: Optional[PhaseBudget] = None) -> bool:
        """Add a discovered URL. Returns True if actually added (new)."""
        if not url or len(url) > 2048:
            return False
        if not self._is_in_scope(url):
            self.rejected_external.append(url)
            return False

        canon = self._canonicalize(url)

        if not self._check_loop_guard(canon):
            return False

        if canon in self.discovered_urls:
            self._dedup_dropped += 1
            return False

        # Check phase budget
        if phase_budget and not phase_budget.allow_url():
            return False

        # Reserve 40% of global budget for attack phases (RT3/RT4)
        if self.global_budget:
            used = self.global_budget.total_requests
            total = self.global_budget.max_requests
            if used >= int(total * 0.6):
                self._stop_reason = "DISCOVERY_BUDGET_RESERVED_FOR_ATTACKS"
                logger.info(f"Discovery stopping: used {used}/{total} requests, reserving rest for attacks")
                return False

        # Check global budget
        if self.global_budget and not self.global_budget.allow_request():
            self._stop_reason = "GLOBAL_BUDGET_EXCEEDED"
            return False

        parsed = urlparse(canon)
        ep = DiscoveredEndpoint(
            url=canon,
            path=parsed.path,
            method=method,
            params=params or list(parse_qs(parsed.query).keys()),
            origin=origin,
            source_url=source,
            kb_assisted=kb_assisted,
        )
        self.discovered_urls[canon] = ep

        # Unified tracking: extract candidates from this URL
        url_candidates = self.extractor.extract_from_url(canon)
        for c in url_candidates:
            c.source_url = source
            c.sources = [origin]
            self.parameter_results.append(c)

        if phase_budget:
            phase_budget.on_url()
        return True

    # ------------------------------------------------------------------
    # HTTP helper
    # ------------------------------------------------------------------

    def _get(self, url: str, pb: Optional[PhaseBudget] = None,
             timeout: int = 5) -> Optional[requests.Response]:
        """Guarded GET with budget checks."""
        # Global budget — reserve 40% for attack phases
        if self.global_budget:
            used = self.global_budget.total_requests
            total = self.global_budget.max_requests
            if used >= int(total * 0.6):
                self._stop_reason = "DISCOVERY_BUDGET_RESERVED_FOR_ATTACKS"
                logger.info(f"Discovery GET stopping: used {used}/{total} requests, reserving rest for attacks")
                return None
            if not self.global_budget.allow_request():
                self._stop_reason = "GLOBAL_BUDGET_EXCEEDED"
                return None
            self.global_budget.sleep_if_needed()

        # Phase budget
        if pb and not pb.allow_request():
            return None

        try:
            resp = self._session.get(url, timeout=timeout, allow_redirects=True)
            if pb:
                pb.on_request()
            if self.global_budget:
                self.global_budget.on_response(resp.status_code)
            return resp
        except Exception as e:
            logger.debug(f"GET {url} failed: {e}")
            return None

    # ------------------------------------------------------------------
    # Global time check
    # ------------------------------------------------------------------

    def _time_exceeded(self) -> bool:
        if time.time() - self._start_time > self._max_minutes * 60:
            self._stop_reason = "GLOBAL_TIME_EXCEEDED"
            return True
        return False

    # ==================================================================
    # MAIN ENTRY POINT
    # ==================================================================

    def run(self, target_url: str) -> Dict[str, Any]:
        """Execute all phases and return consolidated results.

        Phase 0: once (baseline + fingerprint)
        Adaptive strategy: built from fingerprint (once)
        Phases 1-4: recursive loop (up to max_rounds, saturation-aware)
        Phase 5-6: once (consolidation)
        """
        self._start_time = time.time()

        # Normalize target
        if "://" not in target_url:
            target_url = f"https://{target_url}"
        parsed = urlparse(target_url)
        self.target_url = target_url
        self.target_host = parsed.netloc
        self.target_scheme = parsed.scheme

        logger.info(f"DISCOVERY_MODE=orchestrator profile={self.profile} target={target_url}")

        # Phase 0: Baseline & Fingerprint (once)
        self._phase0_baseline()

        # Build adaptive strategy from fingerprint
        if not self._time_exceeded():
            self._build_adaptive_strategy()

        # === Recursive Discovery Loop (Phases 1-4) ===
        for rnd in range(1, self._max_rounds + 1):
            if self._time_exceeded():
                break

            urls_before = len(self.discovered_urls)
            self._discovery_rounds = rnd
            logger.info(f"DISCOVERY_ROUND {rnd}/{self._max_rounds} — "
                        f"urls_before={urls_before}")

            if not self._time_exceeded():
                self._phase1_html_crawl()
            if not self._time_exceeded():
                self._phase2_js_spa_intel()
            if not self._time_exceeded():
                self._phase3_headless_harvest()
            if not self._time_exceeded():
                self._phase4_path_enum()

            urls_after = len(self.discovered_urls)
            new_urls = urls_after - urls_before
            gain_pct = new_urls / max(urls_after, 1)

            round_info = {
                "round": rnd,
                "urls_before": urls_before,
                "urls_after": urls_after,
                "new_urls": new_urls,
                "gain_pct": round(gain_pct, 4),
            }
            self._round_metrics.append(round_info)
            logger.info(f"DISCOVERY_ROUND {rnd} done: +{new_urls} urls "
                        f"(gain={gain_pct:.1%})")

            # Saturation check: stop if marginal gain < threshold
            if rnd > 1 and gain_pct < self._saturation_pct:
                logger.info(f"RECURSIVE_SATURATION: gain {gain_pct:.1%} < "
                            f"{self._saturation_pct:.0%} — stopping loop")
                self._stop_reason = "RECURSIVE_SATURATION"
                break

        # Phase 5-6: consolidation (once)
        if not self._time_exceeded():
            self._phase5_forms_params()
        self._phase6_consolidate()

        # Build legacy-compatible return value
        result = self._adapt_to_legacy_contract()
        return result

    def _build_adaptive_strategy(self):
        """Build tech-specific scan strategy from Phase 0 fingerprint.

        Uses _TECH_STRATEGIES to:
        1. Merge tech-specific paths into wordlist
        2. Auto-enable headless if tech requires it
        3. Log the strategy for audit
        """
        techs = self.fingerprint.get("technologies", [])
        matched_strategies = []
        adaptive_paths: List[str] = []
        priority_checks: List[str] = []
        force_headless = False

        for tech in techs:
            tech_lower = tech.lower()
            strategy = _TECH_STRATEGIES.get(tech_lower)
            if strategy:
                matched_strategies.append(tech_lower)
                adaptive_paths.extend(strategy.get("paths", []))
                priority_checks.extend(strategy.get("priority_checks", []))
                if strategy.get("force_headless"):
                    force_headless = True

        # Deduplicate adaptive paths
        seen = set()
        unique_paths = []
        for p in adaptive_paths:
            if p not in seen:
                seen.add(p)
                unique_paths.append(p)

        self._scan_strategy = {
            "detected_techs": techs,
            "matched_strategies": matched_strategies,
            "adaptive_paths_count": len(unique_paths),
            "priority_checks": list(set(priority_checks)),
            "force_headless": force_headless,
            "max_recursive_rounds": self._max_rounds,
        }

        # Track intent
        self.headless_requested_by_strategy = force_headless

        # DO NOT mutate self.config.discovery.enable_headless (Treat as immutable authority)
        if force_headless:
            if self.headless_allowed_by_config:
                logger.info(f"ADAPTIVE_STRATEGY: headless requested by strategy and allowed by config for {matched_strategies}")
            else:
                logger.warning(f"ADAPTIVE_STRATEGY: headless requested by strategy but DENIED by config policy for {matched_strategies}")

        self._plan_steps.append({
            "phase": "adaptive", "name": "Adaptive Strategy",
            "rationale": f"Matched {len(matched_strategies)} tech strategies: {matched_strategies}",
            "paths_added": len(unique_paths),
            "force_headless": force_headless,
            "policy_allowed": self.headless_allowed_by_config,
        })

        self._save_json("scan_strategy.json", self._scan_strategy)

        if matched_strategies:
            logger.info(f"ADAPTIVE_STRATEGY: {matched_strategies} → "
                        f"{len(unique_paths)} tech paths, "
                        f"checks={priority_checks}")
        else:
            logger.info(f"ADAPTIVE_STRATEGY: no tech match, using generic wordlist")

    # ==================================================================
    # PHASE 0: Baseline & Fingerprint
    # ==================================================================

    def _phase0_baseline(self):
        pb = _get_phase_budget(self.profile, 0)
        pb.start()
        self._plan_steps.append({
            "phase": 0, "name": "Baseline & Fingerprint",
            "rationale": "Establish server identity, soft-404 baseline, robots/sitemap",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
        })

        # 1. HEAD/GET on base URL for fingerprint
        resp = self._get(self.target_url, pb)
        if resp:
            headers = dict(resp.headers)
            self.fingerprint = {
                "server": headers.get("Server", ""),
                "x_powered_by": headers.get("X-Powered-By", ""),
                "content_type": headers.get("Content-Type", ""),
                "technologies": self._detect_technologies(resp.text[:5000], headers),
                "status": resp.status_code,
                "headers_snapshot": {k: v for k, v in list(headers.items())[:30]},
            }
            self._pages_crawled += 1
            # Store HTML body for Phase 5 form/param extraction
            self._phase0_html_body = resp.text[:200_000]

        # 2. Soft-404 baseline
        self.soft404 = Soft404Detector(self._session, self.target_url)
        self.soft404_fingerprint = self.soft404.probe()

        # 3. Robots.txt
        robots_resp = self._get(urljoin(self.target_url, "/robots.txt"), pb)
        if robots_resp and robots_resp.status_code == 200:
            for line in robots_resp.text.splitlines():
                lower = line.lower().strip()
                if lower.startswith("allow:") or lower.startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        full = urljoin(self.target_url, path)
                        self._add_url(full, ORIGIN_ROBOTS, "robots.txt", phase_budget=pb)
                        self._robots_rules += 1
                if lower.startswith("sitemap:"):
                    sitemap_url = line.split(":", 1)[1].strip()
                    if ":" in sitemap_url:  # Fix: sitemap: http://... splits wrong
                        sitemap_url = line[line.index("http"):]
                    if self._is_in_scope(sitemap_url):
                        self._parse_sitemap(sitemap_url, pb)

        # 4. Sitemap.xml
        self._parse_sitemap(urljoin(self.target_url, "/sitemap.xml"), pb)

        # 5. Store fingerprint to KB
        self._kb_store("host_fingerprint", json.dumps(self.fingerprint),
                       {"host": self.target_host, "type": "fingerprint"})

        # Save artifacts
        self._save_json("baseline_fingerprint.json", self.fingerprint)
        self._save_json("soft404_fingerprint.json", {
            "status": self.soft404_fingerprint.status if self.soft404_fingerprint else 0,
            "content_length_range": [
                self.soft404_fingerprint.content_length_min if self.soft404_fingerprint else 0,
                self.soft404_fingerprint.content_length_max if self.soft404_fingerprint else 0,
            ],
            "markers": self.soft404_fingerprint.markers if self.soft404_fingerprint else [],
            "samples": self.soft404_fingerprint.samples if self.soft404_fingerprint else [],
        })

        reason = pb.stop_reason()
        self._phase_stop_reasons["phase0"] = reason or "COMPLETED"
        self.phases_completed.append("phase0")
        self.phase_metrics["phase0"] = {
            "requests": pb.requests_used,
            "urls_added": pb.urls_added,
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        logger.info(f"Phase 0 done: {self.phase_metrics['phase0']}")
        self._emit_phase_status(0, True, self._phase_stop_reasons['phase0'],
                                pb.requests_used, time.time() - pb.start_time, pb.urls_added)

    def _detect_technologies(self, body: str, headers: Dict) -> List[str]:
        """Simple technology fingerprinting from headers + body."""
        techs = []
        server = headers.get("Server", "").lower()
        powered = headers.get("X-Powered-By", "").lower()
        body_l = body.lower()

        if "nginx" in server: techs.append("nginx")
        if "apache" in server: techs.append("apache")
        if "iis" in server: techs.append("iis")
        if "php" in powered: techs.append("php")
        if "asp.net" in powered: techs.append("asp.net")
        if "express" in powered: techs.append("express")
        if "django" in body_l or "csrfmiddlewaretoken" in body_l: techs.append("django")
        if "laravel" in body_l or "laravel_session" in (headers.get("Set-Cookie", "").lower()): techs.append("laravel")
        if "wp-content" in body_l: techs.append("wordpress")
        if "react" in body_l or "__next" in body_l: techs.append("react")
        if "ng-version" in body_l or "ng-app" in body_l: techs.append("angular")
        if "vue" in body_l and ("v-bind" in body_l or "v-if" in body_l): techs.append("vue")
        return techs

    def _parse_sitemap(self, sitemap_url: str, pb: PhaseBudget):
        """Fetch and parse sitemap XML for <loc> entries."""
        resp = self._get(sitemap_url, pb)
        if not resp or resp.status_code != 200:
            return
        content = resp.text
        for loc_m in re.finditer(r'<loc>\s*([^<]+?)\s*</loc>', content, re.IGNORECASE):
            loc = loc_m.group(1).strip()
            if not loc:
                continue
            # Check if this is a nested sitemap
            if "sitemap" in loc.lower() and loc.endswith(".xml"):
                if self._is_in_scope(loc):
                    self._parse_sitemap(loc, pb)
            else:
                if self._is_in_scope(loc):
                    self._add_url(loc, ORIGIN_SITEMAP, sitemap_url, phase_budget=pb)
                    self._sitemap_count += 1

    # ==================================================================
    # PHASE 1: HTML Crawl (delegates to existing RouteDiscoveryAgent)
    # ==================================================================

    def _phase1_html_crawl(self):
        pb = _get_phase_budget(self.profile, 1)
        pb.start()
        self._plan_steps.append({
            "phase": 1, "name": "HTML Crawl",
            "rationale": "Controlled HTML crawl using existing RouteDiscoveryAgent engine",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
        })

        # Resolve discovery config values from orchestrator's authoritative config
        disc = self.config.discovery
        resolved_depth = getattr(disc, "depth", 10)
        resolved_max_urls = getattr(disc, "max_urls", 5000)
        resolved_topk = getattr(disc, "topk_params", 25)
        resolved_headless = getattr(disc, "enable_headless", True)
        resolved_workers = getattr(disc, "max_async_workers", 12)
        resolved_profile = getattr(disc, "profile", "deep")

        # Ensure types (AttrDict may return empty AttrDict for missing keys)
        if not isinstance(resolved_depth, (int, float)):
            resolved_depth = 10
        if not isinstance(resolved_max_urls, (int, float)):
            resolved_max_urls = 5000
        if not isinstance(resolved_topk, (int, float)):
            resolved_topk = 25
        if not isinstance(resolved_workers, (int, float)):
            resolved_workers = 12

        logger.info(
            f"ORCHESTRATOR_INPUT_CONFIG phase=1 profile={resolved_profile} "
            f"depth={resolved_depth} max_urls={resolved_max_urls} "
            f"topk_params={resolved_topk} headless={resolved_headless} "
            f"workers={resolved_workers} "
            f"phase_budget=(reqs={pb.max_requests},secs={pb.max_seconds},urls={pb.max_new_urls})"
        )

        try:
            from core.discovery import RouteDiscoveryAgent
            legacy_agent = RouteDiscoveryAgent(
                self.config, self.collector, budget=self.global_budget,
                # Explicit overrides — authoritative deep values
                _override_depth=int(resolved_depth),
                _override_max_urls=int(resolved_max_urls),
                _override_topk_params=int(resolved_topk),
                _override_max_async_workers=int(resolved_workers),
            )
            legacy_results = legacy_agent.discover(self.target_url)

            # Import results into orchestrator state
            for url in legacy_agent.discovered_urls:
                source = legacy_agent.url_sources.get(url, self.target_url)
                # Correctly categorize JS files found in Phase 1
                origin = ORIGIN_JS if url.lower().split("?")[0].endswith(".js") else ORIGIN_HTML
                self._add_url(url, origin, source, phase_budget=pb)

            # Import forms
            self.discovered_forms.extend(legacy_agent.form_records)
            
            # Import ParameterCandidate objects from Batch 1 refactor
            if hasattr(legacy_agent, "parameter_results"):
                self.parameter_results.extend(legacy_agent.parameter_results)

            # Import counters
            self._pages_crawled += legacy_agent._pages_crawled
            self._js_urls_count += legacy_agent._js_urls_count

            # Import param templates
            self._legacy_param_templates = getattr(legacy_agent, "discovered_param_templates", [])
            self._legacy_top_candidates = legacy_results.get("top_candidates", [])

        except Exception as e:
            logger.error(f"Phase 1 HTML Crawl failed: {e}")

        reason = pb.stop_reason()
        self._phase_stop_reasons["phase1"] = reason or "COMPLETED"
        self.phases_completed.append("phase1")
        self.phase_metrics["phase1"] = {
            "requests": pb.requests_used,
            "urls_added": pb.urls_added,
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        logger.info(f"Phase 1 done: {self.phase_metrics['phase1']}")
        self._emit_phase_status(1, True, self._phase_stop_reasons['phase1'],
                                pb.requests_used, time.time() - pb.start_time, pb.urls_added)

    # ==================================================================
    # PHASE 2: JS & SPA Intelligence + Sourcemap Hunting
    # ==================================================================

    def _phase2_js_spa_intel(self):
        pb = _get_phase_budget(self.profile, 2)
        pb.start()
        self._plan_steps.append({
            "phase": 2, "name": "JS & SPA Intelligence",
            "rationale": "Extract endpoints from JS, detect SPA markers, hunt sourcemaps",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
        })

        # Collect JS asset URLs from discovered endpoints
        js_urls = set()
        for canon, ep in list(self.discovered_urls.items()):
            path_lower = ep.path.lower()
            if path_lower.endswith(".js"):
                js_urls.add(canon)

        # Fetch and analyze each JS file
        js_endpoints_found = []
        for js_url in list(js_urls):
            if not pb.allow_request():
                break
            if self._time_exceeded():
                break

            resp = self._get(js_url, pb)
            if not resp or resp.status_code != 200:
                continue

            js_text = resp.text
            self.discovered_assets.append({
                "url": js_url, "type": "js",
                "size": len(resp.content),
            })

            # Extract endpoints and candidates
            candidates = self.extractor.extract_from_javascript(js_text, js_url)
            for c in candidates:
                self.parameter_results.append(c)
                if self._add_url(c.endpoint, ORIGIN_JS, js_url, phase_budget=pb):
                    js_endpoints_found.append({"url": c.endpoint, "source": js_url})
                    self._js_urls_count += 1

            # SPA markers
            self._detect_spa_markers(js_text)

            # Sourcemap hunting
            self._hunt_sourcemaps(js_text, js_url, pb)

            # JS secrets suspects
            self._extract_js_secrets(js_text, js_url)

        # Also scan inline scripts from base URL HTML body
        if pb.allow_request() and not self._time_exceeded():
            base_resp = self._get(self.target_url, pb)
            if base_resp and base_resp.status_code == 200:
                html_body = base_resp.text
                # Extract <script> tag contents
                for script_m in re.finditer(
                    r'<script[^>]*>(.*?)</script>', html_body,
                    re.IGNORECASE | re.DOTALL
                ):
                    script_body = script_m.group(1).strip()
                    if len(script_body) > 20:
                        inline_eps = self._extract_js_endpoints(script_body, self.target_url)
                        logger.info(f"DEBUG_SPA_TRACE: inline_script_endpoints found={len(inline_eps)} snippet={script_body[:50]}...")
                        for ep_url in inline_eps:
                            if self._add_url(ep_url, ORIGIN_JS, self.target_url, phase_budget=pb):
                                js_endpoints_found.append({"url": ep_url, "source": "inline_script"})
                                self._js_urls_count += 1
                        self._detect_spa_markers(script_body)
                        logger.info(f"DEBUG_SPA_TRACE: detect_spa_markers_after_inline markers={self.spa_markers}")
                # Also extract <script src="..."> references not yet seen
                for src_m in re.finditer(
                    r'<script[^>]+src=["\']([^"\']+)["\']', html_body, re.IGNORECASE
                ):
                    src = src_m.group(1).strip()
                    if src.startswith("/"):
                        src = f"{self.target_scheme}://{self.target_host}{src}"
                    elif not src.startswith("http"):
                        src = urljoin(self.target_url, src)
                    if self._is_in_scope(src) and src not in js_urls:
                        js_urls.add(src)
                        # Fetch and analyze this newly found JS file
                        if pb.allow_request() and not self._time_exceeded():
                            js_resp = self._get(src, pb)
                            if js_resp and js_resp.status_code == 200:
                                self.discovered_assets.append({
                                    "url": src, "type": "js",
                                    "size": len(js_resp.content),
                                })
                                new_eps = self._extract_js_endpoints(js_resp.text, src)
                                for ep_url in new_eps:
                                    if self._add_url(ep_url, ORIGIN_JS, src, phase_budget=pb):
                                        js_endpoints_found.append({"url": ep_url, "source": src})
                                        self._js_urls_count += 1
                                self._detect_spa_markers(js_resp.text)
                                self._hunt_sourcemaps(js_resp.text, src, pb)
                                self._extract_js_secrets(js_resp.text, src)

        # Store KB
        if js_endpoints_found:
            self._kb_store("endpoint_patterns",
                           json.dumps(js_endpoints_found[:50]),
                           {"host": self.target_host, "type": "js_endpoints"})

        self._save_json("js_endpoints.json", js_endpoints_found)
        self._save_json("spa_markers.json", {"markers": self.spa_markers})

        reason = pb.stop_reason()
        self._phase_stop_reasons["phase2"] = reason or "COMPLETED"
        self.phases_completed.append("phase2")
        self.phase_metrics["phase2"] = {
            "requests": pb.requests_used,
            "urls_added": pb.urls_added,
            "js_files_analyzed": len(js_urls),
            "endpoints_found": len(js_endpoints_found),
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        logger.info(f"Phase 2 done: {self.phase_metrics['phase2']}")
        self._emit_phase_status(2, True, self._phase_stop_reasons['phase2'],
                                pb.requests_used, time.time() - pb.start_time, pb.urls_added,
                                {"js_files_analyzed": len(js_urls), "endpoints_found": len(js_endpoints_found)})

    def _extract_js_endpoints(self, js_text: str, source_url: str) -> List[str]:
        """Extract URL endpoints from JS source — expanded pattern set."""
        patterns = [
            # XHR / Fetch / Axios
            re.compile(r"""(?:fetch|axios\.\w+)\s*\(\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            re.compile(r"""\$\.(?:get|post|ajax|put|delete|patch)\s*\(\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            re.compile(r"""\.open\s*\(\s*['"][A-Z]+['"]\s*,\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            # WebSocket
            re.compile(r"""new\s+WebSocket\s*\(\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            # URL constructor / location
            re.compile(r"""new\s+URL\s*\(\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            re.compile(r"""(?:window\.)?location(?:\.href)?\s*=\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            re.compile(r"""location\.replace\s*\(\s*['"`]([^'"`\s]+)['"`]""", re.IGNORECASE),
            # Attribute-style
            re.compile(r"""(?:href|action|src|url|endpoint|baseUrl|apiUrl|baseURL)\s*[:=]\s*['"`](/[^'"`\s]{1,200})['"`]""", re.IGNORECASE),
            # API paths
            re.compile(r"""['"](/api/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
            re.compile(r"""['"](/v[0-9]+/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
            re.compile(r"""['"](/ajax/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
            re.compile(r"""['"](/graphql[^'"`\s]{0,100})['"]""", re.IGNORECASE),
            re.compile(r"""['"](/rest/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
            re.compile(r"""['"](/wp-json/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
            # Route definitions (React/Vue/Angular)
            re.compile(r"""path\s*:\s*['"](/[^'"`\s]{1,200})['"]""", re.IGNORECASE),
        ]
        found = []
        seen = set()
        for pattern in patterns:
            for m in pattern.finditer(js_text):
                ep = m.group(1).strip()
                if not ep or ep in seen:
                    continue
                if ep.startswith(("data:", "javascript:", "#", "${", "blob:")):
                    continue
                if "{{" in ep or "${" in ep:
                    continue
                # Skip pure static assets
                _ext = ep.rsplit(".", 1)[-1].lower() if "." in ep else ""
                if _ext in ("css", "png", "jpg", "jpeg", "gif", "svg", "ico",
                            "woff", "woff2", "ttf", "eot", "map"):
                    continue
                seen.add(ep)

                # Resolve
                if ep.startswith("ws://") or ep.startswith("wss://"):
                    # Convert WS to HTTP for scope check only
                    http_eq = ep.replace("ws://", "http://").replace("wss://", "https://")
                    if self._is_in_scope(http_eq):
                        found.append(ep)
                elif ep.startswith("/"):
                    full = f"{self.target_scheme}://{self.target_host}{ep}"
                    if len(full) <= 2048:
                        found.append(full)
                elif ep.startswith("http"):
                    if self._is_in_scope(ep) and len(ep) <= 2048:
                        found.append(ep)
                else:
                    full = urljoin(source_url, ep)
                    if self._is_in_scope(full) and len(full) <= 2048:
                        found.append(full)
                if len(found) >= 100:
                    break
        return found

    def _detect_spa_markers(self, text: str):
        """Detect SPA framework markers in JS/HTML."""
        checks = {
            "react-router": r'(?:BrowserRouter|HashRouter|Route\s*path)',
            "vue-router": r'(?:VueRouter|createRouter|router-view)',
            "angular-router": r'(?:RouterModule|ng-view|angular.*router)',
            "svelte": r'(?:svelte-[a-z0-9]+|svelte-kit)',
            "alpine": r'(?:x-data|x-init|x-on:)',
            "hash-routing": r'(?:window\.location\.hash|hashchange)',
            "history-api": r'(?:history\.pushState|history\.replaceState|onpopstate)',
            "next-js": r'(?:__NEXT_DATA__|_next/)',
            "nuxt-js": r'(?:__NUXT__|nuxt-link)',
            "intertia": r'(?:Inertia\.init|inertia-link)',
        }
        for name, pattern in checks.items():
            if re.search(pattern, text, re.IGNORECASE):
                if name not in self.spa_markers:
                    logger.info(f"DEBUG_SPA_TRACE: marker_found name={name} pattern={pattern}")
                    self.spa_markers.append(name)

    def _hunt_sourcemaps(self, js_text: str, js_url: str, pb: PhaseBudget):
        """Look for sourceMappingURL and attempt to fetch .map files."""
        for m in _SOURCEMAP_RE.finditer(js_text):
            map_ref = m.group(1).strip()
            if map_ref.startswith("data:"):
                continue
            if map_ref.startswith("http"):
                map_url = map_ref
            else:
                map_url = urljoin(js_url, map_ref)

            if not self._is_in_scope(map_url):
                continue
            if not pb.allow_request():
                break

            resp = self._get(map_url, pb)
            if resp and resp.status_code == 200:
                self.sourcemaps_found.append({
                    "js_url": js_url,
                    "map_url": map_url,
                    "size": len(resp.content),
                })
                # Extract sources from sourcemap
                try:
                    sm_data = resp.json()
                    for src in sm_data.get("sources", [])[:100]:
                        if src.startswith("/"):
                            full = f"{self.target_scheme}://{self.target_host}{src}"
                            self._add_url(full, ORIGIN_JS, map_url, phase_budget=pb)
                except Exception:
                    pass

    def _extract_js_secrets(self, js_text: str, js_url: str):
        """Extract suspect secret strings from JS."""
        for m in _JS_SECRETS_RE.finditer(js_text):
            value = m.group(1)
            if len(value) > 200:
                continue
            self.js_secrets_suspects.append({
                "source": js_url,
                "match": m.group(0)[:200],
                "type": "suspect",
            })

    # ==================================================================
    # PHASE 3: Headless Network Harvest (optional)
    # ==================================================================

    def _phase3_headless_harvest(self):
        """PHASE 3: Headless Network Harvest (Authenticated & Stable)"""
        # 1. Policy & Signal Checks (v7.1)
        has_spa = len(self.spa_markers) > 0
        has_js_eps = any(ep.origin == ORIGIN_JS for ep in self.discovered_urls.values())
        # Add tech stack from Phase 0 as a signal
        has_spa_tech = any(t in getattr(self, "fingerprint", {}).get("technologies", [])
                           for t in ["react", "vue", "angular", "next", "nuxt", "svelte", "alpine", "laravel"])
        
        logger.info(f"DEBUG_SPA_TRACE: phase3_signals has_spa={has_spa} has_js_eps={has_js_eps} "
                    f"has_spa_tech={has_spa_tech} spa_markers={self.spa_markers} "
                    f"techs={getattr(self, 'fingerprint', {}).get('technologies', [])}")

        if not self.headless_allowed_by_config:
            logger.info("PHASE 3: Skipped (enable_headless=false in config)")
            self._emit_phase_status(3, False, "DENIED_BY_CONFIG_POLICY")
            return

        if not has_spa and not has_js_eps and not has_spa_tech:
            logger.info(f"PHASE 3: Skipped (no SPA markers, JS endpoints, or SPA tech found) "
                        f"DEBUG_SPA_TRACE: discovered_urls_js={[u for u, ep in self.discovered_urls.items() if ep.origin == ORIGIN_JS]}")
            self._emit_phase_status(3, False, "NO_TARGET_SIGNALS")
            return

        pb = _get_phase_budget(self.profile, 3)
        pb.start()
        self._plan_steps.append({
            "phase": 3, "name": "Headless Harvest",
            "rationale": f"SPA={has_spa}, JS_EPS={has_js_eps}",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
        })

        # 2. Infrastructure Ready Check
        headless_available = False
        if self.install_gate:
            headless_available = self.install_gate.ensure_tool("playwright", "phase3_headless")
        
        if not headless_available or not self.runtime:
            logger.warning("Phase 3: Playwright unavailable or no runtime — falling back to katana")
            self._phase3_katana_fallback(pb)
            return

        # 3. Execution (Containerized Worker)
        xhr_captured = []
        try:
            logger.info("Phase 3: Running pre-flight and pushing worker...")
            # Push worker script
            worker_path = os.path.join(os.path.dirname(__file__), "playwright_worker.py")
            with open(worker_path, "r", encoding="utf-8") as f:
                worker_code = f.read()
            import base64
            b64_code = base64.b64encode(worker_code.encode()).decode()
            self.runtime.run_command(f"echo '{b64_code}' | base64 -d > /tmp/playwright_worker.py")

            target_url = self.target_url
            seeds_str = ",".join([ep.url for ep in self.discovered_urls.values() if ep.origin == ORIGIN_JS][:30])
            
            # Phase 3: Cookie Conversion
            cookies_arg = ""
            if self.auth and self.auth.is_enabled():
                req_cookies = self.auth.get_requests_cookies()
                from urllib.parse import urlparse
                domain = urlparse(target_url).netloc.split(":")[0]
                pw_cookies = [{"name": n, "value": v, "domain": domain, "path": "/"} for n, v in req_cookies.items()]
                if pw_cookies:
                    b64_cookies = base64.b64encode(json.dumps(pw_cookies).encode()).decode()
                    self.runtime.run_command(f"echo '{b64_cookies}' | base64 -d > /tmp/cg_cookies.json")
                    cookies_arg = "--cookies \"$(cat /tmp/cg_cookies.json)\""
            
            cmd = f"python3 /tmp/playwright_worker.py --target \"{target_url}\" --seeds \"{seeds_str}\" {cookies_arg}"
            
            # Execution with Retry Logic
            logger.info(f"Phase 3: Starting headless harvest (stable mode)...")
            res = self.runtime.run_command(cmd, timeout=pb.max_seconds + 30)
            
            if res["exit_code"] != 0 and "SANDBOX" in res.get("error", "").upper():
                logger.warning("Phase 3: Sandbox failure detected, retrying with --no-sandbox")
                res = self.runtime.run_command(cmd + " --no-sandbox", timeout=pb.max_seconds + 30)
            
            if res["success"]:
                raw_stdout = res.get("stdout", "").strip()
                if "[" in raw_stdout:
                    json_data = json.loads(raw_stdout[raw_stdout.find("["):])
                    for item in json_data:
                        if isinstance(item, dict) and "url" in item:
                            xhr_captured.append(item)
                            self._add_url(item["url"], ORIGIN_XHR, "headless", method=item.get("method"), phase_budget=pb)
                logger.info(f"Phase 3: Headless harvest captured {len(xhr_captured)} events")
            else:
                logger.error(f"Phase 3: Worker failed: {res.get('error','')[:200]}")
                raise RuntimeError("Headless Worker Failed")

        except Exception as e:
            logger.error(f"HEADLESS_BROWSER_FAILED_FALLING_BACK: {e}")
            self._phase3_katana_fallback(pb)
            return

        # 4. Finalize
        if xhr_captured:
            self._save_json("xhr_harvest.json", xhr_captured)
        
        reason = pb.stop_reason() or "COMPLETED"
        self._phase_stop_reasons["phase3"] = reason
        self.phases_completed.append("phase3")
        self.phase_metrics["phase3"] = {
            "requests": pb.requests_used,
            "urls_added": pb.urls_added,
            "xhr_captured": len(xhr_captured),
            "engine": "playwright_container",
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        self._emit_phase_status(3, True, reason, pb.requests_used, time.time() - pb.start_time, pb.urls_added)
        logger.info(f"Phase 3 done: {self.phase_metrics['phase3']}")

    # ------------------------------------------------------------------
    # Katana fallback for Phase 3 (when Playwright is unavailable)
    # ------------------------------------------------------------------

    def _phase3_katana_fallback(self, pb: PhaseBudget) -> bool:
        """Run katana as a headless JS-aware crawler fallback.

        Returns True if katana executed successfully and produced output,
        False if katana is unavailable or failed.
        """
        # Policy Enforcement: Katana fallback also respects headless policy
        if not self.headless_allowed_by_config:
            logger.info("Phase 3 katana fallback: skipped because enable_headless=false (Policy Enforcement)")
            return False

        # Ensure tool is available inside Docker
        if self.install_gate:
            # Note: ensure_tool will also have a defensive check, but we skip here first
            if not self.install_gate.ensure_tool("katana", task_id="rt3_discovery_katana"):
                logger.info("Phase 3 katana fallback: katana installation denied or failed.")
                return False
        
        if not self.runtime:
            logger.error("Phase 3 katana fallback: No Docker runtime available for execution.")
            return False

        logger.info(f"Phase 3: Starting katana fallback inside Docker on {self.target_url}")
        self.install_log.append({
            "tool": "katana", "phase": 3,
            "available": True, "role": "playwright_fallback",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

        try:
            depth = 1  # v6.2: depth=1 to reduce scanning scope
            timeout_sec = min(int(pb.max_seconds), 60)  # v6.2: Reduced from 90 to 60 seconds (timeout was causing slowness)
            # Katana command (one URL per line)
            cmd = f"katana -u {self.target_url} -jc -d {depth} -silent -timeout {timeout_sec} -no-color"
            
            logger.info(f"Phase 3 katana cmd: {cmd}")
            
            # v4.2 Trace Support: Mark start
            self.collector.append_trace({
                "source": "discovery_orchestrator",
                "action": "katana_execution_start",
                "target": self.target_url
            })

            res = self.runtime.run_command(cmd, timeout=timeout_sec + 30)  # v6.2: Reduced Docker timeout from +60 to +30
            raw_output = res.get("stdout", "").strip()
            stderr = res.get("stderr", "").strip()

            if res.get("exit_code", 1) != 0 and not raw_output:
                logger.warning(f"Phase 3 katana failed (rc={res.get('exit_code')}): {stderr[:500]}")
                return False

            # Register raw output as artifact
            self.collector.add_raw_evidence("rt3_katana_output.txt", raw_output + "\n" + stderr)

            # Parse URLs (one per line)
            katana_urls = []
            for line in raw_output.split("\n"):
                url = line.strip()
                if not url or not url.startswith("http"):
                    continue
                if self._is_in_scope(url):
                    added = self._add_url(url, ORIGIN_XHR, "katana", phase_budget=pb)
                    katana_urls.append({
                        "url": url,
                        "added": added,
                        "source": "katana",
                    })

            # Save structured URL list artifact
            results = {
                "engine": "katana",
                "target": self.target_url,
                "depth": depth,
                "urls_found": len(katana_urls),
                "urls_added": sum(1 for u in katana_urls if u["added"]),
                "urls": katana_urls,
                "raw_artifact": "raw_outputs/rt3_katana_output.txt"
            }
            self._save_json("rt3_katana_urls.json", results)
            
            # Register in manifest (hashes handled by collector)
            # Manifest registration is done by collector.generate_manifest() later, 
            # but we need to ensure they are in the 'evidence_log' if we want immediate SHA matching.
            # Discovery orch usually doesn't append to a global evidence_log, it uses artifacts.
            
            logger.info(
                f"Phase 3 katana run OK: found {len(katana_urls)} URLs, "
                f"added {sum(1 for u in katana_urls if u['added'])} new"
            )
            return True

        except Exception as e:
            logger.error(f"Phase 3 katana fallback error: {e}")
            return False

    # ==================================================================
    # PHASE 4: Intelligent Path Enumeration (optional)
    # ==================================================================

    def _phase4_path_enum(self):
        enable = getattr(self.config.discovery, "enable_dir_enum", False)
        if not enable:
            self._plan_steps.append({
                "phase": 4, "name": "Path Enumeration",
                "rationale": "SKIPPED: enable_dir_enum=false",
                "budget": {},
            })
            self._phase_stop_reasons["phase4"] = "SKIPPED"
            self.phases_completed.append("phase4")
            self.phase_metrics["phase4"] = {"skipped": True}
            self._emit_phase_status(4, False, "DISABLED_BY_CONFIG", 0, 0, 0)
            return

        pb = _get_phase_budget(self.profile, 4)
        pb.start()

        # KB query for known paths
        kb_paths = []
        if self.vector_db:
            techs = self.fingerprint.get("technologies", [])
            query = f"known paths for {' '.join(techs)} {self.target_host}"
            hits = self.vector_db.search_knowledge(query, top_k=5)
            for hit in hits:
                if hit.get("distance", 1.0) < 0.5:
                    kb_paths.append(hit)

        self._plan_steps.append({
            "phase": 4, "name": "Path Enumeration",
            "rationale": f"Enabled, fingerprint techs={self.fingerprint.get('technologies', [])}",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
            "kb_hints": len(kb_paths),
        })

        # Build wordlist based on fingerprint
        wordlist = self._build_wordlist()

        enum_found = []
        saturation_miss = 0
        saturation_threshold = getattr(self.config.discovery, "saturation_threshold", 0.02) or 0.02
        batch_size = 20

        for i in range(0, len(wordlist), batch_size):
            if not pb.allow_request() or self._time_exceeded():
                break

            batch = wordlist[i:i + batch_size]
            hits_in_batch = 0

            for path in batch:
                if not pb.allow_request():
                    break
                url = urljoin(self.target_url, path)
                resp = self._get(url, pb)
                if not resp:
                    continue

                # Soft-404 check
                classification = "legitimate"
                if self.soft404:
                    classification = self.soft404.classify(
                        resp.status_code, resp.content, resp.text
                    )

                if resp.status_code in (200, 301, 302, 403) and classification != "soft404_confirmed":
                    self._add_url(url, ORIGIN_ENUM, "dir_enum", phase_budget=pb)
                    enum_found.append({
                        "url": url, "status": resp.status_code,
                        "soft404": classification,
                    })
                    hits_in_batch += 1

            # Saturation check
            hit_rate = hits_in_batch / len(batch) if batch else 0
            if hit_rate < saturation_threshold:
                saturation_miss += 1
            else:
                saturation_miss = 0

            if saturation_miss >= 3:
                logger.info("Phase 4: Saturation reached (3 consecutive low-hit batches)")
                self._stop_reason = "SATURATION"
                break

        self._save_json("dir_enum_found.json", enum_found)
        self._save_json("dir_enum_stats.json", {
            "total_probed": pb.requests_used,
            "hits": len(enum_found),
            "saturation_reached": saturation_miss >= 3,
        })

        reason = pb.stop_reason() or ("SATURATION" if saturation_miss >= 3 else "COMPLETED")
        self._phase_stop_reasons["phase4"] = reason
        self.phases_completed.append("phase4")
        self.phase_metrics["phase4"] = {
            "requests": pb.requests_used,
            "urls_added": pb.urls_added,
            "hits": len(enum_found),
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        logger.info(f"Phase 4 done: {self.phase_metrics['phase4']}")
        self._emit_phase_status(4, True, self._phase_stop_reasons['phase4'],
                                pb.requests_used, time.time() - pb.start_time, pb.urls_added,
                                {"enum_found": len(enum_found)})

    def _build_wordlist(self) -> List[str]:
        """
        Build a tech-aware and directory-recursive wordlist.
        In 'deep' profile, this materially expands the path universe
        by discovering top-level directories and appending child paths.
        """
        from core.payload_mutator import PayloadStore
        
        is_deep = (self.profile == "deep")
        if is_deep:
            logger.info("DEEP_BEHAVIOR_ENABLED: Expanding wordlist recursively around discovered directories.")
        
        data = PayloadStore.load("directories_common.json")
        wordlist = []
        
        # 1. Add baseline common paths
        categories = ["critical_paths", "admin_panels", "api_endpoints", "backup_sensitive_files", "common_files"]
        common = []
        for cat in categories:
            common.extend(data.get(cat, []))
        
        wordlist = list(common)
        
        # 2. Add technology-specific paths based on fingerprint
        techs = self.fingerprint.get("technologies", [])
        tech_map = {
            "php": "php_paths",
            "java": "java_paths", "spring": "java_paths",
            "asp.net": "aspnet_paths", "iis": "aspnet_paths",
            "node": "node_paths", "express": "node_paths",
            "python": "python_paths", "django": "python_paths",
            "ruby": "ruby_paths", "rails": "ruby_paths",
            "wordpress": "php_paths" # Add mapping for wordpress
        }
        
        tech_data = data.get("technology_specific", {})
        for tech in techs:
            key = tech_map.get(tech.lower())
            if key and key in tech_data:
                wordlist.extend(tech_data[key])
        
        # 3. Add cloud/devops if relevant
        wordlist.extend(data.get("cloud_devops_paths", []))

        # 4. Merge tech-specific paths from existing adaptive strategy (for local overrides)
        adaptive_paths: List[str] = []
        for tech in techs:
            tech_lower = tech.lower()
            strategy = _TECH_STRATEGIES.get(tech_lower)
            if strategy:
                adaptive_paths.extend(strategy.get("paths", []))
        
        wordlist.extend(adaptive_paths)

        # 5. --- DEEP MODE RECURSIVE EXPANSION ---
        if is_deep:
            depth_expansion: List[str] = []
            # Extract unique directories from currently discovered URLs
            known_dirs = set()
            for canon in self.discovered_urls:
                path = urlparse(canon).path
                if "/" in path:
                    parts = [p for p in path.split("/") if p]
                    if parts:
                        # Add first 2 levels of directories as expansion seeds
                        known_dirs.add(parts[0])
                        if len(parts) > 1:
                            known_dirs.add(f"{parts[0]}/{parts[1]}")

            # Child paths to append to each directory
            child_paths = [
                "login", "admin", "api", "v1", "v2", "config", "setup",
                "dashboard", "search", "settings", "profile", "user",
                "back", "old", "new", "test", "dev", "debug"
            ]
            
            # High-value expansion
            for d in list(known_dirs):
                for cp in child_paths:
                    depth_expansion.append(f"{d}/{cp}")
            
            # Add additional fuzzy/fuzzing paths if available in JSON
            fuzzing = data.get("fuzzing_paths", [])
            if fuzzing:
                depth_expansion.extend(fuzzing)
                
            wordlist.extend(depth_expansion)
            logger.info(f"WORDLIST_BEHAVIOR_STATS base={len(common)} adaptive={len(adaptive_paths)} deep_expansion={len(depth_expansion)}")

        # Deduplicate while preserving order (common first, then tech-specific)
        seen = set()
        deduped: List[str] = []
        for p in wordlist:
            if p not in seen:
                seen.add(p)
                deduped.append(p)

        logger.info(f"Phase 4 wordlist: {len(deduped)} paths "
                    f"(common={len(common)}, adaptive={len(adaptive_paths)}, "
                    f"after_dedup={len(deduped)})")
        return deduped

    # ==================================================================
    # PHASE 5: Forms & Params Map
    # ==================================================================

    def _phase5_forms_params(self):
        pb = _get_phase_budget(self.profile, 5)
        pb.start()
        self._plan_steps.append({
            "phase": 5, "name": "Forms & Params Map",
            "rationale": "Build input surface inventory from all discovered data",
            "budget": {"max_requests": pb.max_requests, "max_seconds": pb.max_seconds},
        })

        # --- Phase 5a: Extract forms/params from Phase 0 homepage HTML ---
        # Phase 0 already fetched the target homepage via self._get().
        # We parse that stored HTML here for form inputs and <a href> links
        # to produce real, evidence-backed ParameterCandidate objects.
        html_evidence_extracted = 0
        try:
            html_body = getattr(self, "_phase0_html_body", "") or ""
            if html_body.strip() and "<" in html_body[:2000].lower():
                # 1. Extract forms -> ParameterCandidate objects
                forms, form_candidates = self.extractor.extract_forms(
                    html_body, self.target_url
                )
                if form_candidates:
                    self.parameter_results.extend(form_candidates)
                    html_evidence_extracted += len(form_candidates)
                if forms:
                    for fr in forms:
                        self.discovered_forms.append({
                            "action_url": fr.action,
                            "method": fr.method,
                            "input_names": [i["name"] for i in fr.inputs],
                            "source": "phase0_homepage",
                        })

                # 2. Extract <a href="...?param=val"> query-param candidates
                for m in re.finditer(
                    r'<a\s+[^>]*href=["\']([^"\']+\?[^"\']+)["\']',
                    html_body, re.IGNORECASE
                ):
                    link_url = m.group(1)
                    # Resolve relative URLs
                    if link_url.startswith("/"):
                        link_url = self.target_url.rstrip("/") + link_url
                    elif not link_url.startswith(("http://", "https://")):
                        continue  # skip javascript:, mailto:, etc.
                    link_candidates = self.extractor.extract_from_url(link_url)
                    for lc in link_candidates:
                        lc.discovery_source = "html_link:phase0_homepage"
                        lc.sources = ["html_link:phase0_homepage"]
                    self.parameter_results.extend(link_candidates)
                    html_evidence_extracted += len(link_candidates)

            logger.info(
                f"PHASE5_HTML_EVIDENCE_EXTRACTION: "
                f"candidates_from_html={html_evidence_extracted} "
                f"total_parameter_results={len(self.parameter_results)}"
            )
        except Exception as phase5a_err:
            logger.warning(f"PHASE5_HTML_EVIDENCE_FAILED: {phase5a_err}")

        # Deduplicate forms
        seen_forms = set()
        unique_forms = []
        for form in self.discovered_forms:
            key = (
                form.get("action_url", ""),
                form.get("method", ""),
                frozenset(form.get("input_names", [])),
            )
            if key not in seen_forms:
                seen_forms.add(key)
                unique_forms.append(form)

        # Build params inventory from all URLs
        param_inventory: Dict[str, Dict] = {}
        for canon, ep in self.discovered_urls.items():
            for param in ep.params:
                p_lower = param.lower()
                if p_lower not in param_inventory:
                    param_inventory[p_lower] = {
                        "name": param,
                        "occurrences": 0,
                        "sources": [],
                        "priority": "high" if p_lower in _HIGH_PRIORITY_PARAMS else "normal",
                    }
                param_inventory[p_lower]["occurrences"] += 1
                if len(param_inventory[p_lower]["sources"]) < 5:
                    param_inventory[p_lower]["sources"].append(canon)

        sorted_params = sorted(
            param_inventory.values(),
            key=lambda x: (0 if x["priority"] == "high" else 1, -x["occurrences"]),
        )

        self._save_json("forms_inventory.json", unique_forms)
        self._save_json("params_inventory.json", sorted_params)

        self._phase_stop_reasons["phase5"] = "COMPLETED"
        self.phases_completed.append("phase5")
        self.phase_metrics["phase5"] = {
            "unique_forms": len(unique_forms),
            "unique_params": len(param_inventory),
            "high_priority_params": sum(1 for p in param_inventory.values() if p["priority"] == "high"),
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }
        logger.info(f"Phase 5 done: {self.phase_metrics['phase5']}")
        self._emit_phase_status(5, True, "COMPLETED",
                                0, time.time() - pb.start_time, 0,
                                {"unique_forms": len(unique_forms), "unique_params": len(param_inventory)})

    # ==================================================================
    # PHASE 6: Coverage Consolidation
    # ==================================================================

    def _phase6_consolidate(self):
        pb = _get_phase_budget(self.profile, 6)
        pb.start()
        self._plan_steps.append({
            "phase": 6, "name": "Coverage Consolidation",
            "rationale": "Merge all sources, deduplicate, compute metrics, emit final artifacts",
            "budget": {},
        })

        # Final deduplication is already handled by self.discovered_urls dict

        # KB_HINT Validation: test unvalidated hints with HEAD requests
        kb_hints_to_validate = [
            (canon, ep) for canon, ep in self.discovered_urls.items()
            if ep.origin == "KB_HINT" and not ep.kb_assisted
        ]
        kb_validated = 0
        kb_rejected = 0
        for canon, ep in kb_hints_to_validate:
            if self._time_exceeded():
                break
            try:
                resp = self.session.head(
                    canon, timeout=5, allow_redirects=True,
                    headers={"User-Agent": "CyberGuard-AI/1.0"},
                )
                classification = "legitimate"
                if self.soft404 and resp.status_code == 200:
                    classification = self.soft404.classify(
                        resp.status_code, resp.content, resp.text
                    )
                if resp.status_code in (200, 301, 302) and classification != "soft404_confirmed":
                    # Promote to confirmed
                    ep.origin = ORIGIN_HTML
                    ep.kb_assisted = True
                    ep.confidence = 0.8
                    kb_validated += 1
                else:
                    # Remove unconfirmed hint
                    del self.discovered_urls[canon]
                    kb_rejected += 1
            except Exception:
                # Remove on error — fail-closed
                del self.discovered_urls[canon]
                kb_rejected += 1
        if kb_validated or kb_rejected:
            logger.info(f"Phase 6: KB_HINT validation — validated={kb_validated}, rejected={kb_rejected}")

        # --- Phase 6: Batch 1 Parameter Promotion with RT3 Admission Guard ---
        raw_candidates = self.parameter_results
        
        # RT3 Admission Guard: Final gate before promotion
        filtered_candidates = []
        rejected_assets = 0
        rejected_noise = 0
        
        for c in raw_candidates:
            reason = None
            if is_static_asset_url(c.endpoint):
                reason = "static_asset"
                rejected_assets += 1
            elif is_non_actionable_param(c.name, c.sample_value):
                reason = "cachebuster_or_noise"
                rejected_noise += 1
            
            if reason:
                logger.debug(f"RT3_CANDIDATE_REJECTED reason={reason} endpoint={c.endpoint} param={c.name}")
                continue
                
            filtered_candidates.append(c)

        # Merge and deduplicate the filtered set
        self.final_candidates = self.extractor.merge_and_deduplicate_candidates(filtered_candidates)
        for c in self.final_candidates:
            self.extractor.normalize_candidate(c)
        
        # Log admission summary
        logger.info(
            f"RT3_ADMISSION_GUARD_SUMMARY total_raw={len(raw_candidates)} "
            f"rejected_assets={rejected_assets} rejected_noise={rejected_noise} "
            f"retained={len(self.final_candidates)}"
        )
        
        if not self.final_candidates and self.profile == "deep":
            logger.warning("NO_ACTIONABLE_SURFACE_AFTER_DEEP_EXPANSION: Stopping cleanly.")

        # Save final enriched parameter set
        self._save_json("parameter_candidates.json", [asdict(c) for c in self.final_candidates])

        # Calculate metrics for logging and artifact
        promo_metrics = {
            "urls": len(self.discovered_urls),
            "xhr": len([c for c in self.final_candidates if any("xhr" in s.lower() or "js" in s.lower() for s in c.sources)]),
            "forms": len([c for c in self.final_candidates if any("form" in s.lower() for s in c.sources)]),
            "params": len(self.final_candidates),
            "high_priority": len([c for c in self.final_candidates if c.high_priority]),
            "unique_endpoints": len(set(c.endpoint for c in self.final_candidates)),
            "source_diversity": {
                source: len([c for c in self.final_candidates if source in c.sources])
                for source in set(s for c in self.final_candidates for s in c.sources)
            }
        }

        self._save_json("discovery_pipeline_metrics.json", promo_metrics)

        logger.info(
            f"DISCOVERY_PARAM_PROMOTION urls={promo_metrics['urls']} "
            f"xhr={promo_metrics['xhr']} forms={promo_metrics['forms']} "
            f"params={promo_metrics['params']} high_priority={promo_metrics['high_priority']} "
            f"unique_endpoints={promo_metrics['unique_endpoints']}"
        )

        # Build discovered_endpoints.json (Legacy but kept for compat)
        endpoints_grouped: Dict[str, Dict] = {}
        for canon, ep in self.discovered_urls.items():
            if ep.path not in endpoints_grouped:
                endpoints_grouped[ep.path] = {
                    "path": ep.path,
                    "methods": set(),
                    "params": set(),
                    "sources": [],
                    "origins": set(),
                    "urls": [],
                }
            g = endpoints_grouped[ep.path]
            g["methods"].add(ep.method)
            g["params"].update(ep.params)
            g["origins"].add(ep.origin)
            g["urls"].append(canon)
            if len(g["sources"]) < 5:
                g["sources"].append(ep.source_url)

        # Convert sets to lists for JSON
        endpoints_list = []
        for path, data in sorted(endpoints_grouped.items()):
            endpoints_list.append({
                "path": data["path"],
                "methods": sorted(data["methods"]),
                "params": sorted(data["params"]),
                "origins": sorted(data["origins"]),
                "url_count": len(data["urls"]),
                "sources": data["sources"],
            })

        # Unique paths
        unique_paths = set(ep.path for ep in self.discovered_urls.values())

        # Coverage metrics
        coverage = {
            "pages_crawled": self._pages_crawled,
            "urls_total": len(self.discovered_urls),
            "unique_paths": len(unique_paths),
            "params_total": sum(len(ep.params) for ep in self.discovered_urls.values()),
            "forms_total": len(self.discovered_forms),
            "js_files_total": sum(1 for a in self.discovered_assets if a.get("type") == "js"),
            "assets_total": len(self.discovered_assets),
            "xhr_endpoints_total": sum(1 for ep in self.discovered_urls.values() if ep.origin == ORIGIN_XHR),
            "enum_attempted": self.phase_metrics.get("phase4", {}).get("requests", 0),
            "enum_found": self.phase_metrics.get("phase4", {}).get("urls_added", 0),
            "soft404_hits": self._soft404_hits,
            "dedup_dropped": self._dedup_dropped,
            "sourcemaps_found": len(self.sourcemaps_found),
            "js_secrets_suspects": len(self.js_secrets_suspects),
            "spa_markers": self.spa_markers,
            "profile": self.profile,
            "phases_completed": self.phases_completed,
            "phase_metrics": self.phase_metrics,
            "stop_reason": self._stop_reason,
            "phase_stop_reasons": self._phase_stop_reasons,
            "discovery_rounds": self._discovery_rounds,
            "round_metrics": self._round_metrics,
            "scan_strategy": self._scan_strategy,
            "elapsed_seconds": round(time.time() - self._start_time, 2),
        }

        # Emit all 8 contract artifacts
        self._save_json("discovery_plan.json", self._plan_steps)

        discovered_urls_list = [
            {"url": canon, "origin": ep.origin, "confidence": ep.confidence,
             "source": ep.source_url, "kb_assisted": ep.kb_assisted}
            for canon, ep in sorted(self.discovered_urls.items())
        ]
        self._save_json("rt0_discovered_urls.json", {
            "url_list": [url_entry["url"] for url_entry in discovered_urls_list],
            "param_templates": getattr(self, "_legacy_param_templates", []),
            "count": len(discovered_urls_list),
            "urls": discovered_urls_list,
        })
        self._save_json("discovered_endpoints.json", endpoints_list)
        self._save_json("discovered_forms.json", self.discovered_forms)
        self._save_json("discovered_assets.json", {
            "js_css": self.discovered_assets,
            "sourcemaps": self.sourcemaps_found,
        })
        self._save_json("coverage_metrics.json", coverage)
        self._save_json("install_log.json", self.install_log)
        self._save_json("discovery_kb_updates.json", self.kb_updates)

        # Extra artifacts
        self._save_json("rejected_external_urls.json", list(set(self.rejected_external)))
        self._save_json("stop_reason.json", {
            "global": self._stop_reason,
            "phases": self._phase_stop_reasons,
        })
        if self.sourcemaps_found:
            self._save_json("sourcemaps_found.json", self.sourcemaps_found)
        if self.js_secrets_suspects:
            self._save_json("js_secrets_suspects.json", self.js_secrets_suspects)

        # Store tool effectiveness to KB
        self._kb_store("tool_effectiveness", json.dumps(coverage),
                       {"host": self.target_host, "type": "coverage"})

        self._phase_stop_reasons["phase6"] = "COMPLETED"
        self.phases_completed.append("phase6")
        self.phase_metrics["phase6"] = {
            "elapsed_sec": round(time.time() - pb.start_time, 2),
        }

        # Phase 6 status
        self._emit_phase_status(6, True, "COMPLETED",
                                0, time.time() - pb.start_time, 0)

        # DISCOVERY_COVERAGE single-line log (per spec)
        xhr_count = self.phase_metrics.get("phase3", {}).get("xhr_captured", 0)
        enum_found_count = self.phase_metrics.get("phase4", {}).get("urls_added", 0)
        params_count = sum(len(ep.params) for ep in self.discovered_urls.values())
        logger.info(
            f"DISCOVERY_COVERAGE urls={len(self.discovered_urls)} "
            f"paths={len(unique_paths)} xhr={xhr_count} "
            f"forms={len(self.discovered_forms)} params={params_count} "
            f"assets={len(self.discovered_assets)} enum_found={enum_found_count} "
            f"dedup_dropped={self._dedup_dropped} soft404_hits={self._soft404_hits} "
            f"stop={self._stop_reason}"
        )

    # ==================================================================
    # Contract Adapter Layer
    # ==================================================================

    def _adapt_to_legacy_contract(self) -> Dict[str, Any]:
        """Map orchestrator output to legacy RouteDiscoveryAgent.discover() contract."""
        # Dedup forms
        seen_forms = set()
        unique_forms = []
        for form in self.discovered_forms:
            key = (
                form.get("action_url", ""),
                form.get("method", ""),
                frozenset(form.get("input_names", [])),
            )
            if key not in seen_forms:
                seen_forms.add(key)
                unique_forms.append(form)

        url_sources_list = []
        for canon, ep in sorted(self.discovered_urls.items()):
            url_sources_list.append({"url": canon, "source": ep.source_url})

        return {
            # Legacy mandatory keys
            "urls_count": len(self.discovered_urls),
            "params_count": sum(len(ep.params) for ep in self.discovered_urls.values()),
            "forms_count": len(self.discovered_forms),
            "top_candidates": [c.to_legacy_dict() for c in getattr(self, "final_candidates", [])] or getattr(self, "_legacy_top_candidates", []),
            "parameter_candidates": getattr(self, "final_candidates", []), # Batch 1 enriched set
            # v3/v4 optional keys
            "forms_detected_total": len(self.discovered_forms),
            "forms_detected_unique": len(unique_forms),
            "forms_detected": len(unique_forms),
            "forms_unique": len(unique_forms),
            "js_urls_detected": self._js_urls_count,
            "pages_crawled": self._pages_crawled,
            "url_sources": url_sources_list,
            "param_templates": getattr(self, "_legacy_param_templates", []),
            "sitemap_count": self._sitemap_count,
            "robots_rules_count": self._robots_rules,
            # Orchestrator-only keys (ignored by legacy consumers)
            "orchestrator_coverage": self.phase_metrics,
            "phases_completed": self.phases_completed,
            "profile": self.profile,
            "stop_reason": self._stop_reason,
        }

        # Batch 1: Persist the enriched parameter set for downstream or standalone consumers
        candidates = getattr(self, "final_candidates", [])
        if candidates:
            # Use asdict for dataclass-to-dict conversion
            candidate_dicts = [asdict(c) if hasattr(c, "__dataclass_fields__") else c for c in candidates]
            self._save_json("parameter_candidates.json", candidate_dicts)
            logger.info(f"DISCOVERY_ARTIFACT_PERSISTED: parameter_candidates.json (count={len(candidates)})")

        return legacy_contract

    # ==================================================================
    # Helpers
    # ==================================================================

    def _save_json(self, filename: str, data: Any):
        """Save JSON artifact via collector."""
        if not self.collector:
            return
        try:
            content = json.dumps(data, indent=2, default=str, ensure_ascii=False)
            self.collector.add_raw_evidence(filename, content)
        except Exception as e:
            logger.error(f"Failed to save artifact {filename}: {e}")

    def _kb_store(self, item_type: str, text: str, metadata: Dict):
        """Store item in KB (ChromaDB) if available."""
        if not self.vector_db:
            return
        try:
            metadata["item_type"] = item_type
            metadata["timestamp"] = datetime.now(timezone.utc).isoformat()
            self.vector_db.add_knowledge(text, metadata)
            self.kb_updates.append({
                "type": item_type,
                "metadata": metadata,
                "reason": f"Stored {item_type} for future discovery reference",
            })
        except Exception as e:
            logger.debug(f"KB store failed ({item_type}): {e}")

    def _kb_query(self, query: str, top_k: int = 3) -> List[Dict]:
        """Query KB for hints. Results are always marked as KB_HINT."""
        if not self.vector_db:
            return []
        try:
            return self.vector_db.search_knowledge(query, top_k=top_k)
        except Exception:
            return []
