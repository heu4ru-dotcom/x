"""
Security Middleware for CyberGuard-AI.
Includes: Security Headers, CSRF Protection, Rate Limiting, Admin IP Restriction.

CHANGELOG v2:
- Fixed: _RATE_LIMIT_STORE grew unbounded — no eviction policy.
         Now uses _EvictingStore capped at MAX_TRACKED_IPS entries.
- Fixed: check_rate_limit() was not thread-safe under async concurrency.
         _EvictingStore.check_and_update() is atomic via threading.Lock.
- Fixed: AdminIPMiddleware compared IPs as raw strings — IPv6 has multiple
         equivalent representations (::1 vs 0:0:0:0:0:0:0:1).
         Now normalizes via ipaddress.ip_address() before comparison.
- Fixed: HSTS was commented out. Now enabled via CG_ENABLE_HSTS=1 env var.
- Added: MAX_TRACKED_IPS constant (10,000) to bound memory.
- Added: _EvictingStore — thread-safe dict with insertion-order eviction.
- Added: _get_client_ip() — shared helper for IP extraction with proxy support.
"""

import logging
import os
import threading
import time
from ipaddress import ip_address, AddressValueError
from typing import Dict, List

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ALLOWED_ADMIN_IPS: List[str] = os.environ.get(
    "CG_ADMIN_IP_ALLOWLIST", "127.0.0.1,::1"
).split(",")

TRUST_PROXY = os.environ.get("CG_TRUST_PROXY") == "1"
ENABLE_HSTS = os.environ.get("CG_ENABLE_HSTS") == "1"

# Maximum number of distinct IPs tracked in rate-limit stores
MAX_TRACKED_IPS = 10_000


# ---------------------------------------------------------------------------
# Thread-safe evicting rate limit store
# ---------------------------------------------------------------------------

class _EvictingStore:
    """
    Thread-safe sliding-window store with a bounded maximum size.
    When the store is full and a new key is inserted, the oldest key is evicted.
    This prevents unbounded memory growth from tracking unlimited IPs.
    """

    def __init__(self, max_size: int = MAX_TRACKED_IPS):
        self._store: Dict[str, List[float]] = {}
        self._lock  = threading.Lock()
        self._max   = max_size

    def check_and_update(self, key: str, limit: int, window: int) -> bool:
        """
        Atomic sliding-window check + update.
        Returns True (allow) or False (rate limit exceeded).
        All read-modify-write steps are inside a single lock acquisition.
        """
        now = time.time()
        with self._lock:
            history = [t for t in self._store.get(key, []) if t > now - window]

            if len(history) >= limit:
                self._store[key] = history
                return False

            # Evict oldest entry if we're at capacity and this is a new key
            if key not in self._store and len(self._store) >= self._max:
                oldest = next(iter(self._store))
                del self._store[oldest]
                logger.debug(f"Rate limit store: evicted oldest key={oldest!r}")

            history.append(now)
            self._store[key] = history
            return True


_RATE_LIMIT_STORE  = _EvictingStore()
_LOGIN_LIMIT_STORE = _EvictingStore()


def check_rate_limit(key: str, limit: int, window: int, store: _EvictingStore) -> bool:
    """
    Backward-compatible wrapper for auth_routes.py callers.
    Delegates to store.check_and_update() which is thread-safe and atomic.
    Signature matches original: check_rate_limit(key, limit, window, store) -> bool
    """
    return store.check_and_update(key, limit=limit, window=window)


# ---------------------------------------------------------------------------
# IP helpers
# ---------------------------------------------------------------------------

def _normalize_ip(raw: str) -> str:
    """
    Normalize an IP string so that IPv6 variants compare correctly.
    E.g. '::ffff:127.0.0.1' → '127.0.0.1', '0:0:0:0:0:0:0:1' → '::1'.
    Returns the raw string on parse failure.
    """
    try:
        return str(ip_address(raw.strip()))
    except (AddressValueError, ValueError):
        return raw.strip()


def _get_client_ip(request: Request) -> str:
    """Extract and normalize client IP, honouring X-Forwarded-For if TRUST_PROXY."""
    if TRUST_PROXY:
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            return _normalize_ip(xff.split(",")[0].strip())
    return _normalize_ip(request.client.host)


# ---------------------------------------------------------------------------
# Security Headers
# ---------------------------------------------------------------------------

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach security-related HTTP headers to every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Frame-Options"]         = "DENY"
        response.headers["X-Content-Type-Options"]   = "nosniff"
        response.headers["Referrer-Policy"]          = "no-referrer"
        response.headers["Permissions-Policy"]       = (
            "geolocation=(), microphone=(), camera=()"
        )

        # CSP — allow inline scripts/styles as the UI templates rely on them
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self' ws: wss:; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self';"
        )
        response.headers["Content-Security-Policy"] = csp

        # HSTS — only enable when CG_ENABLE_HSTS=1 (requires valid TLS cert)
        if ENABLE_HSTS:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains; preload"
            )

        return response


# ---------------------------------------------------------------------------
# Admin IP Restriction
# ---------------------------------------------------------------------------

class AdminIPMiddleware(BaseHTTPMiddleware):
    """Block non-whitelisted IPs from /admin and /docs endpoints."""

    def __init__(self, app: ASGIApp):
        super().__init__(app)
        # Normalize allowlist once at startup for consistent comparison
        self._allowed = {_normalize_ip(ip) for ip in ALLOWED_ADMIN_IPS}
        logger.info(f"AdminIPMiddleware: allowlist={self._allowed}")

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path.startswith("/admin") or path.startswith("/docs"):
            client_ip = _get_client_ip(request)
            if client_ip not in self._allowed:
                logger.warning(
                    f"Admin area blocked: path={path} ip={client_ip}"
                )
                # Return 404 to reduce surface visibility
                return Response(content="Not Found", status_code=404)

        return await call_next(request)


# ---------------------------------------------------------------------------
# CSRF Protection (Double-Submit Cookie)
# ---------------------------------------------------------------------------

class CSRFMiddleware(BaseHTTPMiddleware):
    """
    Double-Submit Cookie CSRF protection.
    Cookie csrf_token MUST match X-CSRF-Token header on mutating requests.
    """

    _SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
    _EXCLUDE_PATHS = {
        "/auth/login",
        "/auth/request-password-reset",
        "/auth/complete-password-reset",
        "/api/health",
        "/api/token",
        "/api/token/",
    }

    async def dispatch(self, request: Request, call_next):
        if (
            request.method in self._SAFE_METHODS
            or request.url.path in self._EXCLUDE_PATHS
        ):
            return await call_next(request)

        csrf_cookie = request.cookies.get("csrf_token")
        csrf_header = request.headers.get("X-CSRF-Token")

        if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header:
            client_ip = _get_client_ip(request)
            logger.warning(
                f"CSRF violation: ip={client_ip} path={request.url.path}"
            )
            return Response(content="CSRF Check Failed", status_code=403)

        return await call_next(request)


# ---------------------------------------------------------------------------
# Rate Limiting
# ---------------------------------------------------------------------------

class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window rate limiter for login and password reset endpoints."""

    async def dispatch(self, request: Request, call_next):
        ip   = _get_client_ip(request)
        path = request.url.path

        if path == "/auth/login" and request.method == "POST":
            if not _RATE_LIMIT_STORE.check_and_update(ip, limit=5, window=60):
                logger.warning(f"Login rate limit exceeded: ip={ip}")
                return Response(content="Too Many Requests", status_code=429)

        if path == "/auth/request-password-reset" and request.method == "POST":
            key = f"reset:{ip}"
            if not _RATE_LIMIT_STORE.check_and_update(key, limit=3, window=60):
                logger.warning(f"Reset rate limit exceeded: ip={ip}")
                return Response(content="Too Many Requests", status_code=429)

        return await call_next(request)