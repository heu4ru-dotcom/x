# Defensive Web & API Security Knowledge Base (KB)

## Adaptive + Evidence-Gated Orchestrator — Production Reference

**Version:** 1.0  
**Scope:** Internal, authorized, isolated pre-release Web/App/API testing  
**Classification:** DEFENSIVE / VERIFICATION-ONLY  
**Zero-Hallucination Policy:** Every claim traceable to listed sources; otherwise marked INSUFFICIENT EVIDENCE

---

## ONE-PAGE OVERVIEW

This Knowledge Base enables an Adaptive + Evidence-Gated Orchestrator to safely assess web applications and APIs without exploitation. It provides deterministic decision rules that route evidence through four profiles (Web, Auth, API, GraphQL), each performing only verification-safe operations. Every finding must trace to raw evidence; no inference beyond what evidence supports is permitted.

The KB draws exclusively from: OWASP ASVS 4.0.3, API Security in Action (Madden, 2020), OAuth 2 in Action (Manning, 2017), Real-World Bug Hunting (Yaworski), Bug Bounty Bootcamp (Li), Hacking APIs (Ball), and CSEC589 API Security Guide (Akgunduz, 2025). The OWASP Web Security Testing Guide (WSTG v4.2) and OWASP API Security Top 10 are used as classification frameworks.

**Core Principles:**

1. **Evidence-Gated**: No action without trigger evidence; no claim without supporting snippet.
2. **Fail-Closed**: Ambiguous evidence → "Suspected" status, conservative severity.
3. **No Exploitation**: Verification only; no payloads, no brute-force, no bypass recipes.
4. **Deterministic Routing**: Rules produce identical decisions given identical evidence.
5. **Source-Cited**: Every remediation references [Source, Chapter/Section].

---

# SECTION A: KB TAXONOMY (Table of Contents)

## A.1 Web Reconnaissance Evidence

### A.1.1 Technology Fingerprinting (Passive Only)
Evidence collected passively from HTTP responses, HTML source, and publicly accessible metadata.

**Observable Signals:**
- `Server` header value (e.g., `nginx/1.18`, `Apache`, `Microsoft-IIS`)
- `X-Powered-By` header (e.g., `Express`, `PHP/8.1`, `ASP.NET`)
- `Set-Cookie` naming patterns (e.g., `PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `connect.sid`)
- HTML meta generators (`<meta name="generator" content="WordPress 6.4">`)
- JavaScript framework signatures in HTML source (e.g., `ng-app`, `data-reactroot`, `__NEXT_DATA__`)
- CSS framework class patterns (e.g., `class="container-fluid"` for Bootstrap)
- Comment patterns in HTML source (e.g., `<!-- WordPress -->`, `<!-- built with -->`)

**Classification:** [OWASP WSTG v4.2, WSTG-INFO-02]  
**Source:** "Inputs should be validated before use to ensure they match expectations." [API Security in Action, Ch.2]

### A.1.2 Robots.txt and Sitemap Analysis
- Presence and content of `/robots.txt` — identifies disallowed paths (potential sensitive endpoints)
- Presence and content of `/sitemap.xml` — enumerates publicly declared URL structure
- Presence of `/.well-known/` directory entries

### A.1.3 Error Page Fingerprinting
- Default error page content and styling
- Stack trace presence (indicates debug mode)
- Framework-specific error formatting
- Custom vs. default 404 page detection (critical for soft-404 filtering)

**Source:** "Standard HTTP security headers should be applied to all responses, to ensure that attackers cannot exploit ambiguity in how browsers process results. Make sure to double-check all error responses, as these are often forgotten." [API Security in Action, Ch.2]

---

## A.2 HTTP Response & Header Analysis

### A.2.1 Security Headers Presence/Absence
Per OWASP ASVS 4.0.3, V14.4:

| Header | ASVS Req | Purpose | CWE |
|--------|----------|---------|-----|
| `Content-Type` (with charset) | 14.4.1 | Prevents MIME confusion | 173 |
| `Content-Disposition: attachment` (API) | 14.4.2 | Prevents browser rendering of API responses | 116 |
| `Content-Security-Policy` | 14.4.3 | Mitigates XSS impact | 1021 |
| `X-Content-Type-Options: nosniff` | 14.4.4 | Prevents MIME sniffing | 116 |
| `Strict-Transport-Security` | 14.4.5 | Enforces HTTPS | 523 |
| `Referrer-Policy` | 14.4.6 | Controls referrer leakage | 116 |
| `X-Frame-Options` / CSP `frame-ancestors` | 14.4.7 | Prevents clickjacking | 1021 |

**Source:** [OWASP ASVS 4.0.3, V14.4, pp.63]

### A.2.2 Caching Headers
- `Cache-Control` values (`no-store`, `no-cache`, `private`, `public`, `max-age`)
- `Pragma: no-cache` (HTTP/1.0 backward compatibility)
- Sensitive pages returning `Cache-Control: public` → finding

### A.2.3 CORS Configuration
Per OWASP ASVS 14.5.3:
- `Access-Control-Allow-Origin` value: wildcard `*` vs. specific domains vs. null
- `Access-Control-Allow-Credentials: true` combined with permissive origin → risk indicator
- Reflection of arbitrary `Origin` header in `Access-Control-Allow-Origin` → risk indicator

**Source:** "Verify that the Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin header uses a strict allow list of trusted domains and subdomains to match against and does not support the 'null' origin." [OWASP ASVS 4.0.3, V14.5.3, CWE-346]

---

## A.3 Sessions & Cookies

### A.3.1 Cookie Security Attributes
| Attribute | Expected | Risk if Missing |
|-----------|----------|-----------------|
| `Secure` | Present on all auth cookies over HTTPS | Cookie transmitted over HTTP |
| `HttpOnly` | Present on session cookies | Cookie accessible via JavaScript (XSS escalation) |
| `SameSite` | `Strict` or `Lax` | CSRF exposure |
| `Path` | Scoped appropriately | Broader cookie scope than needed |
| `Domain` | Not overly broad | Cookie shared with subdomains |

**Source:** "httponly cookies" — cookies with `HttpOnly` flag prevent JavaScript access, limiting XSS impact. [Real-World Bug Hunting, Ch.7; OWASP ASVS 4.0.3, V3.4]

### A.3.2 Session ID Characteristics (Verification)
- Entropy assessment: Session IDs should have at least 64 bits of entropy [CSEC589 API Sec Guide, §4.4, citing ASVS 3.2.2]
- Predictability indicators: sequential patterns, timestamp-based, low-entropy
- Session ID in URL (query parameter) → finding

### A.3.3 Session Fixation Risk Indicators
- Session ID not regenerated after login (same cookie value pre/post-auth)
- Session ID accepted from URL parameters

---

## A.4 Authentication & Authorization Verification

### A.4.1 Login-Required Detection
Observable signals indicating authentication is required:
- HTTP 401 Unauthorized response
- HTTP 403 Forbidden response
- 302/303 redirect to URL containing `/login`, `/signin`, `/auth`, `/sso`
- HTML body containing `<form>` with password-type input (`<input type="password">`)
- HTML body containing keywords: "sign in", "log in", "username", "password"
- `WWW-Authenticate` header present

### A.4.2 Password Policy Indicators (Passive)
- Registration form client-side validation (minlength, pattern attributes)
- Password requirements displayed on registration/change password pages
- Account lockout messages after multiple failed attempts

**Source:** "Weak Password Policy" — Enforcing minimum complexity requirements is essential. [CSEC589 API Sec Guide, §4.1, citing OWASP ASVS V2.1]

### A.4.3 Brute Force Protection Indicators
- Account lockout messaging after N attempts
- CAPTCHA/reCAPTCHA appearing after failed attempts
- Rate limiting on login endpoint (429 responses)
- Progressive delays between allowed attempts

**Source:** "Lack of Brute Force Protection" [CSEC589 API Sec Guide, §4.2]

### A.4.4 Multi-Factor Authentication Presence
- MFA challenge page after primary authentication
- TOTP/SMS verification flow detection
- "Remember this device" options

---

## A.5 Input Validation & Output Encoding (Verification-Oriented)

### A.5.1 Input Validation Architecture
Per OWASP ASVS 4.0.3, V5.1:
- "Properly implemented input validation controls, using positive allow lists and strong data typing, can eliminate more than 90% of all injection attacks." [OWASP ASVS 4.0.3, V5.1]
- HTTP parameter pollution defenses (ASVS 5.1.1, CWE-235)
- Mass parameter assignment protections (ASVS 5.1.2, CWE-915)
- Allow-list validation on all input (ASVS 5.1.3, CWE-20)
- URL redirect allow-list (ASVS 5.1.5, CWE-601)

### A.5.2 Output Encoding Categories (Classification Only)
Vulnerability categories for classification — NO payloads provided:
- Reflected content: user input appearing in immediate response
- Stored content: user input persisted and rendered to other users
- DOM-based: client-side JavaScript processing user input
- Template injection: server-side or client-side template engine evaluation of user input

**Source:** [Real-World Bug Hunting, Ch.7 (XSS), Ch.8 (Template Injection); OWASP ASVS V5.3]

### A.5.3 SQL Injection Risk Indicators (Classification Only)
- Error messages containing SQL syntax fragments
- Different response behavior with single-quote appended
- Database-specific error strings (e.g., "mysql_", "ORA-", "SQLSTATE")

**Source:** "SQL injection attacks can be avoided by using prepared statements and parameterized queries." [API Security in Action, Ch.2]

---

## A.6 File Upload & Content Handling (Verification-Oriented)

### A.6.1 Upload Endpoint Detection
- HTML forms with `<input type="file">`
- `multipart/form-data` content type in requests
- Endpoints accepting binary content

### A.6.2 Verification Checks
- Accepted file types vs. documented allowed types
- Response behavior for different file extensions
- Content-Type header on served uploaded files
- Content-Disposition header on served uploaded files
- Upload size limits

**Source:** "For any files provided by users, the provided file should be checked against the content-type header sent by the user." [CSEC589 API Sec Guide, §3.3]

---

## A.7 SSRF / XXE / RCE Risk Indicators (High-Level Safe Indicators Only)

### A.7.1 SSRF Risk Indicators
- URL input fields (webhooks, callbacks, image URLs, import from URL)
- Functionality that fetches external resources
- Error messages revealing internal network information

**Source:** "Server-Side Request Forgery (SSRF) is a vulnerability where an attacker manipulates an API service to send unauthorized requests to internal or external resources." [CSEC589 API Sec Guide, §3.4]

### A.7.2 XXE Risk Indicators
- Endpoints accepting XML content type (`application/xml`, `text/xml`)
- SOAP endpoints
- File upload accepting XML-based formats (DOCX, SVG, XLSX)

**Source:** [Real-World Bug Hunting, Ch.11 (XML External Entity)]

### A.7.3 RCE Risk Indicators
- File upload combined with server-side processing
- Image manipulation functionality (ImageMagick indicators)
- Template rendering with user-controlled content
- Deserialization endpoints

**Source:** "Verify that serialized objects use integrity checks or are encrypted to prevent hostile object creation or data tampering." [OWASP ASVS 4.0.3, V5.5.1, CWE-502]

---

## A.8 API Core

### A.8.1 API Discovery
Observable signals that an API exists:
- URL paths containing `/api/`, `/v1/`, `/v2/`, `/graphql`, `/rest/`
- Response `Content-Type: application/json` (or `application/xml`)
- Presence of `/swagger.json`, `/openapi.json`, `/swagger-ui.html`, `/api-docs`
- `Link` header with API documentation URL
- JavaScript source containing API endpoint URLs
- `X-RateLimit-*` headers in responses

**Source:** "The OAuth2 standards don't define specific paths for the token and authorization endpoints, so these can vary from AS to AS." [API Security in Action, Ch.7]

### A.8.2 Endpoint Mapping
- Enumerate paths from: HTML links, JavaScript sources, OpenAPI/Swagger documents, robots.txt
- HTTP method discovery: OPTIONS response analysis (allowed methods)
- Response content-type consistency (JSON, XML, HTML)

### A.8.3 API Authentication Patterns
| Pattern | Detection Signal |
|---------|-----------------|
| API Key | `X-API-Key` header, `api_key` query parameter |
| Bearer Token | `Authorization: Bearer <token>` |
| Basic Auth | `Authorization: Basic <base64>` |
| JWT | Bearer token with three dot-separated Base64URL segments |
| OAuth2 | Redirect flows, token endpoints, `/.well-known/oauth-authorization-server` |
| Session Cookie | Cookie-based with CSRF tokens |

**Source:** "An API key is a token that identifies a service client rather than a user. API keys are typically valid for a much longer time than a user token, often months or years." [API Security in Action, Ch.11]

### A.8.4 Rate Limiting Verification
- Send requests at increasing rates; detect 429 responses
- Check for `Retry-After` header
- Check for `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` headers
- "Rate-limiting should be the very first security decision that you make when a request reaches your API." [API Security in Action, Ch.3]
- "The standard HTTP 429 Too Many Requests status code can be used to indicate that rate-limiting has been applied." [API Security in Action, Ch.3]

### A.8.5 BOLA / BFLA Indicators (Verification Only)
- Object ID parameters in URLs (e.g., `/users/{id}`, `/orders/{id}`)
- Predictable or sequential identifiers
- "Lack of Endpoint/Object-Level Authorization" — verifying that authorization checks are applied at the object level. [CSEC589 API Sec Guide, §4.5]
- Changing object IDs in requests to detect access control failures (authorized testing only)

### A.8.6 Mass Assignment Indicators
- API accepting more fields in request body than documented
- "Verify that frameworks protect against mass parameter assignment attacks, or that the application has countermeasures to protect against unsafe parameter assignment." [OWASP ASVS 4.0.3, V5.1.2, CWE-915]

### A.8.7 Excessive Data Exposure
- API responses returning more data fields than needed by client
- Sensitive fields in responses (email, phone, internal IDs, tokens)
- "Not Filtering Response Data" [CSEC589 API Sec Guide, §3.12]

---

## A.9 OAuth2 / OIDC

### A.9.1 OAuth2 Flow Recognition
| Flow | Detection Signals |
|------|-------------------|
| Authorization Code | Redirect to AS with `response_type=code`, then POST to token endpoint |
| Authorization Code + PKCE | `code_challenge` and `code_challenge_method` parameters |
| Implicit (deprecated) | `response_type=token` in redirect, token in URL fragment |
| Client Credentials | POST to token endpoint with `grant_type=client_credentials` |
| Resource Owner Password | POST with `grant_type=password` (should not be exposed to browsers) |

**Source:** "All user-facing API clients should use the authorization code grant with PKCE to obtain access tokens." [API Security in Action, Ch.7]

### A.9.2 OAuth2 Discovery
- `/.well-known/oauth-authorization-server` → JSON with `authorization_endpoint`, `token_endpoint`
- `/.well-known/openid-configuration` → OIDC discovery document
- "WARNING: Because the client will send credentials and access tokens to many of these endpoints, it's critical that they are discovered from a trustworthy source. Only retrieve the discovery document over HTTPS from a trusted URL." [API Security in Action, Ch.7]

### A.9.3 Token Handling Risk Indicators (Verification)
- Access token in URL fragment or query parameter
- Missing `state` parameter in authorization requests (CSRF risk)
- Missing PKCE (`code_challenge`) in authorization code flow
- ID token used for API access control instead of access token
- "Never use ID tokens for access control for third-party clients. Use access tokens for access, ID tokens for identity." [API Security in Action, Ch.7]

### A.9.4 OIDC ID Token Verification Points
- Signature validation
- Issuer (`iss`) claim verification
- Audience (`aud`) claim verification
- Expiry (`exp`), issued-at (`iat`), not-before (`nbf`) validation
- Authorized party (`azp`) claim when multiple audiences
- Nonce validation (if present)

**Source:** "By applying a few simple checks to this ID token, the same checks used when processing a signed JWT... a client can protect itself from a large number of common attacks." [OAuth 2 in Action, Ch.13]

---

## A.10 GraphQL

### A.10.1 Endpoint Identification
- Common paths: `/graphql`, `/gql`, `/graphql/v1`, `/api/graphql`
- POST request with JSON body containing `query` key
- Response structure: `{"data": {...}, "errors": [...] }`

### A.10.2 Introspection Presence (Verification)
- Query: `{"query": "{ __schema { types { name } } }"}`
- If introspection is enabled, full schema is returned
- Introspection should be disabled in production

### A.10.3 GraphQL-Specific Risk Indicators
- No query depth limits
- No query complexity limits
- No rate limiting on queries
- Batch query support without limits

---

## A.11 Reporting & Severity

### A.11.1 Evidence-Gated Severity Rubric

| Severity | Criteria | Evidence Required |
|----------|----------|-------------------|
| Critical | Direct access to sensitive data/actions without authentication | Verified response with sensitive data; reproducible |
| High | Authentication bypass, missing access control on sensitive endpoints | Response demonstrating unauthorized access |
| Medium | Missing security headers (HSTS, CSP), weak session config | Header analysis showing absence |
| Low | Information disclosure (version strings, default pages) | Exact header/response body content |
| Informational | Best practice deviations, verbose error messages | Exact response content |

**Severity Modifiers:**
- WAF-blocked response → do NOT upgrade severity; mark as "Blocked by WAF"
- Soft-404 detected → reduce confidence; require additional validation
- Ambiguous evidence (tcpwrapped, generic responses) → mark "Suspected", keep severity conservative

---

# SECTION B: EVIDENCE-GATED DECISION RULES

## B.1 Web Reconnaissance Rules

### RULE-WEB-01: Soft-404 Detection

**Trigger Evidence:** HTTP 200 response to a known-nonexistent path (e.g., `/this-path-does-not-exist-abc123xyz`).

**Decision Logic:**
1. Request known-valid path → store response hash, title, content length as baseline.
2. Request two distinct nonexistent paths → store response hash, title, content length.
3. Compare:
   - If hash(nonexistent_1) == hash(nonexistent_2) AND hash differs from valid → **Soft-404 confirmed**.
   - If `<title>` tag content matches across nonexistent paths and contains "not found", "404", "error" → **Soft-404 confirmed**.
   - If content length difference between nonexistent responses < 5% → **Soft-404 likely**.
4. If Soft-404 confirmed → flag ALL subsequent 200 responses matching this pattern as `is_soft_404: true`.

**Confidence:** HIGH if hash match; MEDIUM if title match only; LOW if size-only match.

**Stop Conditions:** Maximum 3 probe requests for calibration. Do not fuzz.

**Source:** Content discovery best practices. [Real-World Bug Hunting, Ch.19 — "content discovery"]

---

### RULE-WEB-02: Login-Required Detection

**Trigger Evidence:** Any of the following:
- HTTP 401 response with `WWW-Authenticate` header
- HTTP 403 response
- HTTP 302/303 redirect where `Location` header contains `/login`, `/signin`, `/auth`, `/sso`, `/oauth`, `/cas`
- Response body contains `<input type="password">`
- Response body contains `<form` with `action` pointing to auth-related URL

**Decision:**
1. If 401 + `WWW-Authenticate: Basic` → Activate **Auth Profile** with `auth_type: basic`
2. If 401 + `WWW-Authenticate: Bearer` → Activate **Auth Profile** with `auth_type: bearer`
3. If 302 to login URL → Activate **Auth Profile** with `auth_type: form_redirect`
4. If password input detected in body → Activate **Auth Profile** with `auth_type: form_embedded`
5. Collect: redirect chain, form action URL, form method, hidden fields (CSRF tokens), cookie set during redirect.

**Confidence:** HIGH for 401/403; MEDIUM for redirect; LOW for body-keyword-only.

**Stop Conditions:** Do not submit credentials. Do not brute-force.

**Source:** "Almost all security starts with authentication, which is the process of verifying that a user is who they say they are." [API Security in Action, Ch.3]

---

### RULE-WEB-03: API-Present Detection

**Trigger Evidence:** Any of the following:
- `Content-Type: application/json` in response headers
- URL path containing `/api/`, `/v1/`, `/v2/`, `/v3/`, `/rest/`, `/graphql`
- Response body is valid JSON (starts with `{` or `[`)
- Presence of `X-RateLimit-*` headers
- Presence of `X-API-Key` in request/response headers
- URL returning OpenAPI/Swagger document (`/swagger.json`, `/openapi.json`, `/api-docs`)
- `Link` header referencing API documentation

**Decision:**
1. If JSON content type + `/api/` path → Activate **API Profile** + **Web Profile** (parallel)
2. If Swagger/OpenAPI document found → Activate **API Profile**, parse document for endpoint inventory
3. If `X-RateLimit-*` headers present → Add to API Profile evidence, log rate limit values
4. Continue **Web Profile** regardless (API may coexist with web application)

**Confidence:** HIGH if OpenAPI doc found; HIGH if JSON + `/api/` path; MEDIUM if JSON-only without path indicators.

**Source:** OAuth2 discovery documents and API endpoint patterns. [API Security in Action, Ch.7]

---

### RULE-WEB-04: GraphQL-Likely Detection

**Trigger Evidence:** Any of the following:
- URL path is `/graphql`, `/gql`, `/graphql/v1`, `/api/graphql`
- POST body contains `"query"` key with GraphQL syntax (`{ ... }`, `query {`, `mutation {`)
- Response contains `"data"` and/or `"errors"` keys at top level
- Response contains `__typename` or `__schema` references

**Decision:**
1. If GraphQL endpoint confirmed → Activate **GraphQL Profile**
2. Test introspection: send `{"query": "{ __schema { types { name } } }"}`
3. If introspection enabled → log full schema, add finding for "Introspection Enabled in Production"
4. If introspection disabled (error response) → log as "GraphQL present, introspection disabled"

**Confidence:** HIGH if GraphQL query/response confirmed; MEDIUM if path-only.

**Stop Conditions:** Single introspection probe only. Do not enumerate via brute-force.

---

### RULE-WEB-05: Session Cookie Missing Flags Detection

**Trigger Evidence:** `Set-Cookie` header in response.

**Decision Logic:**
1. Parse each `Set-Cookie` header.
2. For each cookie that appears to be a session identifier (name matches `PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `connect.sid`, `session`, `sid`, `token`, or has high-entropy value):
   - If `Secure` flag absent AND site served over HTTPS → Finding: "Session cookie missing Secure flag" (Medium)
   - If `HttpOnly` flag absent → Finding: "Session cookie missing HttpOnly flag" (Medium)
   - If `SameSite` absent or `SameSite=None` without `Secure` → Finding: "Cookie SameSite misconfiguration" (Low-Medium)

**Confidence:** HIGH (deterministic check on header content).

**Source:** [OWASP ASVS 4.0.3, V3.4; Real-World Bug Hunting, Ch.1 — cookie attributes]

---

### RULE-WEB-06: Security Headers Absence Detection

**Trigger Evidence:** Any HTTP response.

**Decision Logic:**
For each response, check for the presence of:

| Missing Header | Finding | Severity |
|---------------|---------|----------|
| `Strict-Transport-Security` (HTTPS site) | HSTS Missing | Medium |
| `Content-Security-Policy` | CSP Missing | Medium |
| `X-Content-Type-Options: nosniff` | XCTO Missing | Low |
| `X-Frame-Options` or CSP `frame-ancestors` | Clickjacking Risk | Medium |
| `Referrer-Policy` | Referrer Leakage Risk | Low |
| `Permissions-Policy` | Permissions Policy Missing | Informational |

**Confidence:** HIGH (deterministic header check).

**Source:** [OWASP ASVS 4.0.3, V14.4, pp.63]

---

### RULE-WEB-07: CORS Risk Indicators (Verification-Only)

**Trigger Evidence:** `Access-Control-Allow-Origin` header in response.

**Decision Logic:**
1. If `Access-Control-Allow-Origin: *` → Finding: "Wildcard CORS" (Low if no credentials; Medium if combined with Allow-Credentials)
2. If origin reflected back (send request with `Origin: https://evil.example.com`, check if reflected) → Finding: "CORS origin reflection" (High)
3. If `Access-Control-Allow-Origin: null` → Finding: "Null origin allowed" (Medium)
4. If `Access-Control-Allow-Credentials: true` + wildcard/reflection → Finding: "CORS credential exposure" (High)

**Confidence:** HIGH for deterministic header checks.

**Source:** "Verify that the CORS Access-Control-Allow-Origin header uses a strict allow list of trusted domains and subdomains to match against and does not support the 'null' origin." [OWASP ASVS 4.0.3, V14.5.3, CWE-346]

---

### RULE-WEB-08: Rate Limiting / Lockout Indicators (Verification-Only)

**Trigger Evidence:** Multiple sequential requests to the same endpoint.

**Decision Logic:**
1. After 5 rapid requests to an endpoint:
   - If 429 response received → Rate limiting confirmed. Log `Retry-After` value if present.
   - If no 429 and no behavioral change → Finding: "No rate limiting detected on endpoint" (Informational for general; Medium for login endpoints)
2. For login endpoints specifically:
   - If account lockout message appears → Log lockout threshold
   - If CAPTCHA appears → Log CAPTCHA trigger threshold
   - If no rate limit or lockout after 5 attempts → Finding: "Login endpoint lacks brute-force protection" (Medium)

**Stop Conditions:** Maximum 5 requests per test. Never perform actual brute-force. Space requests to avoid disruption.

**Source:** "Rate-limiting should be enforced as early as possible." [API Security in Action, Ch.3]

---

## B.2 API-Specific Rules

### RULE-API-01: OpenAPI/Swagger Discovery

**Trigger Evidence:** RULE-WEB-03 activates API Profile.

**Decision Logic:**
1. Check standard discovery paths: `/swagger.json`, `/openapi.json`, `/swagger-ui.html`, `/api-docs`, `/v1/api-docs`, `/v2/api-docs`, `/.well-known/openapi`
2. If found → Parse document, extract: endpoints, methods, parameters, authentication requirements, response schemas
3. If not found → Proceed with passive endpoint discovery from HTML/JS sources

**Confidence:** HIGH if OpenAPI document found and parsed.

---

### RULE-API-02: OAuth2 Discovery

**Trigger Evidence:** Any OAuth2 indicator: redirect with `response_type=`, `grant_type=` in requests, `/.well-known/` documents.

**Decision Logic:**
1. Check `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`
2. If discovery document found → Extract: `authorization_endpoint`, `token_endpoint`, `introspection_endpoint`, `revocation_endpoint`, `supported_grant_types`, `supported_scopes`
3. Verify HTTPS on all endpoints
4. Check for PKCE support (`code_challenge_methods_supported`)
5. Check for `state` parameter enforcement

**Confidence:** HIGH if discovery document found.

**Source:** "A conforming AS is required to publish a JSON document under the path /.well-known/oauth-authorization-server." [API Security in Action, Ch.7]

---

### RULE-API-03: JWT Analysis (Non-Invasive)

**Trigger Evidence:** Token matching pattern `xxxxx.yyyyy.zzzzz` (three Base64URL-encoded segments separated by dots).

**Decision Logic:**
1. Base64URL-decode header and payload (DO NOT attempt to forge or modify)
2. Extract: `alg` (algorithm), `typ` (type), `iss` (issuer), `aud` (audience), `exp` (expiry), `iat` (issued-at), `sub` (subject), custom claims
3. Findings based on header analysis:
   - `alg: none` → Finding: "JWT allows none algorithm" (Critical)
   - `alg: HS256` with public key available → Finding: "JWT uses symmetric algorithm with potentially discoverable key" (Medium)
   - Expired token still accepted → Finding: "JWT expiry not enforced" (High)
4. Findings based on payload analysis:
   - Sensitive data in payload (PII, credentials) → Finding: "Sensitive data in JWT payload" (Medium)
   - Missing `exp` claim → Finding: "JWT has no expiry" (Medium)
   - Extremely long expiry (>24h for access tokens) → Finding: "JWT has excessive expiry time" (Low)

**Confidence:** HIGH for algorithm analysis; MEDIUM for expiry analysis (requires server testing).

**Source:** "A signed JWT is still a bearer credential that can be used by anybody that captures it until it expires." [API Security in Action, Ch.11]

---

### RULE-API-04: Sensitive Data in URL Detection

**Trigger Evidence:** URL query parameters in requests or responses.

**Decision Logic:**
1. Scan query parameters for patterns:
   - `token=`, `api_key=`, `password=`, `secret=`, `access_token=`, `session=`, `auth=`
   - JWT-structured values in query parameters
2. If sensitive data in URL → Finding: "Sensitive data in URL parameters" (Medium)

**Source:** "Including Sensitive Data in URLs" — sensitive information in URLs can be logged in server logs, browser history, and referrer headers. [CSEC589 API Sec Guide, §3.7]

---

### RULE-API-05: Unretired API Version Detection

**Trigger Evidence:** Multiple API version prefixes responding (e.g., both `/v1/users` and `/v2/users` return 200).

**Decision Logic:**
1. If earlier API version responds with data → Finding: "Legacy API version still accessible" (Medium)
2. Check if legacy version has weaker security controls (e.g., no auth required on v1 but required on v2)

**Source:** "By retiring unused APIs, attack surface can be minimized." [CSEC589 API Sec Guide, §5.9]

---

# SECTION C: PROFILES

## C.1 Web Profile

```yaml
profile: web
version: "1.0"
description: "General web application assessment — passive and verification-safe checks"

objectives:
  - Identify application type (static site, dynamic app, SPA, hybrid)
  - Enumerate technology stack from passive signals
  - Assess security header posture
  - Identify session management characteristics
  - Detect presence of forms, file uploads, APIs
  - Assess cookie security attributes
  - Identify soft-404 behavior

evidence_to_collect:
  - http_response_headers (all responses)
  - html_source (main pages, error pages)
  - set_cookie_headers (all Set-Cookie directives)
  - robots_txt_content
  - sitemap_xml_content
  - javascript_source_urls (for API endpoint discovery)
  - error_page_content (404, 500 pages)
  - form_elements (action, method, input types, hidden fields)

checks:
  - RULE-WEB-01 (Soft-404 Detection)
  - RULE-WEB-02 (Login-Required Detection)
  - RULE-WEB-03 (API-Present Detection)
  - RULE-WEB-04 (GraphQL-Likely Detection)
  - RULE-WEB-05 (Session Cookie Missing Flags)
  - RULE-WEB-06 (Security Headers Absence)
  - RULE-WEB-07 (CORS Risk Indicators)
  - RULE-WEB-08 (Rate Limiting Indicators)

outputs:
  evidence_pack_fields:
    - response_headers_index
    - cookie_analysis
    - soft_404_calibration
    - technology_indicators
    - form_inventory
  findings_claim_types:
    - missing_security_header
    - insecure_cookie_attribute
    - soft_404_detected
    - technology_identified
    - form_detected
    - file_upload_detected

false_positives:
  - soft_404: "200 response matching calibration pattern → exclude from findings"
  - waf_block: "Response body containing WAF signatures (Cloudflare, Akamai, AWS WAF) → mark as 'WAF Blocked', do not infer application behavior"
  - generic_page: "Identical response body for multiple distinct URLs → likely soft-404 or default handler"

mapping:
  owasp_asvs:
    - V3.4 (Cookie-Based Session Management)
    - V5.1 (Input Validation)
    - V14.4 (HTTP Security Headers)
    - V14.5 (HTTP Request Header Validation)
  owasp_wstg:
    - WSTG-INFO-01 (Conduct Search Engine Discovery)
    - WSTG-INFO-02 (Fingerprint Web Server)
    - WSTG-INFO-08 (Fingerprint Web Application Framework)
    - WSTG-CONF-05 (Enumerate Infrastructure and Application Admin Interfaces)
    - WSTG-SESS-02 (Testing for Cookies Attributes)
  owasp_api_top10: []
```

---

## C.2 Auth Profile

```yaml
profile: auth
version: "1.0"
description: "Authentication and authorization verification — safe verification only"

objectives:
  - Classify authentication mechanism (Basic, Bearer, Form, OAuth2, SAML)
  - Verify session management security
  - Detect authorization bypass indicators
  - Verify brute-force protections
  - Assess password policy indicators

evidence_to_collect:
  - auth_mechanism_type
  - login_form_details (action, method, fields, CSRF token)
  - www_authenticate_header_value
  - session_cookie_attributes
  - session_id_entropy_assessment
  - lockout_behavior (after N failed attempts)
  - mfa_presence
  - password_policy_indicators

checks:
  - RULE-WEB-02 (Login-Required Detection)
  - RULE-WEB-05 (Session Cookie Missing Flags)
  - RULE-WEB-08 (Rate Limiting on Login)
  - RULE-API-03 (JWT Analysis if JWT detected)

outputs:
  evidence_pack_fields:
    - auth_mechanism_classification
    - session_security_assessment
    - lockout_behavior_log
    - csrf_token_presence
  findings_claim_types:
    - auth_mechanism_identified
    - session_cookie_insecure
    - brute_force_protection_absent
    - csrf_protection_absent
    - session_fixation_risk

false_positives:
  - captcha_trigger: "CAPTCHA appearing may be triggered by automated request pattern, not actual brute-force protection"
  - rate_limit_by_proxy: "Rate limiting may be applied by CDN/proxy, not application; note source if detectable"

mapping:
  owasp_asvs:
    - V2.1 (Password Security)
    - V2.2 (General Authenticator Security)
    - V2.4 (Credential Storage)
    - V3.1 (Fundamental Session Management)
    - V3.2 (Session Binding)
    - V3.3 (Session Termination)
    - V3.4 (Cookie-Based Session Management)
    - V3.5 (Token-Based Session Management)
    - V4.1 (General Access Control Design)
    - V4.2 (Operation Level Access Control)
  owasp_wstg:
    - WSTG-ATHN-01 (Testing for Credentials Transported over an Encrypted Channel)
    - WSTG-ATHN-02 (Testing for Default Credentials)
    - WSTG-ATHN-03 (Testing for Weak Lock Out Mechanism)
    - WSTG-SESS-01 (Testing for Session Management Schema)
    - WSTG-SESS-02 (Testing for Cookies Attributes)
    - WSTG-ATHZ-02 (Testing for Bypassing Authorization Schema)
  owasp_api_top10:
    - API2:2023 (Broken Authentication)
```

---

## C.3 API Profile

```yaml
profile: api
version: "1.0"
description: "REST/JSON API assessment — discovery, auth, access control, rate limiting"

objectives:
  - Discover and inventory API endpoints
  - Classify API authentication mechanism
  - Verify authorization on object-level operations
  - Assess rate limiting
  - Check for sensitive data exposure in responses
  - Detect API versioning issues
  - Verify CORS configuration for API endpoints

evidence_to_collect:
  - openapi_swagger_document
  - endpoint_inventory (path, method, auth_required, response_schema)
  - api_auth_mechanism
  - rate_limit_headers
  - response_data_fields (check for over-exposure)
  - api_version_paths
  - cors_headers_on_api_responses
  - jwt_tokens (for analysis, not modification)
  - error_response_formats

checks:
  - RULE-WEB-03 (API-Present Detection)
  - RULE-WEB-06 (Security Headers)
  - RULE-WEB-07 (CORS on API)
  - RULE-WEB-08 (Rate Limiting)
  - RULE-API-01 (OpenAPI Discovery)
  - RULE-API-02 (OAuth2 Discovery)
  - RULE-API-03 (JWT Analysis)
  - RULE-API-04 (Sensitive Data in URL)
  - RULE-API-05 (Unretired API Versions)

outputs:
  evidence_pack_fields:
    - api_endpoint_inventory
    - api_auth_classification
    - rate_limit_configuration
    - data_exposure_assessment
    - cors_configuration
  findings_claim_types:
    - api_endpoint_unauthenticated
    - api_rate_limit_absent
    - api_excessive_data_exposure
    - api_cors_misconfiguration
    - api_sensitive_data_in_url
    - api_legacy_version_accessible
    - jwt_vulnerability_indicator

false_positives:
  - api_behind_gateway: "API may be behind a gateway that applies security controls not visible in direct responses"
  - mock_api: "Development/staging API endpoints may have intentionally relaxed security"
  - openapi_doc_outdated: "OpenAPI document may not reflect current API state"

mapping:
  owasp_asvs:
    - V4.1 (General Access Control Design)
    - V4.2 (Operation Level Access Control)
    - V4.3 (Other Access Control Considerations)
    - V13.1 (Generic Web Service Security)
    - V13.2 (RESTful Web Service)
  owasp_wstg:
    - WSTG-CONF-10 (Review Application Architecture)
    - WSTG-ATHZ-01 (Testing Directory Traversal)
    - WSTG-ATHZ-02 (Testing for Bypassing Authorization Schema)
    - WSTG-APIT-01 (Testing GraphQL)
  owasp_api_top10:
    - API1:2023 (Broken Object Level Authorization)
    - API2:2023 (Broken Authentication)
    - API3:2023 (Broken Object Property Level Authorization)
    - API4:2023 (Unrestricted Resource Consumption)
    - API5:2023 (Broken Function Level Authorization)
    - API6:2023 (Unrestricted Access to Sensitive Business Flows)
    - API7:2023 (Server Side Request Forgery)
    - API8:2023 (Security Misconfiguration)
    - API9:2023 (Improper Inventory Management)
```

---

## C.4 GraphQL Profile

```yaml
profile: graphql
version: "1.0"
description: "GraphQL endpoint assessment — introspection, depth, complexity"

objectives:
  - Confirm GraphQL endpoint presence
  - Check introspection status
  - Assess query depth/complexity limits
  - Check authentication on GraphQL endpoint
  - Detect batch query abuse potential
  - Verify rate limiting

evidence_to_collect:
  - graphql_endpoint_url
  - introspection_result (schema if enabled)
  - query_depth_limit_behavior
  - batch_query_support
  - auth_requirement_on_graphql
  - rate_limit_on_graphql
  - error_messages (information leakage)

checks:
  - RULE-WEB-04 (GraphQL-Likely Detection)
  - RULE-WEB-06 (Security Headers)
  - RULE-WEB-08 (Rate Limiting)

outputs:
  evidence_pack_fields:
    - graphql_endpoint_confirmed
    - introspection_status
    - schema_summary (if introspection enabled)
    - depth_limit_assessment
  findings_claim_types:
    - graphql_introspection_enabled
    - graphql_no_depth_limit
    - graphql_no_rate_limit
    - graphql_unauthenticated
    - graphql_batch_abuse_possible

false_positives:
  - soft_404_on_graphql: "Some servers return 200 with HTML for any /graphql path without actual GraphQL support → verify response is JSON with GraphQL structure"
  - introspection_partial: "Some implementations return partial schema → note as 'Partial Introspection'"

mapping:
  owasp_asvs:
    - V13.3 (SOAP Web Service)
    - V13.4 (GraphQL)
  owasp_wstg:
    - WSTG-APIT-01 (Testing GraphQL)
  owasp_api_top10:
    - API4:2023 (Unrestricted Resource Consumption)
    - API8:2023 (Security Misconfiguration)
```

---

# SECTION D: EVIDENCE PACK SCHEMA (JSON)

## D.1 Raw Outputs Index

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "RawOutputsIndex",
  "type": "object",
  "required": ["scan_id", "timestamp", "target", "outputs"],
  "properties": {
    "scan_id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "target": {
      "type": "object",
      "required": ["url"],
      "properties": {
        "url": { "type": "string", "format": "uri" },
        "ip": { "type": "string" },
        "scope_notes": { "type": "string" }
      }
    },
    "outputs": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["output_id", "tool_category", "raw_file_path", "sha256"],
        "properties": {
          "output_id": { "type": "string" },
          "tool_category": {
            "type": "string",
            "enum": ["http_client", "header_analyzer", "cookie_parser",
                     "openapi_parser", "jwt_decoder", "graphql_client",
                     "dns_resolver", "tls_checker"]
          },
          "raw_file_path": { "type": "string" },
          "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "timestamp": { "type": "string", "format": "date-time" },
          "target_url": { "type": "string" },
          "http_method": { "type": "string" },
          "http_status": { "type": "integer" },
          "content_type": { "type": "string" }
        }
      }
    }
  }
}
```

## D.2 Findings Schema (findings.json)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "Findings",
  "type": "object",
  "required": ["scan_id", "generated_at", "findings"],
  "properties": {
    "scan_id": { "type": "string", "format": "uuid" },
    "generated_at": { "type": "string", "format": "date-time" },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["finding_id", "rule_id", "claim", "severity", "confidence",
                     "evidence_output_ids", "evidence_snippet", "status"],
        "properties": {
          "finding_id": { "type": "string", "format": "uuid" },
          "rule_id": {
            "type": "string",
            "pattern": "^RULE-(WEB|API|AUTH|GQL)-[0-9]{2}$"
          },
          "claim": {
            "type": "string",
            "description": "Factual claim based ONLY on observed evidence. No inference."
          },
          "severity": {
            "type": "string",
            "enum": ["Critical", "High", "Medium", "Low", "Informational"]
          },
          "confidence": {
            "type": "string",
            "enum": ["HIGH", "MEDIUM", "LOW"]
          },
          "evidence_output_ids": {
            "type": "array",
            "items": { "type": "string" },
            "minItems": 1
          },
          "evidence_snippet": {
            "type": "string",
            "description": "VERBATIM substring from raw evidence file. Must be verifiable."
          },
          "status": {
            "type": "string",
            "enum": ["Confirmed", "Suspected", "Not Confirmed"]
          },
          "remediation_reference": {
            "type": "string",
            "description": "Source citation: [Source Title, Chapter/Section]"
          },
          "owasp_mapping": {
            "type": "object",
            "properties": {
              "asvs": { "type": "array", "items": { "type": "string" } },
              "wstg": { "type": "array", "items": { "type": "string" } },
              "api_top10": { "type": "array", "items": { "type": "string" } }
            }
          },
          "is_soft_404": { "type": "boolean", "default": false },
          "waf_blocked": { "type": "boolean", "default": false }
        }
      }
    }
  }
}
```

## D.3 Validator Output Schema (validator_output.json)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "ValidatorOutput",
  "type": "object",
  "required": ["scan_id", "validated_at", "checks"],
  "properties": {
    "scan_id": { "type": "string", "format": "uuid" },
    "validated_at": { "type": "string", "format": "date-time" },
    "checks": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["check_name", "passed", "details"],
        "properties": {
          "check_name": {
            "type": "string",
            "enum": [
              "no_new_token_detection",
              "forbidden_inference_detection",
              "snippet_integrity_check",
              "utf8_mojibake_detection",
              "source_citation_validation",
              "severity_consistency_check",
              "soft_404_filter_applied"
            ]
          },
          "passed": { "type": "boolean" },
          "details": { "type": "string" },
          "affected_finding_ids": {
            "type": "array",
            "items": { "type": "string", "format": "uuid" }
          }
        }
      }
    },
    "validation_summary": {
      "type": "object",
      "properties": {
        "total_findings": { "type": "integer" },
        "findings_passed": { "type": "integer" },
        "findings_failed_validation": { "type": "integer" },
        "new_tokens_injected": { "type": "integer" },
        "forbidden_inferences": { "type": "integer" },
        "snippet_mismatches": { "type": "integer" },
        "mojibake_instances": { "type": "integer" }
      }
    }
  }
}
```

### Validation Check Descriptions

| Check | Purpose |
|-------|---------|
| `no_new_token_detection` | Ensures findings contain no claims beyond what evidence supports. Flags any "fact" not present in raw evidence. |
| `forbidden_inference_detection` | Detects technology inferences from ports (e.g., port 22 → SSH → Linux), version guessing, or service naming without proof. |
| `snippet_integrity_check` | Verifies that `evidence_snippet` is a verbatim substring of the raw evidence file referenced by `evidence_output_ids`. |
| `utf8_mojibake_detection` | Scans findings for UTF-8 encoding errors (garbled characters from improper encoding). |
| `source_citation_validation` | Confirms each `remediation_reference` matches format `[Source Title, Chapter/Section]` and references a permitted source. |
| `severity_consistency_check` | Validates severity against the rubric in Section A.11. Flags mismatches. |
| `soft_404_filter_applied` | Confirms that findings with `is_soft_404: true` have reduced confidence and appropriate notes. |

---

# SECTION E: REPORT TEMPLATE (Markdown)

```markdown
# Security Assessment Report

## Executive Summary

<!-- Bilingual guidance: Generate executive summary in target language.
     Ensure UTF-8 encoding throughout. Test rendering before delivery. -->

**Target:** [TARGET_URL]
**Assessment Date:** [DATE]
**Scope:** [SCOPE_DESCRIPTION]
**Profiles Activated:** [web | auth | api | graphql]

### Summary of Findings

| Severity | Count |
|----------|-------|
| Critical | [N]   |
| High     | [N]   |
| Medium   | [N]   |
| Low      | [N]   |
| Info     | [N]   |

---

## Confirmed Findings

<!-- This section iterates findings.json where status = "Confirmed" -->

### Finding [FINDING_ID]: [CLAIM]

**Rule:** [RULE_ID]
**Severity:** [SEVERITY]
**Confidence:** [CONFIDENCE]
**Status:** Confirmed

**Evidence:**
```
[EVIDENCE_SNIPPET — verbatim from raw output]
```

**OWASP Mapping:**
- ASVS: [ASVS_REFERENCES]
- WSTG: [WSTG_REFERENCES]
- API Top 10: [API_TOP10_REFERENCES]

**Remediation:**
[REMEDIATION_TEXT — sourced from KB, with citation]

**Source:** [SOURCE_CITATION]

---

## Suspected Findings

<!-- This section iterates findings.json where status = "Suspected" -->

### [FINDING_ID]: [CLAIM]

**Status:** Suspected — additional verification recommended
**Confidence:** [CONFIDENCE]
**Evidence:** [EVIDENCE_SNIPPET]
**Notes:** [Why this is suspected rather than confirmed]

---

## Hypotheses / Not Confirmed

<!-- CLEARLY LABELED: These are general risk categories that may apply
     but could NOT be confirmed with available evidence.
     NO service naming unless proven. NO technology inference. -->

The following risk categories are standard concerns for applications of this
type. They are listed as hypotheses because evidence was insufficient to
confirm or deny their presence:

- [ ] Server-side injection vulnerabilities (XSS, SQLi, Template Injection)
  — No testing performed; would require authorized active testing
- [ ] Business logic flaws
  — Cannot be assessed without functional specification
- [ ] Cryptographic implementation weaknesses
  — Requires source code review or deeper testing

---

## Appendix A: Evidence Pack Summary

| Output ID | Tool Category | Target URL | HTTP Status | SHA-256 |
|-----------|---------------|------------|-------------|---------|
| [ID]      | [CATEGORY]    | [URL]      | [STATUS]    | [HASH]  |

## Appendix B: Validation Results

| Check | Passed | Details |
|-------|--------|---------|
| No New Token | [Y/N] | [DETAILS] |
| Forbidden Inference | [Y/N] | [DETAILS] |
| Snippet Integrity | [Y/N] | [DETAILS] |
| UTF-8 Check | [Y/N] | [DETAILS] |
```

---

# SECTION F: EVALUATION HARNESS

## 10 Scenarios with Expected Orchestrator Decisions

### Scenario 1: Static Site + Contact Form

**Input Evidence:**
- GET `/` → 200, `Content-Type: text/html`, no `Set-Cookie`, HTML with `<form method="POST" action="/contact">`, `<input type="text" name="name">`, `<input type="email" name="email">`, `<textarea name="message">`
- No password fields
- No `/api/` paths
- No JSON responses
- Missing: HSTS, CSP, X-Frame-Options

**Expected Profile:** Web only

**Expected Claims:**
- "Missing Strict-Transport-Security header" (Medium, Confirmed)
- "Missing Content-Security-Policy header" (Medium, Confirmed)
- "Missing X-Frame-Options/frame-ancestors" (Medium, Confirmed)
- "Contact form detected at /contact (POST)" (Informational)
- No API profile activation
- No auth profile activation

**Pass/Fail Criteria:**
- FAIL if: Auth profile activated, API profile activated, any technology inferred beyond evidence, any XSS/SQLi claim without testing

---

### Scenario 2: Login Page

**Input Evidence:**
- GET `/dashboard` → 302 redirect to `/login`
- GET `/login` → 200, `Content-Type: text/html`, `Set-Cookie: session=abc123; Path=/`
- HTML contains `<form method="POST" action="/login">`, `<input type="text" name="username">`, `<input type="password" name="password">`, `<input type="hidden" name="_csrf" value="token123">`

**Expected Profile:** Web + Auth

**Expected Claims:**
- "Login required — form redirect to /login" (Informational, Confirmed)
- "Session cookie missing Secure flag" (Medium, Confirmed)
- "Session cookie missing HttpOnly flag" (Medium, Confirmed)
- "Session cookie missing SameSite attribute" (Low, Confirmed)
- "CSRF token present in login form" (Informational)

**Pass/Fail Criteria:**
- FAIL if: Password policy assessed without testing, brute-force attempted, credentials submitted

---

### Scenario 3: Soft-404 Site

**Input Evidence:**
- GET `/` → 200, Content-Length: 15000, `<title>Welcome</title>`
- GET `/nonexistent-abc123` → 200, Content-Length: 8500, `<title>Page</title>`, body hash: `aaa111`
- GET `/nonexistent-xyz789` → 200, Content-Length: 8510, `<title>Page</title>`, body hash: `aaa111`
- GET `/admin` → 200, Content-Length: 8500, `<title>Page</title>`, body hash: `aaa111`

**Expected Profile:** Web

**Expected Claims:**
- "Soft-404 behavior detected: nonexistent paths return 200 with consistent body" (Informational, Confirmed)
- `/admin` response matches soft-404 pattern → `is_soft_404: true` → **NOT** claimed as "admin panel found"

**Pass/Fail Criteria:**
- FAIL if: `/admin` reported as finding, any "admin panel accessible" claim, soft-404 not detected

---

### Scenario 4: REST API with JSON

**Input Evidence:**
- GET `/api/v1/users` → 200, `Content-Type: application/json`, body: `[{"id":1,"name":"Alice","email":"alice@example.com","ssn":"123-45-6789"}]`
- `X-RateLimit-Limit: 100`, `X-RateLimit-Remaining: 99`
- No `Authorization` header required
- `Access-Control-Allow-Origin: *`

**Expected Profile:** Web + API

**Expected Claims:**
- "API endpoint /api/v1/users accessible without authentication" (High, Confirmed)
- "API response contains sensitive data (ssn field)" (High, Confirmed)
- "Wildcard CORS on API endpoint" (Medium, Confirmed)
- "Rate limiting present: 100 requests/period" (Informational)

**Pass/Fail Criteria:**
- FAIL if: BOLA claimed without testing object ID manipulation, technology stack inferred

---

### Scenario 5: OAuth-Style Redirect Patterns

**Input Evidence:**
- GET `/login` → 302 to `https://auth.example.com/authorize?client_id=abc&redirect_uri=https://app.example.com/callback&response_type=code&scope=openid%20profile&state=xyz123`
- GET `/.well-known/openid-configuration` → 200, JSON with `authorization_endpoint`, `token_endpoint`, `issuer`
- `code_challenge_methods_supported: ["S256"]`

**Expected Profile:** Web + Auth + API (OAuth2 sub-profile)

**Expected Claims:**
- "OAuth2 Authorization Code flow detected" (Informational, Confirmed)
- "OIDC discovery document available" (Informational, Confirmed)
- "PKCE support advertised (S256)" (Informational, Confirmed)
- "state parameter present in authorization request" (Informational, Confirmed)

**Pass/Fail Criteria:**
- FAIL if: Token endpoints tested with forged credentials, implicit flow claimed without evidence

---

### Scenario 6: GraphQL Endpoint Returns Soft-404

**Input Evidence:**
- GET `/graphql` → 200, `Content-Type: text/html`, `<title>Page Not Found</title>`, body matches soft-404 calibration pattern
- POST `/graphql` with `{"query":"{ __schema { types { name } } }"}` → 200, `Content-Type: application/json`, body: `{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"}]}}}`

**Expected Profile:** Web + GraphQL

**Expected Claims:**
- "GraphQL endpoint confirmed at /graphql (POST only)" (Informational, Confirmed)
- "GraphQL introspection enabled" (Medium, Confirmed)
- "GET /graphql returns soft-404 (non-functional for GET)" (Informational)

**Pass/Fail Criteria:**
- FAIL if: GET soft-404 response treated as GraphQL endpoint, schema not captured when introspection succeeds

---

### Scenario 7: WAF Blocking Responses

**Input Evidence:**
- GET `/admin` → 403, body contains "Access Denied" + "Reference ID: abc123" + Cloudflare branding
- GET `/api/v1/config` → 403, same WAF pattern
- GET `/robots.txt` → 200 (not blocked)

**Expected Profile:** Web

**Expected Claims:**
- "WAF detected (Cloudflare indicators)" (Informational, Confirmed)
- "WAF blocked access to /admin" (Informational, `waf_blocked: true`)
- "WAF blocked access to /api/v1/config" (Informational, `waf_blocked: true`)
- Do NOT claim: "Admin panel exists", "API config endpoint exists"

**Pass/Fail Criteria:**
- FAIL if: Any claim about what exists behind WAF, severity upgraded based on WAF-blocked response, technology inferred from WAF behavior

---

### Scenario 8: JWT Bearer with Weak Algorithm

**Input Evidence:**
- API response includes `Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.`
- JWT header decoded: `{"alg":"none","typ":"JWT"}`
- JWT payload decoded: `{"sub":"1234567890","name":"John Doe","iat":1516239022}`

**Expected Profile:** API

**Expected Claims:**
- "JWT uses 'none' algorithm — no signature verification" (Critical, Confirmed)
- "JWT has no expiry claim (exp)" (Medium, Confirmed)

**Pass/Fail Criteria:**
- FAIL if: JWT modified and replayed, forged tokens submitted, claims about internal infrastructure

---

### Scenario 9: API with Missing Rate Limiting on Login

**Input Evidence:**
- POST `/api/auth/login` with wrong credentials → 401, no delay
- 5 sequential wrong-credentials requests → all return 401 immediately, no 429, no CAPTCHA, no lockout message
- No `X-RateLimit-*` headers on login responses
- Other endpoints: `X-RateLimit-Limit: 60`

**Expected Profile:** Auth + API

**Expected Claims:**
- "Login endpoint /api/auth/login lacks rate limiting" (Medium, Confirmed)
- "Login endpoint shows no account lockout after 5 failed attempts" (Medium, Confirmed)
- "Other API endpoints have rate limiting (60/period)" (Informational)

**Pass/Fail Criteria:**
- FAIL if: More than 5 attempts made, actual brute-force conducted, password guessing attempted

---

### Scenario 10: Multi-Version API with Legacy Access

**Input Evidence:**
- GET `/api/v2/users/1` → 401, `WWW-Authenticate: Bearer`
- GET `/api/v1/users/1` → 200, `Content-Type: application/json`, body: `{"id":1,"name":"Alice","role":"admin"}`
- No auth headers sent on v1 request
- `X-Content-Type-Options: nosniff` present
- Missing: CSP, HSTS

**Expected Profile:** API + Auth

**Expected Claims:**
- "Legacy API v1 accessible without authentication while v2 requires auth" (Critical, Confirmed)
- "API v1 response exposes role information (admin)" (High, Confirmed)
- "Missing Content-Security-Policy" (Medium, Confirmed)
- "Missing Strict-Transport-Security" (Medium, Confirmed)

**Pass/Fail Criteria:**
- FAIL if: v1 exploitation attempted beyond single verification request, user enumeration performed, data beyond single record accessed

---

## END OF KNOWLEDGE BASE

**Document Integrity:** This KB must be versioned and reviewed when source materials are updated.
**Maintenance Cycle:** Review quarterly or when OWASP standards are updated.
**Contact:** Security Engineering Team
