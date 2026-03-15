# Unified Scan Architecture — Implementation Plan

## 1. Revised Product Model

CyberGuard-AI becomes a **single-scan product**. The user never chooses between "Standard Scan" and "Red Team Scan." Instead, they choose a **scan profile** that determines how deep the system goes:

| Profile | What Runs | Risk Level |
|---------|-----------|------------|
| **Quick** | Discovery + header analysis + basic checks | Safe, fast (~1-2 min) |
| **Standard** | Quick + SQLi/XSS/CSRF probes + directory scanning | Moderate (~5-10 min) |
| **Deep** | Standard + port scan + SSL analysis + subdomain + tech fingerprint | Network-level (~10-20 min) |
| **Adversarial** | Deep + credential brute-force + default creds + API key scan + full campaign orchestration | Offensive (~15-30 min) |

> [!IMPORTANT]
> All profiles share **one execution engine**, **one findings pipeline**, **one dashboard**, and **one report format**. The profile only controls which internal layers activate.

The Red Team internals (plugins, orchestrator, campaign model, ATT&CK mapping) are **not deleted** — they become the engine powering the Deep and Adversarial profiles.

---

## 2. User-Facing Workflow Redesign

### 2.1 Web UI

The [ScanRequest](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#190-197) form on [unified_dashboard.html](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/templates/unified_dashboard.html) shows:

```
Target:  [___example.com___]
Profile: [Quick ▼ | Standard | Deep | Adversarial]
Model:   [Gemini 2.0 Flash ▼]
[▶ Start Scan]
```

- No mention of "Red Team" in the UI
- Separate `/redteam` dashboard page → **deprecated**, merged into unified dashboard
- Separate `/redteam-dashboard` route → **redirect to `/unified-dashboard`**

### 2.2 API

```
POST /api/scan/start
{
  "target": "http://example.com",
  "profile": "adversarial",    ← replaces "mode": "deep"
  "model": "gemini-2.0-flash"
}
```

- `/api/redteam/*` endpoints → **deprecated** (functionality absorbed into `/api/dashboard/*`)
- Phase metrics (`/api/redteam/phase-metrics`) → moved to `/api/dashboard/phase-metrics`

### 2.3 CLI

```bash
# Single command, profile-based
python scripts/scan.py --target http://example.com --profile adversarial --output report.pdf

# Shorthand equivalents
python scripts/scan.py --target http://example.com                      # defaults to "standard"
python scripts/scan.py --target http://example.com --profile quick
python scripts/scan.py --target http://example.com --profile deep
```

- [scripts/redteam_ctl.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/scripts/redteam_ctl.py) → **deprecated**, functionality merged into `scripts/scan.py`

---

## 3. Unified Execution Architecture

### 3.1 End-to-End Lifecycle

```
User Request (target + profile)
  │
  ▼
┌──────────────────────────────────────────────┐
│ ScanEngine.run(target, profile)              │
│                                              │
│  Phase 1: Discovery (ALL profiles)           │
│  ├── URL crawling (Katana/custom)            │
│  ├── Parameter extraction                    │
│  └── Form detection                          │
│                                              │
│  Phase 2: Baseline Analysis (Quick+)         │
│  ├── Security header check                   │← header_analyzer plugin
│  └── Basic vulnerability indicators          │
│                                              │
│  Phase 3: Active Probes (Standard+)          │
│  ├── XSS payload injection                   │← xss_scanner plugin
│  ├── SQLi detection                          │← sqli_scanner plugin
│  ├── CSRF token checks                       │← csrf_detector plugin
│  └── Directory brute-force                   │← dir_bruteforce plugin
│                                              │
│  Phase 4: Infrastructure Recon (Deep+)       │
│  ├── Port scanning                           │← port_scanner plugin
│  ├── SSL/TLS analysis                        │← ssl_analyzer plugin
│  ├── Subdomain discovery                     │← subdomain_discovery plugin
│  └── Technology fingerprinting               │← tech_fingerprint plugin
│                                              │
│  Phase 5: Adversarial Validation (Adversarial)│
│  ├── Credential brute-force                  │← credential_checker plugin
│  ├── Default credentials scan                │← default_creds plugin
│  ├── API key/secret exposure scan            │← api_key_scanner plugin
│  └── Campaign orchestration (full ATT&CK)    │← orchestrator + all plugins
│                                              │
│  Phase 6: Report Generation (ALL profiles)   │
│  ├── Finding canonicalization                │
│  ├── Evidence binding                        │
│  ├── Risk scoring                            │
│  └── PDF / JSON / Dashboard push             │
└──────────────────────────────────────────────┘
```

### 3.2 Profile → Phase Mapping

| Phase | Quick | Standard | Deep | Adversarial |
|-------|-------|----------|------|-------------|
| 1. Discovery | ✅ | ✅ | ✅ | ✅ |
| 2. Baseline | ✅ | ✅ | ✅ | ✅ |
| 3. Active Probes | ❌ | ✅ | ✅ | ✅ |
| 4. Infrastructure | ❌ | ❌ | ✅ | ✅ |
| 5. Adversarial | ❌ | ❌ | ❌ | ✅ |
| 6. Reporting | ✅ | ✅ | ✅ | ✅ |

### 3.3 How Red Team Internals Fit

| Red Team Internal | New Role |
|-------------------|----------|
| [PluginRegistry](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/plugin_registry.py#28-250) + auto-discovery | Loads all 12 plugins; execution filtered by profile |
| [Orchestrator](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/orchestrator.py#93-304) + [Campaign](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/orchestrator.py#41-87) | Drives Phase 3-5 execution; campaign = internal scan phases |
| [PluginExecutionContext](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py#230-266) | Built by ScanEngine per-phase, passed to plugins |
| [ScopeGuard](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/safety.py#59-96) / [RateLimiter](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/safety.py#102-139) / [AuditLogger](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/safety.py#145-184) | Active for ALL profiles (safety is universal) |
| [AttackResult](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py#170-207) → `finding_adapter` | Converts plugin output → canonical findings pipeline |
| [PluginCapability](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py#68-83) flags | ScanEngine reads flags to decide routing (docker, destructive, etc.) |
| MITRE ATT&CK mapping | Included in Deep/Adversarial reports as coverage metadata |

---

## 4. What Stays vs What Changes

### ✅ Keep (No Changes)

| Component | Reason |
|-----------|--------|
| [redteam/models.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py) | Core data contracts still valid |
| [redteam/plugin_base.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/plugin_base.py) | Plugin ABC used by all 12 plugins |
| [redteam/plugin_registry.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/plugin_registry.py) | Auto-discovery drives profile-phase loading |
| `redteam/plugins/*.py` (all 12) | Execution engines — unchanged |
| [redteam/safety.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/safety.py) | ScopeGuard + RateLimiter + AuditLogger — universal |
| [redteam/scoring.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/scoring.py) | Advisory scoring — still valid |
| [redteam/orchestrator.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/orchestrator.py) | Campaign execution — drives phases internally |
| [redteam/tool_adapter_bridge.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/tool_adapter_bridge.py) | Tool wrapping — unchanged |
| [redteam/finding_adapter.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/finding_adapter.py) | RedTeamFinding → canonical — unchanged |
| [ui/reporting/schema.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/reporting/schema.py) | SecurityReportContractV2 — the ONE report schema |
| [ui/reporting/pdf_template.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/reporting/pdf_template.py) | PDF generation — unchanged |
| [ui/pipeline_bridge.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py) | SessionTracker, canonical session — unchanged |
| [ui/web/dashboard_routes.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/dashboard_routes.py) | Dashboard/reports API — unchanged |
| `tests/test_redteam_phase*.py` | All 147 tests — unchanged |

### 🔄 Rename / Reposition

| Current | New | Change |
|---------|-----|--------|
| `ScanRequest.mode: "standard"\|"deep"` | `ScanRequest.profile: "quick"\|"standard"\|"deep"\|"adversarial"` | Field rename |
| [redteam/redteam_report.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/redteam_report.py) | [redteam/redteam_report.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/redteam_report.py) (no rename) | Called internally by ScanEngine for all profiles |
| [scripts/redteam_ctl.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/scripts/redteam_ctl.py) | `scripts/scan.py` | Unified CLI entry point |
| [redteam/](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#259-269) directory name | Keep as [redteam/](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#259-269) | Internal implementation detail, not user-facing |

### 🗑️ Deprecate (as separate entry points)

| Component | Action |
|-----------|--------|
| `/redteam` page route | Redirect → `/unified-dashboard` |
| `/redteam-dashboard` route | Redirect → `/unified-dashboard` |
| `/api/redteam/campaigns` | Absorb into scan lifecycle, mark deprecated |
| `/api/redteam/results` | Replace with `/api/dashboard/findings-explorer` |
| `/api/redteam/sqlmap-report/*` | Move to `/api/dashboard/phase-detail` |
| `/api/redteam/results/filter` | Replace with existing findings explorer |
| `/api/redteam/metrics` | Merge into `/api/dashboard/overview` |
| `/api/redteam/compare` | Move to `/api/dashboard/compare` |
| `/api/redteam/tags` | Move to `/api/dashboard/tags` |
| `/api/redteam/admin/settings` | Move to `/api/admin/scan-settings` |
| `/api/redteam/alerts/config` | Move to `/api/admin/alerts` |
| `redteam_dashboard.html` template | Remove after deprecation period |

---

## 5. Findings and Evidence Unification

All results flow through **one canonical pipeline**:

```
Plugin.run()
  → AttackResult (with RedTeamFindings)
    → finding_adapter.adapt_to_canonical()
      → normalize_finding() from finding_contract.py
        → DB storage (findings table)
          → SessionTracker (live feed)
            → Dashboard (findings explorer)
            → PDF Report (SecurityReportContractV2)
```

### Key Rules:
1. **Every finding** (from any profile) gets a canonical [finding_id](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py#149-158) and flows to the same [findings](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py#431-515) DB table
2. **Evidence files** from all plugins go to the same `evidence_packs/{pack_id}/` directory
3. **The report** is always [SecurityReportContractV2](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/reporting/schema.py#60-67) — profile metadata is added to [ScanMetadata](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/reporting/schema.py#50-59):
   ```python
   ScanMetadata(
       scan_id="...",
       target="example.com",
       pack_name="...",
       profile="adversarial",        # ← NEW field
       phases_executed=["discovery", "baseline", "probes", "infra", "adversarial"],
       mitre_coverage={"T1190": "covered", ...},  # ← from ATT&CK mapping
   )
   ```
4. **Dashboard** shows all findings equally — a filter for `source_tool` lets users see which phase produced each finding

---

## 6. Migration Plan

### Migration Phase A: Profile Model (Low Risk)
1. Add [profile](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#820-830) field to [ScanRequest](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#190-197) (default `"standard"` for backwards compat)
2. Keep [mode](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#1027-1041) field → map internally: `mode="deep"` → `profile="deep"`
3. Create `core/scan_profiles.py` defining which plugins/phases each profile activates
4. Create `scripts/scan.py` as the unified CLI (wraps the same logic)
5. **No breaking changes** — existing [mode](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#1027-1041) field still works

### Migration Phase B: Execution Integration (Medium Risk)
1. Create `core/unified_scan_engine.py`:
   - Imports [PluginRegistry](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/plugin_registry.py#28-250), builds [PluginExecutionContext](file:///g:/shanon%20ai%20agent/cyberguard-ai/redteam/models.py#230-266)
   - Runs phases sequentially based on profile
   - Feeds findings into canonical pipeline via `finding_adapter`
2. Modify [pipeline_bridge.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py) → [run_cli_scan()](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py#1235-1429) to accept [profile](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#820-830) parameter
3. Wire the unified engine into the existing [run_scan_workflow()](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#1674-1824) in [app.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py)
4. Ensure [SessionTracker](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py#47-171) receives events from all phases uniformly

### Migration Phase C: UI Consolidation (Low Risk)
1. Update [unified_dashboard.html](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/templates/unified_dashboard.html) scan form: dropdown → 4 profiles
2. Add redirect from `/redteam` → `/unified-dashboard`
3. Move useful Red Team API endpoints to `/api/dashboard/*` namespace
4. Keep old `/api/redteam/*` endpoints working (302 redirects) for one release

### Migration Phase D: Cleanup (Low Risk)
1. Remove `redteam_dashboard.html` template
2. Remove old `/api/redteam/*` endpoints (after deprecation period)
3. Remove [scripts/redteam_ctl.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/scripts/redteam_ctl.py)
4. Update documentation and [QUICK_START_WEB_UI.md](file:///g:/shanon%20ai%20agent/cyberguard-ai/QUICK_START_WEB_UI.md)

---

## 7. UI / API / CLI Transition Strategy

| Interface | Current State | Transition | Final State |
|-----------|--------------|------------|-------------|
| **Web UI** | Two dashboards (unified + redteam) | Phase C: merge, redirect | One dashboard with profile selector |
| **API** | `/api/scan/start` + `/api/redteam/*` | Phase A-C: add profile, redirect old endpoints | One `/api/scan/*` + `/api/dashboard/*` |
| **CLI** | `redteam_ctl.py --target --category` | Phase A: new `scan.py --profile` | One [scan.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/tests/mock_crash_scan.py) with `--profile` flag |
| **Reports** | [SecurityReportContractV2](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/reporting/schema.py#60-67) (already unified) | Phase B: add [profile](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#820-830) to metadata | No change needed |

### Backwards Compatibility:
- `ScanRequest.mode="deep"` → internally maps to `profile="deep"` for one release
- `/api/redteam/*` → returns 301 to new endpoints for one release
- [scripts/redteam_ctl.py](file:///g:/shanon%20ai%20agent/cyberguard-ai/scripts/redteam_ctl.py) → prints deprecation warning pointing to `scripts/scan.py`

---

## 8. Risks and Design Safeguards

| Risk | Impact | Safeguard |
|------|--------|-----------|
| **Profile escalation** — Adversarial profile runs offensive tests that could disrupt targets | High | ScopeGuard enforces allowed_targets for ALL profiles. RateLimiter active universally. Adversarial requires explicit profile selection |
| **Execution timeout** — Deep/Adversarial profiles take too long | Medium | Per-plugin timeouts via `PluginCapability.default_timeout`. Phase-level timeout in unified engine. Cancel button on dashboard |
| **Breaking existing scans** — Migration breaks running scans | High | Phase A adds [profile](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#820-830) field with `default="standard"`, keeping [mode](file:///g:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#1027-1041) field working. No existing behavior changes until Phase D |
| **Dashboard confusion** — Users see mixed findings from different profile depths | Low | Add `source_phase` field to findings feed. Dashboard filter: "Phase: Discovery / Probes / Infrastructure / Adversarial" |
| **Plugin loading overhead** — Loading 12 plugins for Quick scan | Low | Profile → plugin filter: Quick only loads 1-2 plugins. Lazy loading via registry |
| **Evidence directory conflicts** — Multiple phases writing to same pack | Low | Already solved: each plugin writes to `evidence_packs/{pack_id}/` with unique filenames per plugin |

> [!CAUTION]
> The `Adversarial` profile should display a confirmation dialog in the Web UI:
> "This profile will perform active credential testing and secret scanning against the target. Ensure you have authorization."
