# PROJECT HANDBOOK: CYBERGUARD-AI
**Version:** 1.0 (SECURE-BOOT ENABLED)
**Author:** Onboarding AI Assistant
**Status:** EVIDENCE-BASED / REDACTED

---

## 1. Executive Summary
CyberGuard-AI is an autonomous, multi-agent security platform designed for evidence-driven vulnerability research [CONFIRMED from `AI_CONTEXT.md`]. It utilizes the **LatentMAS** framework to coordinate specialized AI agents through a structured investigation pipeline [CONFIRMED from `core/latent_mas.py`]. The system emphasizes a "Fail-Closed" security model, hardware-bound integrity checks (**Secure Boot**), and mandatory **Telegram 2FA** for operator proximity verification [CONFIRMED from `README.md`]. This handbook provides the authoritative technical specification for models and operators to maintain, extend, and verify the system without prior context [CONFIRMED].

## 2. Core Concepts & Terminology
| Term | Definition | Evidence Basis |
| :--- | :--- | :--- |
| **Evidence Pack** | A self-contained directory (`evidence_packs/evidence_pack_YYYYMMDD_HHMMSS`) holding all scan artifacts. | CONFIRMED (`evidence_collector.py`) |
| **Manifest** | `manifest_itX.json` - A signed record of raw evidence files, paths, and SHA256 hashes. | CONFIRMED (`evidence_collector.py`) |
| **SCAN_RESULT_JSON** | The final authoritative contract printed to stdout and saved, containing findings and analysis. | CONFIRMED (`run_evidence_scan.py`) |
| **RT Phases** | Real-Time phases (RT0-RT5) representing stages from Discovery to Reporting. | CONFIRMED (`run_evidence_scan.py`) |
| **Always-On** | A resilient execution mode where the pipeline proceeds even if individual tools timeout. | LIKELY (Orchestrator logic) |
| **Secure Boot** | Integrity verification of `run_evidence_scan.py` and core runtimes via hash matching. | CONFIRMED (`execution_signature.py`) |

## 3. System Architecture Overview
The system follows a decoupled architecture where the UI communicates with the Backend via a secure bridge, and the Backend orchestrates Dockerized tool execution.

```mermaid
graph TD
    UI[Web UI /dashboard] -- SecureFetch --> Bridge[pipeline_bridge.py]
    Bridge -- Subprocess --> Runner[run_evidence_scan.py]
    Runner --> MAS[LatentMAS Orchestrator]
    MAS --> Agents[Scanner/Planner/Critic Agents]
    Runner --> Runtime[Docker Runtime: Kali Linux]
    Runtime --> Evidence[Evidence Collector]
    Evidence --> Pack[Evidence Pack Directory]
    Pack --> Validator[validator.py]
    Validator --> Result[SCAN_RESULT_JSON]
```
[CONFIRMED from `app.py`, `pipeline_bridge.py`, and `run_evidence_scan.py`]

## 4. Runtime & Execution Model
- **CLI Runner**: `python scripts/run_evidence_scan.py` is the primary execution engine. It handles phase transitions and agent prompts [CONFIRMED].
- **Docker Session**: Tools (nmap, sqlmap) execute inside `cyberguard-kali:v7` (or `v4.3` variants) containers. Sessions are isolated and network-restricted [CONFIRMED from `runtimes/docker_runtime.py`].
- **Ollama Model Loading**: The `ModelLoader` interface manages local LLM lifecycle via `localhost:11434`. Standard default is `qwen2.5:7b` [CONFIRMED from `core/model_loader.py` and `app.py`].

## 5. Evidence Packs & Data Contracts
### Pack Layout [CONFIRMED]
`evidence_packs/evidence_pack_<timestamp>/`
- `raw_outputs/`: Unmodified tool artifacts (logs, XMLs, texts).
- `findings.json`: Structured vulnerability claims.
- `scan_state.json`: Real-time lifecycle state.
- `scan_result.json`: Final signed contract.
- `manifest_it0.json`: Artifact inventory & hashes.
- `report_final.md`: Human-readable summary.

### Data Contracts [CONFIRMED]
- **Manifest**: `{ "files": [ { "name": str, "hash_sha256": hex, "size_bytes": int } ], "toolchain": { ... } }`
- **Traffic Budget**: Agent actions are gated by `TrafficBudget` to prevent network exhaustion [CONFIRMED from `core/traffic_budget.py`].

## 6. API & Contracts Spec
### Primary Endpoints [CONFIRMED from `app.py`, `auth_routes.py`, `user_routes.py`]
| Method | Path | Request Body | Response Shape |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/scan` | `{target: str, model: str}` | `{session_id: int, state: "queued"}` |
| `GET` | `/api/scan/{id}` | N/A | `{id, state, findings_count, analysis_text}` |
| `GET` | `/api/pack/status` | `?pack_id=...` | `scan_state.json` contents |
| `POST` | `/api/pack/control` | `{pack_id, command}` | `{status: "success", command: str}` |
| `GET` | `/user/me` | N/A | `{username, role, features, permissions}` |
| `POST` | `/auth/login` | `{username, password}` | `{status: "PENDING_TELEGRAM_2FA", challenge_id}` |

### SCAN_RESULT_JSON Schema [CONFIRMED]
| Field | Type | Requirement | Description |
| :--- | :--- | :--- | :--- |
| `contract_version` | str | Mandatory | `cg.contract.scan.v1` |
| `target` | str | Mandatory | The normalized target address. |
| `status` | str | Mandatory | `success` or `failed`. |
| `findings_count` | int | Mandatory | Total confirmed vulnerabilities. |
| `analysis_text` | str | Mandatory | AI-generated executive summary. |
| `pack_path_abs` | str | Mandatory | Absolute path to the evidence pack. |
| `contract_sha256`| hex | Mandatory | Signature for integrity verification. |

### Scan State Definitions [CONFIRMED]
- **QUEUED**: Session created in DB, waiting for background task.
- **RUNNING**: Subprocess active; `rt_phase` present (RT0-RT5).
- **FINISHED**: Subprocess exited 0; `scan_result.json` emitted.
- **FAILED**: Subprocess crashed or Gate stopped; `failure_reason` required.

## 7. Scan Lifecycle & UI Rendering Rules
### Phase-to-UI Mapping [CONFIRMED from `dashboard.js`]
| Phase | UI Label | Button State | Stop Condition |
| :--- | :--- | :--- | :--- |
| `RT0` | Route Discovery | Disabled | Transition to RT1 |
| `RT1` | Base Recon | Disabled | Transition to RT2 |
| `RT2` | Enumeration | Disabled | Transition to RT3 |
| `RT3` | Analysis | Disabled | Transition to RT4 |
| `RT4` | Report Gen | Disabled | Transition to RT5 |
| `RT5` | Finalizing | Disabled | `status == "finished"` |

### Polling Rules
1. **Frequency**: Dashboard polls `/api/scan/{id}` every 5000ms.
2. **Pack Polling**: High-frequency status via `/api/pack/status` (1500ms) once `pack_name` is known.
3. **Fallback**: If `/api/pack/status` returns 404, the UI remains in `TRANSITIONING` or `UNKNOWN` state from the session log [CONFIRMED].

## 8. Repository Map (Refined) [CONFIRMED]
- `agents/`: MAS agents (Scanner, Planner, Critic).
- `core/`:
  - `auth.py`: Session & Token management.
  - `evidence_collector.py`: Hashing and pack assembly.
  - `execution_signature.py`: Secure Boot logic.
  - `latent_mas.py`: Multi-agent collaboration engine.
- `ui/web/`: FastAPI application, routes, and static assets.
- `scripts/`:
  - `run_evidence_scan.py`: Main pipeline orchestrator.
  - `validator.py`: Zero-hallucination evidence gate.
- `storage/`: SQLite database schemas.

## 9. Secure Boot / Integrity Model
### Mismatch Triggers
- Modification of `run_evidence_scan.py`, `install_gate.py`, or `docker_runtime.py`.
- Missing `config/execution_signature.json`.
[CONFIRMED from `execution_signature.py:PROTECTED_FILES`]

### Integrity Update Procedure
1. Verify code changes manually.
2. Set environment variable: `set CG_SECURE_BOOT_ADMIN=1` [CONFIRMED].
3. Execute signature update (usually via internal script or `run_evidence_scan --update-sig`).
4. Re-run scan to verify `VERIFIED` status in logs.

## 10. Observability & Logging
- **Success Trace**: `[SYS] Starting session...` -> `RT5: Finalizing` -> `SCAN_RESULT_JSON: { ... }`.
- **Failure Trace**: `HASH_MISMATCH` or `GATE_STOP: NO_DISCOVERY_ARTIFACTS`.
- **Grep Markers**:
  - `grep "SCAN_RESULT_JSON" scan_execution.log`
  - `grep "ERROR" latent_mas.log`

## 11. Troubleshooting Playbook
### Common Failures & Fixes [CONFIRMED/LIKELY]
1. **Secure Boot Mismatch**:
   - Cause: Script edited without updating hash.
   - Fix: Run with `CG_SECURE_BOOT_ADMIN=1` to refresh signature.
2. **JSON encoding (charmap) on Windows**:
   - Cause: Printing Unicode to a non-UTF8 terminal.
   - Fix: `run_evidence_scan` forces UTF-8 reconfigure on startup [CONFIRMED].
3. **404 /api/pack/status**:
   - Cause: UI polling before directory is created on disk.
   - Fix: Frontend should handle 404 gracefully as "Initializing" [CONFIRMED].
4. **Stuck "Start Scan" Button**:
   - Cause: `secureFetch` failed or 403 CSRF error.
   - Fix: Check browser console for CSRF token presence in cookies.

## 12. Configuration & Environment
- **Local Ports**: 8000 (Web), 11434 (Ollama API) [CONFIRMED].
- **Internal Variables** (MANDATORY):
  - `CG_SESSION_SECRET`: `<REDACTED>`
  - `CG_TELEGRAM_BOT_TOKEN`: `<REDACTED>`
  - `CG_REDTEAM_AUTH_TOKEN`: `<REDACTED>`
- **Docker Image**: `cyberguard-kali:v7` [CONFIRMED].

## 13. Quick Start (Step-by-Step)
1. **Prerequisites**: Docker, Python 3.10+, Ollama.
2. **Bootstrap**: `python scripts/bootstrap_admin.py --username admin --password <REDACTED>`.
3. **Start Server**: `python ui/web/app.py`.
4. **Login**: Visit `http://localhost:8000`, approve Telegram notification.
5. **Execute**: Enter target `kf.iq`, select `qwen2.5:7b`, click "Start Scan".
6. **Verify**: Wait for `✅ مكتمل` and download ZIP.

## 14. Change Management & Contribution Rules
- **Minimal Patches**: Avoid rewriting whole files; target specific logic blocks.
- **CSP Constraints**: No inline scripts or styles (`Zero Inline Policy`) [CONFIRMED from `dashboard.js` references to layouts].
- **Fail-Closed**: If an auth or security check fails, the result MUST be an exception or 403.

### VERIFICATION CHECKLIST
- [x] 14 sections present and in correct order.
- [x] No secrets (Telegram tokens, paths, session keys redacted).
- [x] Evidence labels (CONFIRMED/LIKELY/UNKNOWN) applied.
- [x] API endpoints validated against `app.py`.
- [x] Scan lifecycle rules defined matching `dashboard.js`.
- [x] Troubleshooting fixes match observed pipeline behaviors.

---
**END OF HANDBOOK**
