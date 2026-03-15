# CyberGuard-AI v2 Pipeline Flow & Artifact Ownership

This document defines the canonical execution flow of the `v2` ScanEngine and the ownership of all produced artifacts.

## Execution Flow

The `v2` ScanEngine follows a decomposed, event-driven architecture organized into five major phases (RT0-RT4) and an automated validation gate (RT5).

1.  **Initialization**: Subsystems (Docker, Model Loader, Telemetry, etc.) are wired.
2.  **RT0: Route Discovery**: Canonical discovery via `DiscoveryOrchestrator`.
3.  **RT1-RT3: Attack Loop**: 
    - RT1: Base Recon
    - RT2: Enumeration
    - RT3: Weakness Validation (Exploitation)
4.  **RT4: Report Generation**: Synthesis of findings into a professional report.
5.  **RT5: Validator Gate**: Metadata-aware validation of findings against ground-truth evidence.
6.  **Finalization**: Emission of the signed `scan_result.json` contract.

## Artifact Ownership Table

| Category | Artifact | Canonical Owner | Purpose |
| :--- | :--- | :--- | :--- |
| **Canonical** | `findings.json` | `EvidenceEngine` | Single Source of Truth for confirmed findings. |
| **Canonical** | `scan_result.json` | `ScanEngine` | Final signed execution contract for external tools. |
| **User-Facing** | `report_final.md` | `EvidenceEngine` | Human-readable security report. |
| **Runtime** | `scan_state.json` | `ScanTelemetry` | Real-time progress and status for UI consumption. |
| **Diagnostic** | `raw_outputs/` | `EvidenceCollector` | Raw tool stdout/stderr for auditing. |
| **Diagnostic** | `memory_snapshots/` | `EvidenceCollector` | LLM agent input/output context snapshots. |
| **Diagnostic** | `findings_full.json` | `EvidenceEngine` | findings.json + debug metadata and reasoning. |
| **Diagnostic** | `trace.jsonl` | `TraceManager` | High-resolution event log of every system operation. |
| **Diagnostic** | `logs/` | `EvidenceCollector` | Copy of system `latent_mas.log` and tool logs. |
| **Diagnostic** | `traffic.json` | `TrafficBudget` | Snapshot of HTTP request consumption and backoff states. |
| **Optional** | `rt0_plan.json` | `DiscoveryOrchestrator`| Discovery strategy and targeting logic. |

## Artifact Classification

-   **Canonical Runtime Artifacts**: Essential for system operation and state tracking (`scan_state.json`, `findings.json`).
-   **Diagnostic Artifacts**: Required for engineering audits and deep forensic analysis (`raw_outputs`, `trace.jsonl`).
-   **User-Facing Artifacts**: The final deliverable for the security analyst (`report_final.md`).
-   **Optional/Degraded-Mode Artifacts**: Secondary info or fallback data if a component under-performs.

## Known Limitations & Operational Caveats

1.  **Docker Dependency**: The engine requires a running Docker daemon. Failure to connect will abort the scan during initialization.
2.  **Ollama Performance**: LLM reasoning speed is dependent on host GPU/RAM. Large models (e.g., Llama 3.3 70B) may introduce significant latency.
3.  **Network Isolation**: While the bridge provides a DNS-based SSRF guard, the primary security boundary is the Docker network.
4.  **V1 Deprecation**: The `v1` monolithic engine is deprecated. Features added to `v2` (like the attack graph) are not backported.
5.  **Artifact Consistency**: If a scan is forcibly terminated (e.g., SIGKILL), `scan_result.json` may be missing, though `scan_state.json` usually captures the failure.
6.  **Budget Synchronization**: `ResearchBudgetController` and `AttackEngine` share the same global `TrafficBudget` instance. All requests are tracked via `total_requests`.
