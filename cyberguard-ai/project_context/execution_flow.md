# Execution Flow Trace

## 1. Trigger
*   **User**: Runs `python ui/cli/main.py --target example.com` or via Web UI.
*   **Bridge**: `ui/pipeline_bridge.py` validates target format (regex).
*   **Command**: Spawns `python scripts/run_evidence_scan.py --target example.com`.

## 2. Initialization & Pre-Execution (The "Recon" Phase)
*   **Script**: `scripts/run_evidence_scan.py`
    *   Loads `qwen2.5:7b`.
    *   **Action**: Runs `NmapTool.scan(target)`.
    *   **Action**: Runs `CurlTool.head(target)`.
    *   **Action**: Runs `CurlTool.get(target, "/404-check")` (Baseline 404).
    *   **Action**: Runs `CurlTool.get` on sample paths (`/admin`, `/robots.txt`).
*   **Persistence**:
    *   Raw outputs saved to `evidence_packs/evidence_pack_<timestamp>/raw_outputs/`.
    *   Canonical aliases created (e.g., `home_it0.html`).
    *   `manifest_it0.json` written with SHA256 hashes.

## 3. The "LatentMAS" Loop (Cognitive Phase)
*   **Seeding**: The raw text from Pre-Execution is loaded into `initial_context`.
*   **Agent 1: Planner**
    *   Input: Raw Evidence.
    *   Action: Queries `VectorDB` for similar past scans.
    *   Output: `planning_plan_it0.json` (Next Steps) + `planning_hypotheses_it0.json` (Isolated Hypotheses).
*   **Agent 2: Scanner**
    *   Input: Plan + Raw Evidence.
    *   Action: (In strict mode) Parses evidence. (In active mode) Executes new tools via Docker.
    *   Output: `findings` (List of dictionaries).
*   **Agent 3: Refiner**
    *   Input: Findings + Narrative.
    *   Action: Synthesizes a coherent vulnerability report.
    *   Output: `[FINDINGS_JSON]...[/FINDINGS_JSON]` block in narrative.

## 4. Finalization (The "Commit" Phase)
*   **Aggregation**:
    *   Merges `Recon Findings` (from step 2) with `MAS Findings` (from step 3).
*   **Writing**:
    *   `findings.json` (Structured claims).
    *   `report_final.md` (Human readable).
    *   `logs/` (System logs).
*   **Packaging**: Zips the folder.

## 5. The "Gatekeeper" (Validation Phase)
*   **Caller**: `ui/pipeline_bridge.py` calls `scripts/validator.py`.
*   **Check 1**: Load `report_final.md` and `raw_outputs/`.
*   **Check 2**: Build `allowlist` from all words in `raw_outputs/`.
*   **Check 3**: Scan Report for technical terms.
    *   *If "CVE-2023-1234" is in Report but NOT in Raw Logs -> FAIL.*
*   **Check 4**: Verify `evidence_snippet` integrity.
*   **Result**: Returns `validator_output.json` (`all_pass: boolean`).

## Data Lifecycle Table
| Data | Source | Storage | Validation Rule |
| :--- | :--- | :--- | :--- |
| **Raw Tool Output** | Docker `stdout` | `raw_outputs/*.txt` | Must exist and hash match Manifest. |
| **Finding Claim** | Agent/Regex | `findings.json` | Snippet must be substring of Raw Output. |
| **Hypothesis** | Planner | `planning/*.json` | Isolated. MUST NOT appear in Report. |
| **Report Text** | Refiner LLM | `report_final.md` | All technical terms must be in Allowlist. |
