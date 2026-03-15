# Engineering Rules & Invariants

All future code modifications MUST adhere to these rules to maintain the system's security and reliability guarantees.

## 1. The "Zero Hallucination" Invariant
*   **Rule**: You cannot report what you cannot prove.
*   **Implementation**: 
    *   The `Validator` uses an allowlist approach. It scrapes the raw tool logs for every possible word.
    *   If the Final Report contains a "Technical Term" (CamelCase, Version Number, CVE-ID) that is not in the allowlist, the report is rejected.
*   **Developer Action**: When adding a new finding type, ENSURE the `evidence_snippet` field captures the *exact* text from the tool output that proves the finding.

## 2. The "Fail-Closed" Invariant
*   **Rule**: Partial success is failure.
*   **Implementation**:
    *   If `run_evidence_scan.py` crashes, it writes an `error.json`.
    *   The `Validator` checks for "Scan Failed" text or `error.json`.
    *   Mojibake (encoding errors like `Ã`) triggers immediate failure.
*   **Developer Action**: Wrap all agent logic in `try/except` blocks that log to `error.json` before exiting. Never silence an exception without logging it.

## 3. The "Isolated Planning" Invariant
*   **Rule**: Hypotheses are not Facts.
*   **Implementation**:
    *   The `Planner` agent generates "Hypotheses" (guesses based on KB).
    *   These are stored in `planning/planning_hypotheses_itX.json`.
    *   They are **NEVER** passed into the `structured_findings` list directly.
    *   The `Validator` checks if words from the KB hits appear in the Report but not in the Evidence. If so -> **KB LEAK DETECTED (FAIL)**.
*   **Developer Action**: Never allow the Planner to write directly to `findings.json`.

## 4. The "Docker Guard" Invariant
*   **Rule**: Production cannot run arbitrary commands.
*   **Implementation**:
    *   `runtimes/docker_runtime.py` checks `config.system.production_mode`.
    *   If True, it validates that `command` starts with an allowed prefix (nmap, nikto, etc.).
*   **Developer Action**: If adding a new tool, you must register it in `config.py` (allowed tools list) AND `runtimes/docker_runtime.py`.

## 5. The "Canonical Path" Invariant
*   **Rule**: File paths must be deterministic.
*   **Implementation**:
    *   `EvidenceCollector` creates "Canonical Aliases".
    *   Example: `curl_get_root_raw_it0.txt` -> `home_it0.html`.
*   **Developer Action**: Rely on canonical aliases for parsing logic, not variable raw filenames.
