# Debugging Playbook

## 1. Diagnosis Workflow

### Step 1: Check the Logs
Look at `agent_flow_debug.log` and `latent_mas.log`.
*   **Command**: `type logs/latent_mas.log` (Windows)
*   Look for `PIPELINE_CRASH` or `ERROR` tags.

### Step 2: Inspect the Evidence Pack
Navigate to `evidence_packs/most_recent_pack/`.
1.  **Check `raw_outputs/`**: Did the tools actually run? Are the files empty?
    *   *If empty*: Docker issue or network issue.
2.  **Check `manifest_it0.json`**: Does it exist?
    *   *If missing*: Recon phase crashed.
3.  **Check `validator_output.json`**:
    *   *If all_pass=false*: Security gate stopped the report. Read `violations`.

### Step 3: Replay/Debug Script
You can sometimes run the scan logic manually to test specific components.
*   **Test Docker**:
    ```python
    from runtimes.docker_runtime import get_docker_runtime
    d = get_docker_runtime()
    print(d.run_command("nmap -sV scanme.nmap.org"))
    ```

## 2. Common Fixes

### "Validator rejected my report!"
1.  Open `report_final.md`.
2.  Open `validator_output.json` -> `violations` -> `hallucinations`.
3.  Find the token (e.g., "OpenSSH").
4.  Search for "OpenSSH" in `raw_outputs/*.txt`.
5.  **If it's not there**: The model hallucinated. Fix the prompt in `agents/refiner.py`.
6.  **If it IS there**: The Validator regex might be too strict or the file wasn't indexed. Check `scripts/validator.py` logic.

### "Docker not found"
1.  Verify `docker --version` in terminal.
2.  Verify `pip install docker`.
3.  Check if `config.yaml` has `use_docker: true`.

### "Empty Findings"
1.  Check `scanner_debug.log`.
2.  Did `ScannerAgent` parse the output correctly?
3.  Verify the `ScannerAgent.analyze_findings` regex patterns match the actual tool output in `raw_outputs`.
