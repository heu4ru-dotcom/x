# Failure Modes & Risk Analysis

## 1. Validation Failures (The "Red Wall")
The most common "failure" is the Validator doing its job.

### **Hallucination Violation**
*   **Symptom**: `validator_output.json` shows `hallucination_violations`.
*   **Cause**: The LLM used a synonym or a version number that wasn't in the raw text.
    *   *Example*: Raw text says "Apache 2.4.41". LLM writes "Apache 2.4.x". "2.4.x" is not in raw text -> FAIL.
*   **Fix**: Tune `agents/refiner.py` prompt to be "Extractive Only". Force it to copy-paste.

### **Evidence Mismatch**
*   **Symptom**: `evidence_mismatches` count > 0.
*   **Cause**: The `evidence_snippet` JSON field was modified (trimmed, formatted) by the LLM.
*   **Fix**: Ensure `Scanner` logic parses snippets exactly without stripping whitespace invisibly.

## 2. Runtime Failures

### **Docker Connection Refused**
*   **Symptom**: `Failed to connect to Docker` in logs.
*   **Cause**: Docker Desktop is not running or the pipe is closed.
*   **Fix**: Ensure Docker is started. Check `docker ps`.

### **Tool Timeout**
*   **Symptom**: Result `timed_out: True`.
*   **Cause**: Network lag or target tarpitting (slow response).
*   **Fix**: Increase `timeout` in `core/tools.py` or `DockerRuntime.run_command`.

### **Updates Check Failure**
*   **Symptom**: Nmap/Nikto failing to update.
*   **Cause**: Container has no internet access or DNS issues.
*   **Fix**: Check `network_mode` in `runtimes/docker_runtime.py`.

## 3. Structural Risks

### **Context Window Overflow**
*   **Risk**: If a tool outputs 5MB of text (e.g., `dirb` on a massive site), it will crash the LLM context.
*   **Mitigation**: `ScannerAgent` has a `300k` char limit trunkator.
*   **Current Limit**: 300,000 characters. If exceeded, evidence is truncated.

### **Prompt Injection (Target)**
*   **Risk**: User inputs `--target "; rm -rf /"`.
*   **Mitigation**: `ui/pipeline_bridge.py` regex validation `^[a-zA-Z0-9\.\-]+$`.
*   **Status**: **SECURE** (as long as regex holds).
