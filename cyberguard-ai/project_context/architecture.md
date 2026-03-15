# System Architecture

## Overview
CyberGuard-AI uses a **Latent Multi-Agent System (LatentMAS)** architecture, grounded by a strict **Physical Evidence Layer**. Unlike pure LLM chains, this system anchors every AI thought to a hash-verified physical file (tool output).

## Component Diagram

```mermaid
graph TD
    User[User / CLI / Web] --> Bridge[UI Bridge (pipeline_bridge.py)]
    Bridge --> Orchestrator[Run Evidence Scan (run_evidence_scan.py)]
    
    subgraph "Core System"
        Orchestrator --> MAS[LatentMAS (core/latent_mas.py)]
        Orchestrator --> Collector[Evidence Collector]
        
        subgraph "Agents"
            Scanner[Scanner Agent]
            Planner[Planner Agent]
            Critic[Critic Agent]
            Refiner[Refiner Agent]
        end
        
        MAS --> Agents
    end
    
    subgraph "Runtime Layer"
        Scanner --> Docker[Docker Runtime (Kali Linux)]
        Docker --> Targets[Target Systems]
        Docker --> RawLogs[Raw Tool Logs]
    end
    
    subgraph "Evidence Layer"
        RawLogs --> Collector
        Collector --> Pack[Evidence Pack (FS)]
        Pack --> Manifest[manifest_itX.json (iteration-based evidence manifest)]
    end
    
    subgraph "Validation Layer"
        Pack --> Validator[Validator Script (validator.py)]
        Validator --> FinalStatus[Pass/Fail]
    end
```

## Layer details

### 1. Orchestration Layer (`scripts/run_evidence_scan.py`)
*   **Role**: The "Main Loop".
*   **Responsibilities**:
    *   Initialize LLM (Ollama).
    *   Run deterministic "Pre-Execution" Recon (Nmap, Curl).
    *   Seed the `LatentMAS` with initial evidence.
    *   Catch exceptions and ensure "Fail-Safe" persistence.

### 2. Cognitive Layer (`core/latent_mas.py` & `agents/`)
*   **LatentMAS**: Manages the state and flow between agents.
*   **Working Memory**: A structured object passed between agents containing:
    *   `input_context`: The RAW technical evidence (immutable ground truth).
    *   `narrative`: The agent's reasoning chain.
    *   `structured_findings`: JSON representation of bugs.
    *   `planning_data`: Hypotheses and future steps (isolated).
*   **Agents**:
    *   **Planner**: Uses Vector DB (KB) to suggest strategies. Outputs isolated hypotheses.
    *   **Scanner**: The "Interface to Reality". Executes tools via `core/tools.py`.
    *   **Critic/Refiner**: Pure reasoning agents that analyze evidence and findings.

### 3. Physical Runtime Layer (`runtimes/docker_runtime.py`)
*   **Container**: Ephemeral Docker containers (Kali Linux based).
*   **Profiles**: `minimal` (512MB) vs `full` (4GB).
*   **Security**:
    *   **Production Guard**: Blocks unauthorized binaries.
    *   **Invariant Check**: Detects "Exit 0 but empty stdout" anomalies.
    *   **Timeouts**: Hard limits on execution time.

### 4. Evidence & Validation Layer (`core/evidence_collector.py` & `scripts/validator.py`)
*   **Evidence Collector**:
    *   Writes `raw_outputs/*.txt`.
    *   Calculates SHA256 hashes.
    *   Writes `manifest_itX.json`.
*   **Validator**:
    *   **Hallucination Detection**: Greps the Final Report for technical terms. If a term is NOT in the `raw_outputs`, the report fails validation.
    *   **Snippet Verification**: Ensures `evidence_snippet` in findings is a verbatim substring of a log file.
    *   **Mojibake Check**: Rejects encoding errors.

## Data Flow
1.  **Input**: Target Domain/IP.
2.  **Recon**: `nmap -sV` -> `nmap_raw_it0.txt` -> `Manifest`.
3.  **Ingestion**: `Scanner` reads `Manifest` -> `WorkingMemory.input_context`.
4.  **Reasoning**: `Planner` -> `Scanner` -> `Refiner` -> `Findings (JSON)`.
5.  **Output**: `findings.json` + `report_final.md`.
6.  **Gating**: `validator.py` checks Output vs Input (Raw Logs).
