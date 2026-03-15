# 🧠 CyberGuard-AI: Detailed Technical Context & Architecture
*Comprehensive Documentation for Advanced AI Systems & Autonomous Agents*

## 1. 🎯 Project Mission & Vision
**CyberGuard-AI** is not just a scanner; it is a **Distributed Autonomous Security AI (DAS-AI)**. It aims to replace traditional, static penetration testing with a dynamic, self-evolving intelligence that proactively hunts for vulnerabilities using LLM-driven reasoning (Gemini). It prioritizes autonomy, depth of analysis, and continuous learning.

---

## 2. 🏛️ Core Architecture Layers

### A. Intelligence & Reasoning Layer (`/cyberguard-ai/agents/`)
This layer contains specialized AI agents that collaborate to ensure high-quality security findings.
*   **Planner (`planner.py`)**: Breaks down complex scanning objectives into actionable, step-by-step tasks.
*   **Scanner (`scanner_v2.py`)**: The executioner agent that interacts with web surfaces and tools.
*   **Critic (`critic_v3_enhancements.py`)**: Acts as a "Red Team Peer Reviewer," challenging findings and identifying gaps in logic.
*   **Solver (`solver.py`)**: Focuses specifically on synthesizing evidence into a coherent "proof of concept" for vulnerabilities.
*   **Refiner (`refiner.py`)**: Polishes raw findings into high-quality, professional-grade reports.

### B. Orchestration & Coordination Layer (`/cyberguard-ai/core/`)
The backbone that manages state, flow, and distributed execution.
*   **Discovery Orchestrator (`discovery_orchestrator.py`)**: The master controller for the initial reconnaissance phase.
*   **Unified Scan Engine (`unified_scan_engine.py`)**: Synchronizes all components (Discovery, Attack, Learning) into a single lifecycle.
*   **Research Coordinator (`research_coordinator.py`)**: Manages the "long-term memory" and research budget during complex scans.
*   **Agent Node Runtime (`agent_node_runtime.py`)**: Handles the execution of agent tasks across different nodes (distributed architecture).

### C. Discovery & Attack Surface Analysis (`/cyberguard-ai/core/`)
*   **Discovery Engine (`discovery_engine.py`)**: Conducts deep crawling and parameter extraction.
*   **Technology Profiler (`technology_profiler.py`)**: Identifies the tech stack (e.g., React, Django, AWS) to tailor attack vectors.
*   **Asset Manager (`asset_manager.py`)**: Tracks domains, subdomains, and IP addresses discovered during scanning.

### D. Exploitation & Redteaming Layer (`/cyberguard-ai/redteam/`)
*   **Redteam Orchestrator (`orchestrator.py`)**: Manages the autonomous attack simulations.
*   **Exploit Generator (`exploit_generator.py`)**: Uses AI to craft custom payloads (XSS, SQLi, etc.) based on discovered targets.
*   **Safety Layer (`safety.py`)**: Critically ensures that autonomous attacks do not cause unintended damage to production systems.
*   **Scoring Engine (`scoring.py`)**: Analyzes findings to determine the severity (Critical, High, Medium, Low) based on CVSS.

### E. Learning & Evolution Layer (`/cyberguard-ai/knowledge/`)
*   **Learning Engine (`learning_engine.py`)**: Analyzes feedback from validators and human users to improve future decision-making.
*   **Lesson Repository (`lesson_repository.py`)**: A persistent database of "Lessons Learned" (e.g., "This specific payload always fails on this firewall").
*   **Strategy Optimizer (`strategy_optimizer.py`)**: Automatically adjusts the system's scanning strategies based on historical success rates.

---

## 3. 🔄 The Scanning Lifecycle (Data Flow)
1.  **Initiation**: User provides a target URL via the Web UI.
2.  **Phase 1: Discovery**: `DiscoveryOrchestrator` triggers the `WebCrawler`. Technologies and attack surfaces are mapped.
3.  **Phase 2: Intelligence**: AI `Planner` creates a custom attack plan. `Critic` reviews the plan for potential missed vectors.
4.  **Phase 3: Attack/Simulation**: The `RedteamOrchestrator` executes the plan using `ExploitGenerator`. Payload execution success is tracked in the `EvidenceAuditTable`.
5.  **Phase 4: Validation**: `HypothesisValidator` confirms if a finding is a true positive or a false positive.
6.  **Phase 5: Self-Improvement**: `LearningEngine` captures the outcome. If an attack failed, it documents *why* in the `LessonRepository`.
7.  **Phase 6: Reporting**: `Refiner` and `ReportGenerator` create the final PDF/Markdown reports.

---

## 🛠️ Specialized Technical Components
*   **Advanced Reasoning (`advanced_reasoning.py`)**: Implements Chain-of-Thought (CoT) and Tree-of-Thoughts (ToT) patterns for complex security problem-solving.
*   **Latent MAS (`latent_mas.py`)**: Manages a Multi-Agent System where agents can interact in a "latent" space for faster reasoning.
*   **SQLMap Professional (`sqlmap_professional.py`)**: An AI-augmented wrapper around `sqlmap` for intelligent database exploitation.
*   **Telemetry (`scan_telemetry.py`)**: Real-time monitoring of scan health, performance, and resource usage.

---

## 📁 Full Architectural Breakdown (Logical Tree)
```text
/
├── .env.example              # Template for API keys (Gemini, etc.)
├── cyberguard.db             # Core SQLite Database (Mappings, Lessons, Findings)
├── requirements.txt          # Python dependencies (Playwright, Gemini, etc.)
├── cyberguard-ai/
│   ├── core/                 # The Heart: Orchestration, Discovery, Reasoning
│   │   ├── attack_engine.py  # Primary attack logic
│   │   ├── audit_trail.py    # Immutible log of system actions
│   │   └── discovery_orchestrator.py
│   ├── agents/               # AI Roles: Planner, Critic, Scanner, etc.
│   ├── redteam/              # Red Team Framework & Safety Controls
│   ├── knowledge/            # Self-Improving Memory & Lessons
│   ├── ui/                   # Frontend components (Dynamic Dashboard)
│   ├── integrations/         # External tool connectors (Slack, Telegram, etc.)
│   ├── reports/              # Storage for finalized scan reports
│   └── logs/                 # (Excluded) Operational & Debug logs
```

## ⚠️ Mission Constraints & Protocols for AI Agents
1.  **Integrity First**: Never modify the `audit_trail.py` logic. All actions must be traceable.
2.  **Stateless Reasoning**: When suggesting fixes, always check the `LessonRepository` so we don't repeat historical errors.
3.  **Safety First**: Any logic that communicates with external servers *must* pass through the `SafetyLayer` in `/redteam/`.
4.  **Evidence-Driven**: Do not report a vulnerability unless it is backed by concrete evidence in the `finding_contract.py` format.
