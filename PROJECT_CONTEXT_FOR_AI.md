# 📄 CyberGuard-AI: Project Context & Architecture Overview
*Tailored for AI Agents and Large Language Models*

## 🎯 Project Objective
**CyberGuard-AI** is a sophisticated, autonomous security research and penetration testing platform. It leverages AI (specifically Gemini) to perform intelligent vulnerability scanning, threat intelligence matching, and automated reporting. It is designed to be self-improving, learning from each scan to refine its attack strategies and reduce false positives.

---

## 🏗️ High-Level System Architecture

The project is structured into several core layers:

1.  **Core Engine (`/cyberguard-ai/core`)**: The "Brain" of the system.
    *   `unified_scan_engine.py`: Orchestrates the entire scanning lifecycle.
    *   `learning_engine.py`: Implements self-improvement logic.
    *   `threat_intel_core.py`: Manages real-time threat intelligence.
    *   `multi_vector_analyzer.py`: Performs complex analysis across different attack vectors.

2.  **AI Integration Layer (`/cyberguard-ai/agents`, `/cyberguard_client.py`)**:
    *   Interfaces with Gemini and other models for reasoning and decision-making.
    *   Contains prompt templates and logic for autonomous security research.

3.  **Red Teaming & Simulation (`/cyberguard-ai/redteam`)**:
    *   Autonomous attack simulation modules.
    *   Exploitation logic and payload generation.

4.  **Data Management (`/cyberguard-ai/data`, `/cyberguard.db`)**:
    *   Uses SQLite for persistent storage of scan results, findings, and logs.
    *   `knowledge/`: Contains distilled security patterns and historical lessons.

5.  **User Interface (`/cyberguard-ai/ui`, `/cyberguard-ai/static`)**:
    *   A web-based dashboard for monitoring scans, viewing reports, and configuring settings.

---

## 📁 Detailed Project Tree (Latest)

```text
/ (Project Root)
├── .gitignore               # Critical: Excludes .env, logs, .venv from Git
├── cyberguard.db            # Primary Database (SQLite)
├── requirements.txt         # Project Dependencies
├── cyberguard-ai/           # Main Application Directory
│   ├── core/                # System logic, engines, and analyzers
│   │   ├── learning_engine.py
│   │   ├── scan_profiles.py
│   │   └── unified_scan_engine.py
│   ├── agents/              # AI Agent roles and interaction logic
│   ├── redteam/             # Autonomous penetration testing modules
│   ├── ui/                  # Web dashboard components
│   ├── reports/             # Generated security assessment reports
│   ├── logs/                # System and scan logs (Excluded from Git)
│   ├── config/              # YAML configuration files
│   ├── main.py              # Application entry point
│   └── README.md            # General project documentation
├── scripts/                 # Utility scripts for maintenance and setup
├── plans/                   # Implementation plans and roadmap artifacts
└── logs/                    # Root-level logs
```

---

## 🛠️ Key Technologies
- **Language**: Python 3.x
- **AI Backend**: Google Gemini API
- **Database**: SQLite3
- **Web UI**: HTML/CSS/JS (Vanilla) with Python backend (Flask/FastAPI style)
- **Security Tools**: Integrated wrappers for `sqlmap`, `nmap` (conceptually), and custom AI-driven payloads.

## 🧠 Mission for other AI Models
When interacting with this codebase:
- **Prioritize Security**: Never expose sensitive keys from `.env`.
- **Maintain Modular Architecture**: Respect the separation between `core`, `agents`, and `ui`.
- **Leverage Lessons Learned**: The `knowledge/` folder contains historical data to avoid repeating past mistakes.
- **Support Autonomy**: The system is designed to run with minimal human intervention; ensure AI logic remains robust and self-correcting.
