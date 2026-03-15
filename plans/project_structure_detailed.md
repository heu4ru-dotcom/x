# CyberGuard-AI Detailed Project Structure

This document provides a comprehensive overview of the CyberGuard-AI project structure, detailing each file's purpose and its role within the ecosystem.

## 📂 Root Directory
| File Name | Purpose |
|-----------|---------|
| [.env](file:///G:/shanon%20ai%20agent/cyberguard-ai/.env) | Environment variables, including API keys (Gemini, Telegram) and server configuration. |
| [.env.example](file:///G:/shanon%20ai%20agent/cyberguard-ai/.env.example) | Template for environment variables. |
| [main.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/main.py) | Potential entry point or legacy script for system initialization. |
| [pyproject.toml](file:///G:/shanon%20ai%20agent/cyberguard-ai/pyproject.toml) | Build system requirements and project metadata (PEP 518/621). |
| [requirements.txt](file:///G:/shanon%20ai%20agent/cyberguard-ai/requirements.txt) | Python dependency list. |
| [config.yaml](file:///G:/shanon%20ai%20agent/cyberguard-ai/config.yaml) | Main application configuration file (YAML format). |
| [cyberguard.db](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/cyberguard.db) | Active SQLite database storing user data, sessions, and logs. |
| [README.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/README.md) | General project overview and quick start guide. |
| [LICENSE](file:///G:/shanon%20ai%20agent/cyberguard-ai/LICENSE) | Project licensing information. |

### 📄 Documentation & Reports (Root)
| File Name | Purpose |
|-----------|---------|
| [AI_PROJECT_CONTEXT.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/AI_PROJECT_CONTEXT.md) | High-level context for AI agents working on the project. |
| [DOCUMENTATION_INDEX.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/DOCUMENTATION_INDEX.md) | Central index for all project documentation. |
| [DEVELOPMENT_ROADMAP.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/DEVELOPMENT_ROADMAP.md) | Planned features and development phases. |
| [FILE_INDEX.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/FILE_INDEX.md) | Detailed index of files, particularly relating to Gemini integration. |
| [PROJECT_STATUS_DASHBOARD.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/PROJECT_STATUS_DASHBOARD.md) | Overview of current project status and milestones. |
| [SCAN_ARCHITECTURE_EXPLAINED.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/SCAN_ARCHITECTURE_EXPLAINED.md) | Detailed explanation of the scanning pipeline architecture. |
| [RED_TEAM_ARCHITECTURE.md](file:///G:/shanon%20ai%20agent/cyberguard-ai/RED_TEAM_ARCHITECTURE.md) | Architectural details of the Red Team orchestration system. |

---

## 🤖 `agents/` - Autonomous AI Agents
This directory contains the logic for specialized AI agents that drive the autonomous security operations.

| File Name | Purpose |
|-----------|---------|
| `planner.py` | Orchestrates the scan by breaking down targets into actionable tasks. |
| `scanner.py` | Executes technical scanning tools and interprets raw output. |
| `critic.py` | Validates findings to prevent false positives and ensures high-quality evidence. |
| `refiner.py` | Improves the clarity and technical depth of security findings. |
| `solver.py` | Explores potential exploits and confirms vulnerability impact. |
| `base_agent.py` | Base class and common utilities for all agents. |

---

## ⚙️ `core/` - System Core Logic
The heart of CyberGuard-AI, containing the multi-agent system, security engines, and shared utilities.

| File Name | Purpose |
|-----------|---------|
| [latent_mas.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/latent_mas.py) | The main Multi-Agent System (MAS) engine that manages agent lifecycle and communication. |
| [scan_engine.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/scan_engine.py) | Core engine for running security scans and managing tool execution. |
| [attack_engine.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/attack_engine.py) | Orchestrates targeted attacks based on discovered vulnerabilities. |
| [reporting_engine.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/reporting_engine.py) | Aggregates scan data and generates professional security reports. |
| [finding_contract.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/finding_contract.py) | Defines the standardized format (schema) for security findings. |
| [execution_signature.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/execution_signature.py) | Secure Boot implementation for verifying pipeline integrity. |
| [logging_config.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/logging_config.py) | Centralized logging configuration with Unicode/Windows safety filters. |
| [auth.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/auth.py) | User authentication, session management, and RBAC logic. |
| [config.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/config.py) | Configuration loader and validation for the entire system. |
| [discovery.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/discovery.py) | Logic for target discovery and asset enumeration. |
| [tools.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/tools.py) | Registry and wrappers for external security tools (Nmap, SQLMap, etc.). |
| [telegram_2fa.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/telegram_2fa.py) | Implementation of Two-Factor Authentication via Telegram Bot. |
| [output_utils.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/output_utils.py) | Utilities for formatting and sanitizing terminal/log output. |

---

## 🌐 [ui/](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/database.py#423-465) - User Interfaces
Contains all frontend components, including the Web Dashboard and Bridge components.

### `ui/web/` - FastAPI Web Application
| File Name | Purpose |
|-----------|---------|
| [app.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py) | Main FastAPI application entry point; defines routes and app lifecycle. |
| [dashboard_routes.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/dashboard_routes.py) | Routes for the main scan dashboard and real-time monitoring. |
| [auth_routes.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/auth_routes.py) | Routes for login, logout, and 2FA verification. |
| [admin_routes.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/admin_routes.py) | Administration routes for user management and system logs. |
| [user_routes.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/user_routes.py) | Profile management, settings, and report downloads. |
| [analytics_routes.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/analytics_routes.py) | Statistics and trend analysis routes. |
| [middleware.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/middleware.py) | Custom middleware for security (CSRF, Rate Limiting). |
| `templates/` | Jinja2 HTML templates for all web views. |
| `static/` | Static assets: CSS (modern/premium styling), JS (dynamic UI logic). |

### [ui/](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/database.py#423-465) (Communication Bridges)
| File Name | Purpose |
|-----------|---------|
| [pipeline_bridge.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/pipeline_bridge.py) | Connects the Web UI to the CLI scan engine; handles stdout capture and disk recovery. |
| `reporting_bridge.py` | Interfaces with the Reporting Engine to serve reports to the UI. |

---

## 💾 `storage/` - Data Persistence
Manages database interactions, vector storage for AI memory, and evidence collection.

| File Name | Purpose |
|-----------|---------|
| [database.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/database.py) | SQLite ORM and direct queries for structured application data. |
| [vector_db.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/vector_db.py) | Interface for vector databases (ChromaDB) used for AI context/memory. |
| [evidence_collector.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/evidence_collector.py) | Logic for organizing and archiving artifacts from scans into evidence packs. |
| [knowledge_shaper.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/storage/knowledge_shaper.py) | Pre-processes raw data for successful ingestion into the knowledge base. |

---

## 📦 `runtimes/` - Execution Environments
Ensures security tools run in isolated, reproducible environments.

| File Name | Purpose |
|-----------|---------|
| `docker_runtime.py` | Orchestrates tool execution within Docker containers. |
| `Dockerfile.kali` | Definition for the custom Kali Linux container used as a security sandbox. |

---

## 📜 `scripts/` - Utilities & Maintenance
Helper scripts for deployment, testing, and manual operations.

| File Name | Purpose |
|-----------|---------|
| [run_evidence_scan.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/scripts/run_evidence_scan.py) | Main CLI script for starting an autonomous security scan. |
| `setup_environment.py` | Initializes the project, creates directories, and checks dependencies. |
| `update_signatures.py` | Utilities for updating Secure Boot file hashes. |
| [verify_reliability.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/verify_reliability.py) | Automated test suite for cross-platform stability (Unicode/Stdout). |
| [print_redteam_status.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/print_redteam_status.py) | Formats and displays the current state of Red Team operations. |

---

## 🧪 `tests/` - Quality Assurance
| File Name | Purpose |
|-----------|---------|
| `test_core_engine.py` | Unit tests for MAS and scan engine logic. |
| `test_api_endpoints.py` | Integration tests for FastAPI routes. |
| `test_secure_boot.py` | Validates that unauthorized code changes are blocked. |

---

## 🔌 `integrations/` - External Services
| File Name | Purpose |
|-----------|---------|
| [gemini_integration.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/integrations/gemini_integration.py) | Professional Gemini AI connector with key rotation and safety fallback. |

---

## ⚖️ `compliance/` - Regulatory Standards
| File Name | Purpose |
|-----------|---------|
| [audit_trail.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/audit_trail.py) | Generates immutable logs for compliance auditing (SOC2/PCI). |
| [data_classifier.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/compliance/data_classifier.py) | Identifies and flags PII/sensitive data within scan results. |
| [reporting.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/compliance/reporting.py) | Specialized reporting templates for regulatory compliance. |
| [execution_signature.py](file:///G:/shanon%20ai%20agent/cyberguard-ai/core/execution_signature.py) | Verification logic for compliance-hardened environments. |

---

## 📂 Other Directories
- `evidence_packs/`: Historical records of all scans, including raw logs, screenshots, and findings.
- `knowledge/`: Source material for the AI's permanent knowledge base.
- [logs/](file:///G:/shanon%20ai%20agent/cyberguard-ai/ui/web/app.py#1350-1395): Application, error, and API request logs.
- `static/`: Frontend assets (CSS, JS, images, Swagger UI).
- `templates/`: HTML templates for the web interface.
- `tests/`: Unit and integration test suites.
- `tmp/`: Temporary directory for artifacts and session data.
- `docs/`: User and developer documentation.
- `project_context/`: Internal project history and evolution records.
