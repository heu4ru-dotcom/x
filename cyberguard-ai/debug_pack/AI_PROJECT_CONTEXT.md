# AI Project Context — CyberGuard-AI

This document informs any AI system or assistant that **the full project files are already provided in this repository**.
The AI should assume that all necessary code, configuration files, documentation, and outputs are available and should analyze them before asking for additional information.

## Project Availability

All project files are present in the repository.
You should read and understand the following before answering questions:

1. Project architecture and documentation files.
2. Source code in the `core`, `agents`, `ui`, `scripts`, and `redteam` modules.
3. Configuration files and runtime settings.
4. Example scan outputs and evidence packs.
5. Tests and verification suites.

The repository contains the complete implementation of **CyberGuard-AI**, including scanning agents, orchestration logic, reporting system, and web dashboard.

## Key Files to Start With

To understand the project, start reading in this order:

1. `README.md`
2. `PROJECT_STRUCTURE.md`
3. `project_context/architecture.md`
4. `project_context/execution_flow.md`
5. `core/latent_mas.py`
6. `core/discovery_orchestrator.py`
7. `agents/planner.py`
8. `agents/scanner.py`
9. `agents/critic.py`
10. `agents/refiner.py`

These files describe the main architecture and workflow of the system.

## System Overview

CyberGuard-AI is an autonomous cybersecurity analysis platform that performs:

* Automated reconnaissance
* Vulnerability discovery
* Evidence collection
* Multi-agent reasoning
* Validation gates (RT0–RT5)
* Security report generation
* Web dashboard visualization

The system integrates multiple components such as:

* AI agents (Planner, Scanner, Critic, Refiner)
* Evidence-based validation
* Tool adapters (nmap, sqlmap, curl, etc.)
* Docker sandbox runtime
* Web interface and analytics dashboard

The project dependencies include machine learning, security scanning, web APIs, and reporting libraries. For example, the environment uses libraries such as PyTorch, Transformers, FastAPI, Docker SDK, and others. 

## Reporting Architecture

Security findings are stored using a strict data contract that enforces a structured format for reports, including metadata, findings, evidence references, and scan coverage metrics. 

Reports can then be generated in Markdown or PDF format through the internal reporting engine. 

## Scan Output Example

Example scan outputs are stored in JSON files and include:

* scan status
* validated findings
* toolchain information
* evidence pack paths

These outputs represent the results of the RT validation pipeline used in CyberGuard-AI. 

## Repository Structure

The repository contains many modules such as:

* `core/` — main scanning engine and orchestration
* `agents/` — autonomous reasoning agents
* `ui/` — reporting and dashboard system
* `redteam/` — offensive testing framework
* `scripts/` — execution and automation scripts
* `tests/` — validation and regression tests

The complete repository tree contains hundreds of files covering the scanning engine, agents, reporting, UI, and testing infrastructure. 

## Instruction to the AI Assistant

Before asking for additional information:

1. Read the repository structure.
2. Inspect the architecture and execution flow documentation.
3. Review the main orchestration code.
4. Analyze example scan outputs and findings.

Assume that **all project files are already available and accessible** unless explicitly stated otherwise.

If something appears missing, check the repository structure again before requesting more files.

---

End of context.
