# Roadmap & Future Improvements

## short-term
- [ ] **Enhanced Tool Support**: Add `nuclei` and `ffuf` to `core/tools.py` and standard execution flow.
- [ ] **Reporting Templates**: Move from markdown generation to structured Jinja2 templates for `report_final.md`.
- [ ] **Validator UI**: Add a visual indicator in the Web UI for *why* validation failed (highlighting hallucinated terms).

## Mid-Term
- [ ] **Interactive Planner**: Allow user to approve/reject `PlannerAgent` strategies before execution (Human-in-the-loop).
- [ ] **Distributed Scanning**: scale `DockerRuntime` to support swarm/k8s for parallel tool execution.
- [ ] **Knowledge Base Expansion**: Auto-ingest CVE databases into `VectorDB`.

## Long-Term
- [ ] **Automated Exploitation (Red Teaming)**: Strictly gated auto-exploitation (Metasploit integration) - *Requires heavy security gates*.
- [ ] **Remediation Verification**: Auto-generate fix scripts and verify patch effectiveness.
