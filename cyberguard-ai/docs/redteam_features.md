# Red Team Features Overview

This document outlines the components added to support a full red-team capability.

## Components

### Sandbox Execution Environment
- Managed by `redteam/sandbox.py`.
- Provides container/VM creation, execution, and teardown interfaces.
- Ensures isolation from production systems.

### Campaign Orchestrator
- `redteam/orchestrator.py` holds `Campaign` objects and an `Orchestrator` service.
- Supports scheduling, running, logging, and failure handling.
- Checks global kill-switch (`redteam/safety.py`) before executing.

### Safety Controls
- Global kill-switch event accessible via `SafetyController`.
- CLI command `redteam/cli.py kill` to abort all activity.

### Reporting & Evidence
- `reports` package can generate text/markdown reports and evidence JSON packs.
- Templates under `reports/templates` include a basic red-team report layout.

### Web UI
- New routes in `ui/web/app.py` provide placeholders for a red-team dashboard (`/redteam-dashboard`) and per-campaign reports (`/redteam/report/{campaign}`).
- Template `ui/web/templates/redteam_dashboard.html` demonstrates UI layout.

### MITRE ATT&CK Mapping
- `knowledge/mitre_attack_mapping.json` contains sample technique IDs.
- Campaigns track `techniques` list for mapping and coverage metrics.

### CI & Testing
- Added `tests/test_redteam_basics.py` verifying campaign lifecycle, kill-switch, sandbox creation.

### External Integrations
- Future integration points include MITRE Caldera, Atomic Red Team scenarios etc.
- `redteam/cli.py` can be extended to consume external scenario definitions.

## How to Use
1. Schedule a campaign with `python -m redteam.cli schedule mycamp --techniques T1003 T1059`.
2. Run campaign: `python -m redteam.cli run mycamp`.
3. Access dashboard at `/redteam-dashboard` (requires running web server).
4. Trigger kill switch: `python -m redteam.cli kill`.
5. Generate a report programmatically: 

```python
from redteam.orchestrator import Campaign
from reports import generate_report, package_evidence
c = Campaign('example')
path = generate_report(c, details='nothing')
```

## Safety & Governance
- All Red Team activity requires `CG_REDTEAM_AUTH_TOKEN` present.
- Scripts must run in isolated networks with explicit owner approval.
- Kill-switch available at process-level and UI.

## Notes
- This module is intentionally benign: no real exploits are contained.
- Extending to real exploits requires rigorous legal/ethical oversight.
