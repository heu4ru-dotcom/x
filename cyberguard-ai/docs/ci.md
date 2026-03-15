# CI / Release Guard

CyberGuard-AI uses GitHub Actions to ensure code quality and prevent regressions in the analysis pipeline.

## Local Testing

Before pushing changes, you should run the test suite locally to ensure all contracts and integrity checks pass:

```bash
# Recommended command for local verification
pytest -q -rA
```

## CI Workflow

The automated workflow (`.github/workflows/ci.yml`) runs on every push and pull request. It performs the following:
1. **Environment Setup**: Python 3.11.
2. **Dependency Management**: Installs project requirements and `pytest`.
3. **Offline Mode**: Sets `CG_OFFLINE_TESTS=1` to ensure tests remain isolated from the network.
4. **Test Execution**: Runs unit tests, Golden Pack snapshots, and Report Contract validations.

## Key Test Areas

- **Golden Packs**: Regression safety for tool parsing and finding logic.
- **Report Contract**: Enforces strict audit-readiness in final reports.
- **Knowledge Mapper**: Verifies zero-hallucination CVE/Remediation mapping.
- **Tool Adapters**: Ensures standardized observation emission.

## Updating Snapshots

If you intentionally change the logic that affects Golden Pack output, you must update the expected counts or snapshots in `tests/test_golden_packs.py` and notify the team.
