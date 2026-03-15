# Zero Hallucination Policy — CyberGuard-AI

**Version:** 1.0  
**Status:** MANDATORY  
**Enforced by:** `finding_contract.py`, `validator.py`, `report_generator.py`

---

## Core Principle

> **If a claim is not backed by raw, saved evidence artifacts, it MUST NOT appear as a finding.**

When evidence is missing or ambiguous, the system MUST downgrade to LEAD or omit entirely.
The system MUST NEVER "fill gaps" with assumptions, typical vulnerability patterns,
or general security knowledge.

---

## Confidence Taxonomy

| Level | Meaning | Requirements |
|:---:|:---|:---|
| **CONFIRMED** | Direct proof exists in raw artifacts | `evidence_snippet` (verbatim) + `evidence_path` (file in pack) + `reproduction_steps` |
| **LIKELY** | Strong indicators but missing decisive proof | `evidence_snippet` + `evidence_path` + description of what proof is missing |
| **LEAD** | Suspicion only, no confirmation language | Description of what triggered the suspicion; NO evidence_snippet required |

### Promotion Rules
- `LEAD` → `LIKELY`: Only when an `evidence_snippet` is found verbatim in `raw_outputs/`
- `LIKELY` → `CONFIRMED`: Only when `reproduction_steps` produce a verifiable proof
  saved as a raw artifact

### Auto-Downgrade Rules (enforced by report gate)
- `CONFIRMED` without `evidence_snippet` + `evidence_path` → auto-downgrade to `LEAD`
- `LIKELY` without `evidence_snippet` + `evidence_path` → auto-downgrade to `LEAD`
- Tool signature hits (e.g., nuclei match) → start as `LIKELY`, never auto-`CONFIRMED`

---

## "No Claim Without Quote" Gate

Every `LIKELY` or `CONFIRMED` finding MUST include:

1. **`evidence_snippet`**: A short verbatim excerpt from the raw output (exact text,
   not paraphrased, not summarized)
2. **`evidence_path`**: The exact file path in the evidence pack where the snippet
   can be verified
3. **`reproduction_steps`**: Exact commands or HTTP requests to reproduce the finding

If (1) or (2) is missing → the finding is automatically downgraded to `LEAD`.

---

## Separation of Duties

| Role | Can Do | Cannot Do |
|:---|:---|:---|
| **LLM (Planner/Scanner)** | Propose hypotheses, suggest next actions | Convert hypotheses into findings |
| **Evidence Validator** | Verify snippets exist in raw outputs | Create new evidence |
| **Report Gate** | Promote LEAD→LIKELY→CONFIRMED based on evidence | Accept claims without evidence |

---

## Evidence Pack Integrity

For every tool execution:
1. Save raw output exactly as generated (stdout/stderr, HTTP transcripts)
2. Record: command line, timestamp, target, exit code, tool version
3. Add to manifest with SHA256 hash and deterministic naming
4. Parsed summaries MUST reference raw files; summaries cannot be the only source

---

## Decision Artifacts (per iteration)

Each iteration MUST produce:
- `planning_hypotheses_itX.json` — hypotheses + rationale + referenced evidence IDs
- `decision_itX.json` — what to do next + why + referenced evidence IDs + budget limits

These artifacts are informational only and MUST NOT enter the report as findings.

---

## Language Rules

| If Confidence Is... | You May Say | You MUST NOT Say |
|:---|:---|:---|
| CONFIRMED | "is vulnerable", "confirmed", "proven" | — |
| LIKELY | "appears to be", "indicates", "suggests" | "is vulnerable", "confirmed" |
| LEAD | "may be", "warrants investigation", "suspicious" | "is vulnerable", "likely", "confirmed" |

---

## Hard Rule Against Model Hallucination

The system MUST NOT invent:
- Endpoints, parameters, versions, CVEs
- Exploitability claims, impact statements, or root causes
- Service names or technology stacks not observed in evidence

If not present in evidence: label as "unknown" and specify what evidence is needed.

---

## Enforcement Checkpoints

| Checkpoint | File | What It Checks |
|:---|:---|:---|
| C1: Token Gate | `validator.py` | Technical tokens in report exist in evidence |
| C2: Forbidden Services | `validator.py` | No service names without evidence |
| C3: Snippet Integrity | `validator.py` | Snippets are verbatim substrings of raw output |
| C5: Mojibake | `validator.py` | No encoding corruption |
| C7: KB-Leak | `validator.py` | KB terms not in evidence don't leak to report |
| C8: Confidence Gate | `finding_contract.py` | LIKELY/CONFIRMED require evidence_snippet + path |
| C9: Report Gate | `report_generator.py` | Auto-downgrade non-compliant findings |
