# Decisions

Authoritative decision log. AI records entries; humans approve intent-affecting decisions.
See `AGENTS.md` → Ownership.

**ID format:** `DEC-001`, `DEC-002`, …
**Status:** `proposed` | `accepted` | `superseded` | `rejected`

---

## Index

| ID | Status | Date | Title |
|----|--------|------|-------|
| DEC-004 | accepted | 2026-11-20 | Milestone structure mirrors the instructor rubric |
| DEC-003 | accepted | 2026-11-20 | Hybrid brain layout: `systems/code/` + `systems/research/` |
| DEC-002 | accepted | 2026-11-20 | LLMs are a documented analysis assistant, not a runtime dependency |
| DEC-001 | accepted | 2026-11-20 | Phishing email/SMS text classification as the threat domain |

---

## Template

```markdown
### DEC-XXX: Title
- **Status:** proposed
- **Date:** YYYY-MM-DD
- **Reason:**
- **Impact:**
- **Supersedes:** none
```

---

## Decisions

### DEC-004: Milestone structure mirrors the instructor rubric
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** The project is graded against five weighted rubric components totaling 100 points. Mapping M1–M5 one-to-one onto those components means milestone completion criteria are the grading criteria, removing any gap between "done" and "scores well."
- **Impact:** `[[50_ROADMAP]]` milestones are not engineering phases; M5 (report) carries real weight and cannot be treated as cleanup. Reordering milestones would desynchronize them from the rubric.
- **Supersedes:** none

### DEC-003: Hybrid brain layout: `systems/code/` + `systems/research/`
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** 30 of 100 rubric points (Mitigation 15 + Documentation 15) are report-shaped rather than code-shaped, plus Interpretation under Evaluation. A flat systems layout would leave the written deliverable untracked until the deadline.
- **Impact:** One unified brain, systems split into 1-level category subfolders. Filenames stay globally unique so `[[wikilinks]]` and `systems_in_scope` resolve without paths.
- **Supersedes:** none

### DEC-002: LLMs are a documented analysis assistant, not a runtime dependency
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Rubric A rewards "effective and justified use of AI/LLMs for threat and feature discovery," which is satisfied by using an LLM during analysis and documenting it. Putting an LLM call in the detection path would add an API key, cost, latency, and a live failure mode during the 2026-12-16 defense for no additional rubric credit.
- **Impact:** The shipped system is pure scikit-learn and runs offline. LLM-assisted findings must be cross-checked against raw data samples before entering the report (rubric A "Validation of Findings"). AI usage must be disclosed in the report per rubric E.
- **Supersedes:** none

### DEC-001: Phishing email/SMS text classification as the threat domain
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Chosen by the human over network intrusion, log anomaly detection, and malware classification. Public corpora are freely licensed and small; text features are human-readable, so feature importances double as explainable attack indicators — directly serving rubric C "Results Interpretation" and rubric D "Relevance to Findings."
- **Impact:** Fixes the pipeline as NLP text classification. Metrics must be framed asymmetrically (a false negative is a delivered phish; a false positive is blocked legitimate mail). Known limitation to disclose: public phishing corpora age badly and will understate performance against current campaigns.
- **Supersedes:** none
