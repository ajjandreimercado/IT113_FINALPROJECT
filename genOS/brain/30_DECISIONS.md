# Decisions

Authoritative decision log. AI records entries; humans approve intent-affecting decisions.
See `AGENTS.md` → Ownership.

**ID format:** `DEC-001`, `DEC-002`, …
**Status:** `proposed` | `accepted` | `superseded` | `rejected`

---

## Index

| ID | Status | Date | Title |
|----|--------|------|-------|
| DEC-005 | accepted | 2026-11-20 | Nazario 2024 phishing + SpamAssassin 2003 ham, headers discarded |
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

### DEC-005: Nazario 2024 phishing + SpamAssassin 2003 ham, headers discarded
- **Status:** accepted
- **Date:** 2026-11-20
- **Reason:** Chosen by the human over a same-era spam-vs-ham corpus. Pairing real hand-classified 2024
  phishing (CC-BY-4.0) with SpamAssassin ham gives a true phishing-vs-legitimate framing, which is what
  rubric components A, C and D are scored on; a spam-vs-ham corpus would have weakened every
  attack-pattern claim. Including `hard_ham` (legitimate mail that resembles spam) makes the false-positive
  cost in [[Evaluation]] real rather than rhetorical. Recent phishing also removes half of the
  "public corpora age badly" caveat carried from DEC-001.
- **Impact:** The two classes come from different collectors and different years, so the loader keeps
  **Subject + body only** and discards every other header: `Received` chains, `MIME-Version`, `X-Spam-*`
  and `Date` would let a classifier separate 2003 mail from 2024 mail instead of legitimate mail from
  phishing. The residual confound — writing and formatting style drift — cannot be parsed away and is
  disclosed in `reports/VULNERABILITY_ASSESSMENT.md` §6 and must be re-examined when M3 inspects feature
  importances. Discarded headers also move two kinds of evidence out of the model's reach and into
  [[MitigationStrategy]]: forged `RE:` threads (no `In-Reply-To`) and attachment metadata.
- **Supersedes:** none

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
