# Roadmap

Authoritative long-term development roadmap and **sole source of truth for milestone definitions**.
AI-owned. See `AGENTS.md` → Ownership.

**This file owns:** milestone IDs, objectives, deliverables, completion criteria, dependencies, and lifecycle status.
**This file does not own:** live session execution state (that is `20_PROGRESS.yaml` only).

**Status values:** `planned` | `active` | `done` | `cancelled`

---

## Index

| ID | Parent | Status | Title |
|----|--------|--------|-------|
| M1 | — | done | Dataset Acquisition & Vulnerability Assessment |
| M2 | — | done | Feature Engineering & Model Development |
| M3 | — | done | Evaluation & Interpretation |
| M4 | — | done | Mitigation & Security Recommendations |
| M5 | — | active | Report, Presentation & Submission |

---

## Suggested sequence

M1 → M2 → M3 → M4 → M5, strictly sequential. Each milestone maps to one instructor rubric component.

M5 drafting may begin in parallel from M2 onward (the report sections for assessment and methodology can be written as each milestone closes), but M5 cannot be marked `done` until M1–M4 are `done`.

**Calendar:** 2026-11-20 start → 2026-12-15 12:00nn PDF submission → 2026-12-16 08:00AM presentation. Roughly 25 days for 5 milestones; M5 must not be compressed into the final 48 hours.

---

## M1 — Dataset Acquisition & Vulnerability Assessment

- **Status:** done <!-- closed 2026-11-20; artifacts: data/PROVENANCE.md, reports/VULNERABILITY_ASSESSMENT.md, reports/AI_USAGE_LOG.md, reports/eda/ -->
- **Completion evidence:** 2,024-row corpus loading reproducibly from `src/corpus.py` with frozen counts
  asserted by the suite; 7 attack patterns measured in both classes and cited to specific messages;
  4 candidate indicators rejected on measurement; AI usage logged with an independent AI review pass;
  every cited figure rebuilt from `reports/eda/*.json` by `tests/test_report_figures.py` (25 tests).
- **Objective:** Select and fully characterize a public phishing email/SMS corpus, then produce a structured vulnerability assessment of the threats and attack patterns it contains.
- **Deliverables:**
  - Chosen dataset committed or provenance-documented, with license and source recorded
  - Exploratory analysis: class balance, message length distribution, sample inspection, data-quality defects
  - Written threat & attack-pattern inventory (credential harvesting, urgency/authority pretexting, malicious links, attachment lures, brand impersonation)
  - Documented AI/LLM-assisted analysis pass with its findings cross-checked against raw samples
- **Completion criteria:**
  - Dataset loads reproducibly from a script; row/class counts are stated and verified
  - At least 4 distinct realistic threat categories identified and each grounded in cited sample messages
  - Every AI-assisted claim validated against actual data samples (rubric A "Validation of Findings")
  - No invented statistics — every number traceable to a run
- **Dependencies:** none
- **Systems:** [[DataPipeline]], [[VulnerabilityAssessment]]

---

## M2 — Feature Engineering & Model Development

- **Status:** done <!-- closed 2026-11-20 after an independent review and its fix pass -->
- **Completion evidence:** `python -m scripts.train` runs end to end on a clean checkout
  (it fetches the corpora); logistic regression justified against a correctly-scaled naive Bayes
  baseline and a security-features-only floor (DEC-006); all 12 features carry a written security
  rationale and their measured lift; the split precedes every fit and is campaign-aware (DEC-008).
  Held out: accuracy 0.9588, F1 0.8957. Write-up in `reports/MODEL_DEVELOPMENT.md`.
- **Objective:** Build security-relevant features and train at least one classifier that detects phishing messages.
- **Deliverables:**
  - Cleaning and normalization pipeline with a fixed-seed train/test split
  - Feature set combining text vectorization with explicitly security-motivated features (URL presence, domain mismatch, urgency lexicon, attachment/credential cues)
  - At least one trained classifier with written justification for the algorithm choice
  - Clean, documented, reproducible source
- **Completion criteria:**
  - End-to-end training run completes from a single command on a clean checkout
  - Algorithm choice justified against at least one considered alternative (rubric B "Model Selection")
  - Every engineered feature has a stated security rationale, not just a statistical one
  - No target leakage: split performed before any fitting
- **Dependencies:** M1
- **Systems:** [[FeatureEngineering]], [[ThreatClassifier]], [[DataPipeline]]

---

## M3 — Evaluation & Interpretation

- **Status:** done <!-- closed 2026-11-20 after an independent review and its fix pass -->
- **Completion evidence:** `python -m scripts.evaluate` produces every figure. Held out: accuracy
  0.9588, precision 0.9359, recall 0.8588, F1 0.8957 with the confusion matrix; stability over five
  campaign-aware hold-outs F1 0.9177 +/- 0.0289 with its weaknesses stated; threshold chosen from
  the error cost (0.40 recommended, break-even 5:1 against 0.28); all 17 held-out errors inspected
  and the 12 false negatives accounted for by six measured modes; importances mapped onto the
  assessment's patterns (Spearman 0.912, exact p 0.0014) and reported as a consistency check rather
  than independent evidence. Write-up in `reports/EVALUATION.md`.
- **Objective:** Measure model performance with security-appropriate metrics and interpret the results as security findings, not just numbers.
- **Deliverables:**
  - Accuracy, precision, recall, F1 plus confusion matrix on held-out data
  - Cross-validation or equivalent stability check
  - Error analysis: inspected false negatives and false positives with security cost framing
  - Feature-importance readout mapped back to the M1 attack patterns
  - Honest strengths/limitations and real-world applicability discussion
- **Completion criteria:**
  - Metric choice justified in security terms (false negatives = delivered phish; false positives = blocked legitimate mail)
  - Results interpreted in security context, not reported bare (rubric C "Results Interpretation")
  - Limitations stated honestly, including dataset age, domain shift, and adversarial evasion
- **Dependencies:** M2
- **Systems:** [[Evaluation]], [[ThreatClassifier]]

---

## M4 — Mitigation & Security Recommendations

- **Status:** done <!-- closed 2026-11-20 after an independent review and its fix pass -->
- **Completion evidence:** `reports/MITIGATION_STRATEGY.md` — 17 mitigations, each naming the
  measured finding it answers plus framework, owner, cost, disruption and residual risk; a stated
  organisation profile and licence tier; §7 declines seven controls on measurements and §7.1 two
  on judgement; §8 traces every finding to a mitigation and back; §11 records citation provenance
  (DEC-010). Eleven of the 17 work without the model, satisfying the compensating-controls
  invariant. `tests/test_mitigation_figures.py` rebuilds every cited figure from the artifacts.
- **Objective:** Convert assessment and model findings into practical mitigations aligned with recognized security frameworks.
- **Deliverables:**
  - Mitigation set traced item-by-item to a specific M1 threat or M3 finding
  - Alignment mapping to security policy / best practice / incident-response frameworks (e.g. NIST IR lifecycle, DMARC/SPF/DKIM, user awareness training)
  - Practicality assessment per recommendation (cost, disruption, who owns it)
- **Completion criteria:**
  - Zero generic filler mitigations — each one names the finding it answers (rubric D "Relevance to Findings")
  - Framework alignment explicit and correctly cited
  - Recommendations realistic for an organization of stated size, not aspirational
- **Dependencies:** M1, M3
- **Systems:** [[MitigationStrategy]], [[VulnerabilityAssessment]]

---

## M5 — Report, Presentation & Submission

- **Status:** active
- **Objective:** Produce the submitted PDF report and the final presentation, and submit on time under the required naming convention.
- **Deliverables:**
  - Analytical report PDF covering methodology, results, and mitigation strategies
  - Documented AI/LLM usage and ethics statement
  - Presentation deck for the 2026-12-16 defense
  - File named `group_name_subject/course_name_surname1_surname2`
- **Completion criteria:**
  - Report submitted on or before 2026-12-15 12:00nn
  - Every claim in the report traceable to a committed run or a cited source
  - AI usage and ethical considerations explicitly documented (rubric E "Academic & Ethical Compliance")
  - Presentation rehearsed against the rubric, not just read
- **Dependencies:** M1, M2, M3, M4
- **Systems:** [[ProjectReport]], [[MitigationStrategy]], [[Evaluation]]
