# Project

Authoritative file for project intent. See `AGENTS.md` → Ownership.

**Ownership:** Humans own vision and intent. AI may reorganize, summarize, clarify, and maintain this document. AI must never change intent without explicit human approval.

Fill sections when decided. Use `_TBD_` until then. `_TBD_` means unknown — do not invent content.

---

## Vision

**AI- and Machine Learning–Based Vulnerability Assessment and Threat Analysis System** — IT113 (Information Assurance and Security 2) final term project, Caraga State University, 1st Semester A.Y. 2025–2026.

Design and implement an ML-based system that analyzes a cybersecurity dataset to detect, assess, and classify security threats, then translate the model's findings into a defensible vulnerability assessment and concrete mitigation recommendations.

The graded artifact is a **PDF report plus a working model**, not a production service. Academic rigor and defensibility outrank engineering sophistication.

## Research Goal

Demonstrate that supervised text classification over a phishing email/SMS corpus can reliably separate malicious from benign messages, and that the resulting feature weights expose *interpretable* indicators of social-engineering attack patterns usable for security decision-making.

## Scope

**In scope**
- Vulnerability assessment of a phishing email/SMS dataset: structure, security relevance, threat and attack-pattern identification
- At least one ML model for threat detection / classification (`DEC-001`)
- Model evaluation with security-appropriate metrics (accuracy, precision, recall, F1) and interpretation in a security context
- Mitigation strategies aligned to security policy / incident-response frameworks
- Analytical report (PDF) and final presentation

**Out of scope**
- Live email ingestion, production deployment, or any runtime service
- LLM calls inside the detection pipeline (`DEC-002`)
- Offensive tooling, live phishing infrastructure, or testing against real third-party systems
- Deep learning / transformer fine-tuning unless classical baselines prove insufficient

## Target Environment & Stack

- **Language:** Python 3
- **Libraries:** scikit-learn, pandas, NumPy, matplotlib
- **Environment:** local, notebook-and-script hybrid; no cloud, no API keys, no containers
- **Deliverable formats:** PDF report, source code, presentation deck

## Core User Workflow / Domain Loop

Raw message corpus → clean & label → vectorize into security-relevant features → train classifier → evaluate against held-out data → interpret top features as attack indicators → derive mitigations → document in report.

## Constraints

- **Hard deadline:** report PDF due **2026-12-15, 12:00nn**; presentation **2026-12-16, 08:00AM** via Zoom/GMeet
- **Submission naming:** `group_name_subject/course_name_surname1_surname2` → **`group_name_IT113_Mercado_Gonzaga`**. The literal `group_name` token stays as-is per human instruction; surnames are Mercado and Gonzaga.
- Dataset must be publicly available and ethically usable; no scraping of live mailboxes, no real victim PII
- LLM assistance is permitted but must be **disclosed and documented** per rubric E "Academic & Ethical Compliance"
- Reproducibility required: fixed random seeds, committed dataset provenance, runnable end-to-end

## Success Criteria

Scored against the instructor rubric (100 points total):

| Component | Points | Owning systems |
|---|---|---|
| Vulnerability Assessment & Analysis | 25 | [[VulnerabilityAssessment]], [[DataPipeline]] |
| AI / ML Model Development | 25 | [[FeatureEngineering]], [[ThreatClassifier]] |
| Model Evaluation & Interpretation | 20 | [[Evaluation]] |
| Mitigation & Security Recommendations | 15 | [[MitigationStrategy]] |
| Documentation & Technical Communication | 15 | [[ProjectReport]] |

Project succeeds when all four Expected Outputs exist and are defensible: documented vulnerability assessment, working model, analytical report, final presentation.
