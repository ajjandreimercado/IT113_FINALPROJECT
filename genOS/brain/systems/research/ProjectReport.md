# ProjectReport

## Purpose
Own the submitted PDF report and the final presentation — the artifacts that are actually graded.

## Status
`active` — report, submission PDF, ethics statement and defence deck are built and
committed. **M5 cannot be closed by an agent:** its completion criterion is submission by
2026-12-15 12:00nn, which only the humans can do, and TASK-004 (the channel) is unresolved.

## Responsibilities
- Report structure, narrative flow, and section ownership across methodology, results, and mitigations
- Figure and table provenance: which run produced each number and chart
- AI/LLM usage disclosure and ethics statement
- Presentation deck for the 2026-12-16 defense
- Submission mechanics: PDF export, naming convention, deadline

## Dependencies
- [[VulnerabilityAssessment]]
- [[Evaluation]]
- [[MitigationStrategy]]

## Runtime References
- `reports/FINAL_REPORT.md` — the assembled report, structured against the rubric
- `scripts/build_report.py` — renders it; `python -m scripts.build_report`
- `submission/group_name_IT113_Mercado_Gonzaga.pdf` — 17 pages, the graded artifact
- Defence deck (15 slides, with speaker notes): https://claude.ai/artifact/HvDX169nTdVMjPxcPSU4VH
- `reports/AI_USAGE_LOG.md` — the per-milestone AI disclosure, rubric E
- `tests/test_final_report.py` — rebuilds every figure the report cites from the artifacts
- `scripts/demo.py` — the live defence demo; `python -m scripts.demo`, ~20s cold start
- `notebooks/IT113_walkthrough.ipynb` — the notebook half of the stated "notebook-and-script
  hybrid" environment; imports `src/` and `scripts/` rather than reimplementing them, and is
  committed with its outputs so a grader need not run it

## Invariants
- Every claim traces to a committed run or a cited source. Nothing is written ahead of the evidence for it.
- Figures are regenerated from the final model, not reused from an earlier run with different parameters.
- AI/LLM usage and ethical considerations are explicitly documented (rubric E "Academic & Ethical Compliance") — omission is a scored failure, not a stylistic choice.
- Filename is `group_name_IT113_Mercado_Gonzaga` — the literal `group_name` token is intentional, not a placeholder left unfilled.
- Submitted on or before **2026-12-15 12:00nn**.

## Notes
- Carries 15 rubric points directly and gates the perceived quality of the other 85. Drafting starts from M2 onward, not at the deadline.
- The report is rendered from markdown by a purpose-built subset renderer, not a general
  markdown converter: no pandoc, wkhtmltopdf or weasyprint exists in this environment, and
  reportlab was already installed. If the report needs markdown the renderer lacks, simplify
  the report rather than growing the renderer.
- Surnames confirmed 2026-11-20: Mercado, Gonzaga.

## Future Changes
- **Demo risk, measured 2026-11-22:** pasting a freshly-typed modern message into the demo can
  score it as phishing — a 20-word benign note scored 0.822, because brevity is the model's
  strongest feature and the benign class is long 2003 mailing-list threads. `scripts/demo.py`
  now prints the indicators that fired and a note when the text is under 60 words, so the
  behaviour reads as limitation 1 rather than as a bug. Rehearse that moment rather than
  avoiding it.
- **Human actions only:** confirm the submission channel (TASK-004), submit the PDF before
  2026-12-15 12:00nn, and rehearse the deck against the rubric rather than reading it.
- The deck is a private Artifact. It must be exported (PPTX or PDF) or shared before the
  2026-12-16 defence; nobody else can open the link until it is shared.
- If TASK-008 to TASK-011 are ever applied, the report's figures change and
  `scripts.train`, `scripts.evaluate` and `scripts.build_report` must all be re-run.
