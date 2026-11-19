# ProjectReport

## Purpose
Own the submitted PDF report and the final presentation — the artifacts that are actually graded.

## Status
`unstarted`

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
- _TBD_

## Invariants
- Every claim traces to a committed run or a cited source. Nothing is written ahead of the evidence for it.
- Figures are regenerated from the final model, not reused from an earlier run with different parameters.
- AI/LLM usage and ethical considerations are explicitly documented (rubric E "Academic & Ethical Compliance") — omission is a scored failure, not a stylistic choice.
- Filename is `group_name_IT113_Mercado_Gonzaga` — the literal `group_name` token is intentional, not a placeholder left unfilled.
- Submitted on or before **2026-12-15 12:00nn**.

## Notes
- Carries 15 rubric points directly and gates the perceived quality of the other 85. Drafting starts from M2 onward, not at the deadline.
- Surnames confirmed 2026-11-20: Mercado, Gonzaga.

## Future Changes
- _TBD_
