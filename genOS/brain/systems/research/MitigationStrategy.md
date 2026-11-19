# MitigationStrategy

## Purpose
Convert assessment and model findings into practical, framework-aligned mitigations an organization could actually adopt.

## Status
`unstarted`

## Responsibilities
- Mitigation set traced item-by-item to a specific threat from [[VulnerabilityAssessment]] or a finding from [[Evaluation]]
- Alignment mapping to security policy, best practice, or incident-response frameworks (e.g. NIST IR lifecycle, SPF/DKIM/DMARC, security awareness training, reporting workflow)
- Practicality assessment per recommendation: cost, disruption, and who owns it

## Dependencies
- [[VulnerabilityAssessment]]
- [[Evaluation]]

## Runtime References
- _TBD_

## Invariants
- No generic filler. Every mitigation names the finding it answers (rubric D "Relevance to Findings"); "train your users" with no cited pattern is not a mitigation.
- Framework alignment is explicit and correctly cited — a named control, not a gestured-at standard.
- Recommendations are sized for a stated organization type. Aspirational controls nobody could fund score as impractical.
- Model limitations from [[Evaluation]] propagate here: if recall is weak, the mitigation set must include compensating non-ML controls.

## Notes
- The model is a detection aid, not a control. Mitigations should assume it fails some of the time, because [[Evaluation]] will have measured exactly how often.

## Future Changes
- _TBD_
