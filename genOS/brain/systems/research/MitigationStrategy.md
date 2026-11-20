# MitigationStrategy

## Purpose
Convert assessment and model findings into practical, framework-aligned mitigations an organization could actually adopt.

## Status
`stable` for M4 — 17 mitigations, reviewed and corrected. Eleven work without the
model. Reopens in M5, which lifts §9 into the report's recommendations and §10 into its
limitations.

## Responsibilities
- Mitigation set traced item-by-item to a specific threat from [[VulnerabilityAssessment]] or a finding from [[Evaluation]]
- Alignment mapping to security policy, best practice, or incident-response frameworks (e.g. NIST IR lifecycle, SPF/DKIM/DMARC, security awareness training, reporting workflow)
- Practicality assessment per recommendation: cost, disruption, and who owns it

## Dependencies
- [[VulnerabilityAssessment]]
- [[Evaluation]]

## Runtime References
- `reports/MITIGATION_STRATEGY.md` — the mitigation set, §7 rejections, §8 traceability
- `tests/test_mitigation_figures.py` — rebuilds every figure the document cites from
  `reports/eda/*.json` and `reports/model/evaluation.json`, and recomputes the
  urgency-removal arithmetic M-09 rests on

## Invariants
- No generic filler. Every mitigation names the finding it answers (rubric D "Relevance to Findings"); "train your users" with no cited pattern is not a mitigation.
- Framework alignment is explicit and correctly cited — a named control, not a gestured-at standard.
- Recommendations are sized for a stated organization type. Aspirational controls nobody could fund score as impractical.
- Model limitations from [[Evaluation]] propagate here: if recall is weak, the mitigation set must include compensating non-ML controls.

## Notes
- The model is a detection aid, not a control. Mitigations should assume it fails some of the time, because [[Evaluation]] will have measured exactly how often.
- Stated organisation profile (section 1): a Philippine state university campus, ~500 staff,
  ~8,000 students, one M365/Workspace tenancy, IT team of 3-4 generalists, no SOC, no security
  budget. Every practicality judgement is relative to it; changing the profile changes the
  recommendations.
- Eleven of the 17 mitigations (M-01 to M-07, M-13, M-14, M-16, M-17) work whether or not the
  model runs, which is the invariant about weak recall being compensated by non-ML controls.
- Per `[[30_DECISIONS]]` DEC-010: a control recommended without corpus evidence must be labelled
  as such (M-02 for From-domain spoofing, M-17 for its false-positive cost), and a control
  declined on judgement rather than measurement belongs in §7.1, not in the measurement table.
- M-16 and M-17 exist because review found the two findings with no non-ML control: the
  forged-thread measurement (a header property the model cannot see) and §3B, the highest-lift
  finding in the project.
- Citation provenance lives in `reports/MITIGATION_STRATEGY.md` §11 and is part of the
  deliverable. Two corrections review forced, both from citing from memory: **NIST SP 800-61r2
  was superseded by r3 in April 2025** (it had been cited ten times and structured four
  sections), and **RFC 7489 is obsoleted by RFC 9989/9990/9991** (May 2026). Also: ATT&CK M1032
  is NOT a T1566 mitigation — it mitigates T1078 Valid Accounts. ISO Annex A sub-numbers for
  supplier relationships and incident management remain unverified and are cited at family level.

## Future Changes
- M5 lifts §9 (the three highest-value controls) into the report's recommendations section and
  §10 into its limitations.
- If the organisation profile in §1 changes, the practicality column and §9 must be redone;
  the findings and the traceability matrix do not change.
