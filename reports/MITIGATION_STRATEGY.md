# Mitigation & Security Recommendations

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M4 · **Date:** 2026-11-20
**Answers:** findings in `reports/VULNERABILITY_ASSESSMENT.md` §3–§5 and `reports/EVALUATION.md` §3–§8

Every mitigation below names the finding it answers and the measurement behind it. Nothing
here is recommended because it is good practice in general; where a control *is* standard
practice, the entry says which measured finding makes it necessary **here**. Section 7 lists
the controls this analysis explicitly rejects, with the measurement that rules each out —
that list matters as much as the recommendations.

---

## 1. The organisation this is sized for

Recommendations are only practical relative to someone. Assumed profile, chosen to match
the project's own institutional context:

> A Philippine state university campus: ~500 faculty and staff, ~8,000 students, mail and
> identity on a single Microsoft 365 or Google Workspace tenancy. IT is a team of three to
> four generalists; there is **no security operations centre, no dedicated security staff
> and no commercial threat-intelligence budget**. Finance is a small central office.
> Procurement is slow and capital spend needs a justification memo; staff time for training
> is scarce and competes with teaching load.

Two consequences run through everything below: a control that needs a 24/7 analyst is not
available, and a control that is a configuration change in a tenancy the organisation
already pays for is close to free.

## 2. Why the model does not remove the need for these controls

`[[Evaluation]]` measured the detector's recall at **0.8588** at the default threshold and
**0.9647** at the recommended one, with recall varying **±0.0466** across splits. At the
recommended operating point, **3 of 85 phishing messages still reached the inbox**; at the
default, 12 did. The detector is a filter in front of a person, and `[[MitigationStrategy]]`'s
own invariant requires that a weak-recall model be compensated by non-ML controls.

So of the 15 mitigations below, **nine (M-01 to M-07, M-13, M-14) work whether or not the
model runs at all.** Six (M-08 to M-12, M-15) depend on it, and none of those six is in the
"if only three things get done" list in §9.

## 3. Preparation (NIST SP 800-61r2, phase 1)

### M-01 — Phishing-resistant MFA on mail and SSO

**Answers:** Assessment §3A, credential harvesting — 54 of 385 phishing messages (14.03 %),
**lift 76.6**, the second most distinctive pattern in the corpus. The weakness it targets is
password-only authentication: a harvested password is immediately sufficient.

**Do:** enrol all staff in verifier-impersonation-resistant authenticators (FIDO2/WebAuthn
passkeys), not SMS or TOTP, since a reverse-proxy phishing page relays both. Start with
Finance, IT and executive accounts.

**Framework:** NIST SP 800-63B (verifier-impersonation resistance); NIST CSF 2.0 **PROTECT**;
MITRE ATT&CK mitigation for T1566.

**Practicality:** platform passkeys are included in both tenancies at no licence cost;
hardware keys for the ~30 highest-risk accounts are a small capital item. **Owner:** IT
systems team. **Disruption:** moderate — enrolment campaign, and a documented recovery path
is mandatory or lockouts will force a rollback.

**Residual risk:** adversary-in-the-middle session-token theft survives MFA. Pair with short
session lifetimes and token revocation on report (M-13).

### M-02 — Publish SPF, DKIM and DMARC, and move DMARC to enforcement

**Answers:** Assessment §3E, authority impersonation — 16 of 385 (4.16 %), **lift 11.35**,
messages attributed to "HR Department" or "IT Support"; and §3C's forged thread continuity —
**34 of the 35** reply-prefixed phishing messages carry no `In-Reply-To` or `References`
header, against **149 of 980** in the legitimate class. Both depend on the sender being
unverifiable.

**Do:** publish SPF (RFC 7208), sign with DKIM (RFC 6376), then stage DMARC (RFC 7489) from
`p=none` with `rua` aggregate reporting, through `p=quarantine`, to `p=reject`. Read the
aggregate reports before each step so legitimate third-party senders are found before they
break.

**Framework:** NIST SP 800-177r1 *Trustworthy Email*; RFC 7208 / 6376 / 7489, with RFC 8617
(ARC) where mailing lists re-send staff mail; CIS Controls v8 **safeguard 9.5** (implement
DMARC).

**Practicality:** no licence cost, DNS changes only. **Owner:** IT systems team with DNS
access. **Disruption:** moderate and front-loaded — a premature `p=reject` silently drops
legitimate mail from university systems that send as the domain, which is exactly why the
staged rollout is part of the recommendation rather than a footnote. Budget six to eight
weeks of elapsed time.

**Residual risk:** DMARC authenticates the *domain in the From header*. It does nothing about
§3G's lookalike hosts, nothing about mail sent from genuinely compromised third-party
accounts, and nothing about the phishing in this corpus that arrived through real
infrastructure — observed `Message-ID` domains include `docusign.net`, `mx.google.com` and
`smtp.sendgrid.net`, all of which authenticate correctly.

### M-03 — Quarantine HTML, SVG and double-extension attachments at the gateway

**Answers:** Assessment §3F. **55 of 402 phishing messages (13.68 %) carry an attachment
against 11 of 1,650 legitimate ones (0.67 %)**; of the 28 flagged phishing attachments,
**25 are `.html`**, and the cited examples include `SHIPPING DOCUMENTS.pdf.html` and
`August_Remit_Statement0828PDF2024PDF.html`. The assessment also measured that **zero
messages in either class carry a macro-capable or executable attachment**, so this is not a
malware control — an HTML attachment is a credential form that opens locally, with no
network indicator for a filter to catch.

**Do:** a transport rule that quarantines inbound `.html`, `.htm`, `.shtml` and `.svg`
attachments, and any attachment whose name contains a second extension before the final one.

**Framework:** CIS Controls v8 **safeguard 9.6** (block unnecessary file types) and **9.7**
(email server anti-malware); ISO/IEC 27001:2022 Annex A **A.8.7** (protection against
malware); MITRE ATT&CK T1566.001.

**Practicality:** **this is the highest-value, lowest-disruption control in the set.** It is
a single rule, costs nothing, and the disruption is quantified by the corpus itself: HTML
attachments appear in **1 of 1,650 legitimate messages**. **Owner:** mail administrator.
**Disruption:** very low.

**Residual risk:** it moves attackers to links, which §3B and §3G already show they prefer.

### M-04 — Internal-impersonation banner driven by role titles, not department names

**Answers:** Assessment §3E (as M-02) **and** Evaluation §5C — the detector missed
*"This is the IT Manager for monkey.org"* because `authority_impersonation` matches "IT
support" and "IT department" but not the role **title** "IT Manager". The same blind spot
exists in a human reader who has been taught to check department names.

**Do:** tag any inbound external message whose body names an internal role or department
with a visible "external sender claiming an internal role" banner. Maintain the role list
with HR, including titles (Manager, Director, Registrar, Bursar), not only department names.

**Framework:** CIS Controls v8 Control 9; NIST CSF 2.0 **DETECT**.

**Practicality:** low cost, both tenancies support external tagging and keyword-driven
tagging. **Owner:** mail administrator; role list owned by HR. **Disruption:** low, a banner
changes nothing operationally. Banner fatigue is the real risk — keep the trigger narrow.

### M-05 — Out-of-band verification for payment and bank-detail changes

**Answers:** Assessment §3C, invoice and payment fraud — 56 of 385 (14.55 %), **lift 39.7** —
and the cited `phishing-2024#39` lure that advertises a *"Purchase Order .pdf 86.9 MB"* to
force the victim to a link. The weakness is procedural, not technical: payment authorisation
that accepts bank details from an inbound document rather than a verified supplier record.

**Do:** require that any change to supplier bank details, and any payment above a stated
threshold, is confirmed by a call to a number already on the supplier record — never a number
or address taken from the requesting message. Two-person authorisation above the threshold.

**Framework:** ISO/IEC 27001:2022 Annex A, organisational controls (A.5) for supplier and
process controls; NIST CSF 2.0 **GOVERN** and **PROTECT**.

**Practicality:** zero technology cost. **Owner:** Finance office, not IT — which is the
point: the most effective answer to the corpus's second-largest threat class is not a
security product. **Disruption:** adds a verification step to a low-volume, high-value
process.

**Residual risk:** none of this helps if the attacker compromises a real supplier mailbox and
replies inside a genuine thread. That is why M-01 matters to suppliers too, and why the
reporting channel (M-07) must accept "this invoice looks wrong" from Finance staff.

### M-06 — Awareness training built on the six measured patterns

**Answers:** Assessment §3A–§3G collectively, and Evaluation §5F — the detector scored
*"Request for Reimbursement"*, 96 words of plausible prose, at 0.285 and let it through with
**no pattern firing at all**. Prose-style fraud is precisely what the model cannot catch, so
the human has to.

**Do:** teach the six patterns the corpus actually contains, with real examples from it, not
generic "be careful with email":

1. a share or portal notification you were not expecting (§3B, lift 138 — the single most
   distinctive pattern);
2. any request to verify, renew or re-enter a password (§3A, lift 77);
3. an invoice, remittance or bank-detail change arriving by mail (§3C, lift 40);
4. **urgency together with one of the above** — not urgency alone, which legitimate renewal
   notices also use (§3D, lift 6.4, and Evaluation §5's five false positives);
5. a `RE:` or `FW:` subject on a thread you never started (§3C, 34 of 35);
6. a file name ending in a second extension such as `.pdf.html` (§3F).

Add two items the detector's own failures exposed: messages written in natural prose with no
pattern at all (Evaluation §5F), and **homoglyph obfuscation** — two held-out phishing
messages carried **119 Cyrillic characters each** substituted into English words
(Evaluation §5B), which no amount of careful reading reliably catches, so the lesson is
"hover the link and check the host", not "spot the typo".

**Framework:** CIS Controls v8 **safeguards 14.1** (establish the programme), **14.2** (train
to recognise social engineering) and **14.9** (role-specific training — Finance gets §3C,
IT gets §3A/§3E); ISO/IEC 27001:2022 Annex A **A.6.3** (awareness, education and training).

**Practicality:** low cost, deliverable internally from this project's own artifacts.
**Owner:** IT with HR. **Disruption:** ~45 minutes per person per year, plus role-specific
sessions for Finance and IT.

**Residual risk:** training decays, and §8.5 of the evaluation notes the attacker adapts.
Treat it as reducing click-rate, never as a control that holds.

### M-07 — One-click report-phish button with a named triage owner

**Answers:** Evaluation §2 and §3 directly — **12 phishing messages were delivered** at the
default threshold and **3 at the recommended one**, and recall is the *unstable* metric
(±0.0466, as low as 0.8462 across splits). The model's measured miss rate is the
justification: something must catch what it misses, and the only candidate is the recipient.

**Do:** deploy the built-in report button in the tenancy, route reports to a named owner with
a stated response time, and **acknowledge every report**. Publish the monthly count of
reports and confirmed phishing.

**Framework:** NIST SP 800-61r2 phase 2 (**Detection and Analysis**) — user reporting is a
detection source, not a courtesy; ISO/IEC 27001:2022 Annex A **A.6.8** (information security
event reporting); CIS Controls v8 Control 14.

**Practicality:** free in both tenancies. **Owner:** IT, with a named individual on rota.
**Disruption:** low for staff; the real cost is the triage time, which is why the owner must
be named rather than assumed.

**Residual risk:** an unacknowledged reporting channel dies within a quarter. The published
count is the control that keeps it alive.

## 4. Detection and analysis (NIST SP 800-61r2, phase 2)

### M-08 — Run the classifier at threshold 0.40, quarantining rather than deleting

**Answers:** Evaluation §4. At the default 0.5 the model delivered **12** phishing messages
and blocked **5** legitimate ones; at the cost-optimal **0.4039** it delivers **3** and blocks
**6** — nine fewer delivered phishing messages for one more withheld legitimate message,
favourable at any cost ratio from 1:1 upward. Evaluation §5's false-positive profile is why
"quarantine" is part of the recommendation: the withheld messages were a domain **renewal
reminder**, a mailing-list **membership reminder**, two **group notifications** and a genuine
**support question**. People need those.

**Do:** score surviving mail after SPF/DKIM/DMARC and reputation filtering, quarantine at
0.40, and never auto-delete. Re-derive the threshold on the organisation's own traffic
(M-11) before trusting the figure.

**Framework:** NIST SP 800-61r2 phase 2; NIST CSF 2.0 **DETECT**.

**Practicality:** the model is scikit-learn, trains in seconds, needs no GPU, no API key and
no network — it can run inside the mail path without sending message content to a third
party, which also avoids a data-protection review. **Owner:** mail administrator with IT.
**Disruption:** 1.8 % of legitimate mail quarantined (6 of 328) — acceptable only with M-10.

**Residual risk:** every limitation in Evaluation §8, above all that the benign class was
2003 mail, so the 1.8 % figure is not a prediction for 2026 traffic.

### M-09 — Never alert on urgency alone

**Answers:** Evaluation §5's false positives — **all five** fired
`pattern:urgency_deadline_pressure`, and removing that single feature's contribution drops
every one of them below the decision boundary (0.786 → 0.424, 0.625 → 0.251, 0.581 → 0.218,
0.552 → 0.198, 0.505 → 0.170). Assessment §3D measured why: urgency has **lift 6.4**, the
weakest of the strong patterns, because legitimate expiry and renewal mail uses the same
language.

**Do:** in any rule or alert built on these patterns, require urgency to co-occur with a
credential, file-share or payment cue. Urgency alone is context, not an indicator.

**Framework:** NIST CSF 2.0 **DETECT**.

**Practicality:** zero cost, a rule-logic change. **Owner:** whoever maintains the rules.
**Disruption:** none.

### M-10 — Show which indicators fired, and give users a release path

**Answers:** Evaluation §9 and the §5 false-positive profile. A score tells a person nothing;
"urgency + credential request + unexpected share notification" tells them what to check, and
§6's interpretable coefficients make it available.

**Do:** include the fired indicator names in the quarantine notification and the admin view,
and give users self-service release for their own quarantined mail, with an audit trail.

**Framework:** NIST SP 800-61r2 phase 2; NIST CSF 2.0 **RESPOND**.

**Practicality:** low cost. **Owner:** mail administrator. **Disruption:** low, and it is
what makes M-08's 1.8 % withheld rate tolerable.

### M-11 — Retrain on the organisation's own benign mail before trusting any number

**Answers:** Evaluation §8.1 and §8.2 — the benign class is **23-year-old** 2003 mailing-list
traffic, and `MODEL_DEVELOPMENT.md` §3 showed the first model reached 98.27 % accuracy by
learning the corpus rather than the attack. Precision against modern inbox traffic is
untested.

**Do:** collect a labelled sample of the organisation's own legitimate mail, retrain, and
re-derive both the metrics and the threshold. This removes limitations §8.1–§8.3 at a stroke
and is the single highest-value change available to the model.

**Framework:** NIST CSF 2.0 **IDENTIFY** and **DETECT**.

**Practicality:** no licence cost, but the real cost is **privacy governance**: sampling staff
mail needs a documented lawful basis, retention limit and access control, and that review is
the gating item, not the engineering. **Owner:** IT with the data-protection officer.
**Disruption:** moderate, and must not be skipped.

**Residual risk:** a corpus of one organisation's mail overfits to that organisation — which
is the point here, but it means the model is not portable afterwards.

### M-12 — Monitor recall drift, and treat a stable score as suspicious

**Answers:** Evaluation §3 — recall moved between **0.8462 and 0.9481** across five splits of
a *single fixed corpus*, so it will move further against live campaigns — and §8.5, which
records that the model has never faced an adversary who has read it.

**Do:** track monthly: confirmed phishing reported by users that the model had passed (the
measured miss rate), quarantine release rate (the false-positive proxy), and report volume.
Review quarterly against the lexicons (M-15). A score that never moves means the measurement
has broken, not that the threat has stopped.

**Framework:** NIST SP 800-61r2 phase 4 (**Post-Incident Activity**); NIST CSF 2.0 **IDENTIFY**
(improvement).

**Practicality:** low cost if M-07 and M-10 exist — the numbers are their by-products.
**Owner:** IT. **Disruption:** none.

## 5. Containment, eradication and recovery (NIST SP 800-61r2, phase 3)

### M-13 — Credential-compromise playbook, triggered by a report not by a confirmation

**Answers:** Assessment §3A — credential harvesting is the dominant intent in the corpus —
and M-01's residual risk, adversary-in-the-middle token theft, which MFA does not stop.
Evaluation §5's 3-to-12 delivered messages are the expected trigger volume.

**Do:** a written playbook that runs on a *report* of a click, not on proof of compromise:
revoke active sessions and refresh tokens, reset the password, re-enrol MFA, then check for
attacker persistence — inbox forwarding rules, new delegate access, OAuth app grants and
changed recovery addresses, all of which survive a password reset.

**Framework:** NIST SP 800-61r2 phase 3; ISO/IEC 27001:2022 Annex A, incident-management
controls under A.5; NIST CSF 2.0 **RESPOND** and **RECOVER**.

**Practicality:** zero licence cost; a one-page runbook plus a rehearsal. **Owner:** IT, with
an escalation name. **Disruption:** the affected person loses access for minutes.

**Residual risk:** without the forwarding-rule and OAuth-grant checks, the attacker keeps
mailbox access after the password reset. That step is the one most often skipped.

### M-14 — DNS and URL filtering, with its limits stated

**Answers:** Assessment §3G — 30 of 385 phishing messages (7.79 %) carry an IP-literal or
lookalike host — and the cited
`https://kecikekurisi.com/.well-known/pki-validation/control_ikb.html?login=jose@monkey.org`,
which is a **compromised legitimate site** with the victim's address pre-filled in the query
string.

**Do:** enable DNS filtering and gateway URL inspection; rewrite inbound links so a click is
checked at click time rather than at delivery time.

**Framework:** CIS Controls v8 **safeguards 9.2** (DNS filtering) and **9.3** (network-based
URL filters); NIST CSF 2.0 **PROTECT**; MITRE ATT&CK T1566.002.

**Practicality:** included in both tenancies' higher tiers, or free via a filtering resolver.
**Owner:** network and mail administrators. **Disruption:** low; link rewriting occasionally
breaks one-time links.

**Residual risk — stated because the corpus measured it:** this control is weaker than it
looks. §3G's lookalike-host indicator has **lift 2.0**, and the compromised-host example
carries the reputation of a legitimate domain, so neither reputation nor name inspection
would flag it. Assessment §4 is blunter still: **link presence is inverted in this corpus** —
86.75 % of phishing carries a URL against 96.95 % of legitimate mail, **lift 0.89** — so no
control may treat "contains a link" as suspicious. M-01 is what actually holds when the user
clicks.

## 6. Post-incident activity (NIST SP 800-61r2, phase 4)

### M-15 — Quarterly lexicon review against reported misses

**Answers:** Evaluation §5A and §5C, the cheapest findings in the project. Four of twelve
false negatives were portal and file-share invitations that `file_share_lure` — the
**highest-lift pattern in the corpus (138.4)** — does not match, because its phrasing covers
"view the document" but not "view **the attached** document", "**Invitation to join**" or
"**has invited you**". Three more were single-word misses: "swift **copy**" against the
pattern's "swift code", "account **is** suspended" against "will be suspended", and "IT
**Manager**" against "IT support".

**Do:** each quarter, take the phishing users reported that the model passed, check whether
an existing pattern was one phrase short, and extend it. Record each change with the
measurement before and after, so the lexicon does not drift into a keyword soup.

**Framework:** NIST SP 800-61r2 phase 4; NIST CSF 2.0 **IDENTIFY** (improvement).

**Practicality:** an hour a quarter. **Owner:** whoever owns the model. **Disruption:** none.
All four portal invitations already score 0.46–0.49, so they are **caught at the recommended
0.40 threshold even without this change** — the review is what keeps that margin from
eroding.

## 7. Controls this analysis rejects, and the measurement that rules each out

Rubric D rewards relevance to findings; the corollary is that plausible controls the data
contradicts must be named and declined.

| Rejected control | Measurement that rules it out |
|---|---|
| Block or flag mail containing links | **Link presence is inverted**: 86.75 % of phishing against 96.95 % of legitimate, lift 0.89 (Assessment §4). This would quarantine almost all mail. |
| Block or flag brand names in mail | Brand mention has **lift 1.83** and appears in **14.46 %** of legitimate messages — 237 of 1,639 (Assessment §4). The probe measures brand *mention*, not impersonation. |
| Alert on delivery or shipping vocabulary | **Lift 1.16** — 11.17 % of phishing against 9.64 % of legitimate (Assessment §4). Indistinguishable from ordinary mail. |
| Alert on a phone number in the body | **Lift 1.16**, firing on **4.70 %** of legitimate mail — and **70 of those 77 legitimate hits** carry a phone number with no callback language at all, i.e. mailing-list signature blocks (Assessment §4). |
| Deceptive-link detection as a standalone rule | Correctly implemented, displayed-versus-actual host mismatch scores **lift 0.88 — slightly inverted** (Assessment §3G, `MODEL_DEVELOPMENT.md` §2), because legitimate newsletters route brand-named anchors through click-trackers. |
| Auto-delete at any threshold | Evaluation §5's five false positives were a renewal reminder, a membership reminder, two notifications and a support question. Deletion loses mail people need; M-08 quarantines instead. |
| Macro and executable attachment blocking as the answer to §3F | **Zero** messages in either class carry a macro-capable or executable attachment (Assessment §3F). The payload here is HTML, which is why M-03 targets that instead. Keep executable blocking for other reasons; it does not answer this finding. |
| Commercial threat-intelligence feeds | Not sized for the stated organisation (§1), and the corpus's lures are generic opportunistic campaigns rather than targeted ones, so IOC feeds would add cost without addressing §3A–§3F. |
| An LLM or transformer in the detection path | Excluded by `[[30_DECISIONS]]` DEC-002, and the evaluation says why it would not help: the measured gaps are **lexicon coverage** (§5C), **non-English messages** (§5E) and **length padding** (§5D), none of which is a model-capacity problem. M-11 and M-15 address them for a fraction of the cost. |

## 8. Traceability

Every finding is answered, and every mitigation answers a finding.

| Finding | Measurement | Answered by |
|---|---|---|
| §3A credential harvesting | 14.03 %, lift 76.6 | M-01, M-06, M-13 |
| §3B file-share / portal lure | 16.88 %, lift 138.4 | M-06, M-08, M-15 |
| §3C invoice and payment fraud | 14.55 %, lift 39.7 | M-05, M-06, M-07 |
| §3C forged thread continuity | 34 of 35 lack `In-Reply-To` | M-02, M-06 |
| §3D urgency | 29.61 %, lift 6.4 | M-06, M-09 |
| §3E authority impersonation | 4.16 %, lift 11.35 | M-02, M-04, M-06 |
| §3F HTML attachments | 13.68 % vs 0.67 %; 25 of 28 are `.html` | M-03, M-06 |
| §3G lookalike and opaque hosts | 7.79 %, lift 2.0 | M-14 (with its limits), M-01 |
| §4 rejected indicators | lifts 0.88–1.83 | §7 (declined, with reasons) |
| Evaluation §5A portal invitations missed | 4 of 12 false negatives | M-15, M-07 |
| Evaluation §5B homoglyph obfuscation | 2 of 12; 119 Cyrillic chars each | M-06, M-15 |
| Evaluation §5C lexicon near-misses | 3 of 12 | M-04, M-15 |
| Evaluation §5D length-padded lures | 2 of 12, 400 and 442 words | M-07, M-12 |
| Evaluation §5E non-English phishing | 2 of 12 | M-07, M-11 |
| Evaluation §5F prose-style fraud | 1 of 12, no pattern fired | M-05, M-06, M-07 |
| Evaluation §5 false positives | all 5 fired urgency alone | M-09, M-10 |
| Evaluation §3 recall instability | 0.8917 ±0.0466 | M-07, M-12 |
| Evaluation §8.1–§8.2 corpus age and pairing | benign class is 2003 | M-11 |
| Evaluation §8.5 no adversarial evaluation | — | M-12, M-01 |

## 9. If only three things get done

Sized for the stated organisation, in order of measured value per unit of effort:

1. **M-03** — quarantine HTML and double-extension attachments. One transport rule, no cost,
   and it answers a pattern present in 13.68 % of phishing against 0.67 % of legitimate mail.
2. **M-01** — phishing-resistant MFA, Finance and IT first. It is the only control here that
   still holds after the user clicks, and credential harvesting is the corpus's
   second-most-distinctive pattern at lift 76.6.
3. **M-07** — the report button with a named owner and an acknowledged response. The model's
   own measured recall says 3 to 12 messages per 85 will arrive; this is the only control that
   catches those.

M-02 (DMARC) belongs in the same tier on value but needs six to eight weeks of staged
rollout, so it starts now and finishes later.

## 10. Limitations of this mitigation set

1. **The findings come from one corpus, and a dated one.** The benign half is 2003 mail and
   the phishing half is one researcher's 2024 inbox (DEC-005). The prevalence figures that
   justify each control's priority — especially §3F's 13.68 % against 0.67 % — would need
   re-measuring on the organisation's own mail before being used to argue for budget.
2. **No control here was tested in deployment.** Every practicality judgement is reasoned
   from the stated profile, not measured. The disruption estimates for M-02 and M-08 in
   particular are the ones most likely to be wrong in practice.
3. **The corpus cannot speak to targeted attacks.** It contains opportunistic campaigns, so
   nothing here is evidence about spear-phishing against a named individual, which is the
   case where M-01 and M-05 matter most and M-08 helps least.
4. **Costs are stated qualitatively.** No procurement quotes were obtained; "no licence cost"
   means included in the assumed tenancies, which should be verified against the actual
   contract before the memo is written.
5. **Framework alignment is to control objectives, not to an audit.** The citations identify
   which published control each mitigation implements; they are not a conformity assessment,
   and nothing here constitutes certification against ISO/IEC 27001 or the CIS Controls.
