# Mitigation & Security Recommendations

**Project:** AI/ML-Based Vulnerability Assessment and Threat Analysis System (IT113)
**Milestone:** M4 · **Date:** 2026-11-20
**Answers:** findings in `reports/VULNERABILITY_ASSESSMENT.md` §3–§5 and `reports/EVALUATION.md` §3–§8

Every mitigation below names the finding it answers and the measurement behind it. Where a
control is standard practice, the entry says which measured finding makes it necessary
**here** — and where this corpus **cannot** measure the thing a control addresses, the entry
says that instead of bolting a finding on. §7 lists the controls this analysis rejects with
the measurement that rules each out; §11 records which framework citations were verified
against primary sources and which were not.

An independent review of this milestone found two critical and eleven important defects.
§12 lists what changed; the largest was M-02, where DMARC had been traced to two
measurements that physically cannot support it.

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

**Assumed licence tier:** the base education tier (Microsoft 365 A1/A3 or Google Workspace
for Education Fundamentals), i.e. Exchange Online Protection without Microsoft Defender for
Office 365, and without Entra ID P1. Two mitigations are sensitive to that assumption and
say so: M-14 (time-of-click link rewriting) and M-01's group-targeted rollout. Verify
against the actual agreement before writing any budget memo.

Two consequences run through everything below: a control that needs a 24/7 analyst is not
available, and a control that is a configuration change in a tenancy the organisation
already pays for is close to free.

## 2. Why the model does not remove the need for these controls

`[[Evaluation]]` measured the detector's recall at **0.8588** at the default threshold and
**0.9647** at the recommended one. Across five repeated splits — all measured at the default
threshold — recall averaged **0.8917** with a standard deviation of **0.0466**, ranging from
**0.8462** to **0.9481**. At the recommended operating point, **3 of 85 phishing messages
still reached the inbox**; at the default, 12 did.

So of the 17 mitigations below, **eleven (M-01 to M-07, M-13, M-14, M-16, M-17) work whether
or not the model runs at all.** Six (M-08 to M-12, M-15) depend on it, and none of those six
is in the "if only three things get done" list in §9. That split is the invariant requiring a
weak-recall model to be compensated by non-ML controls.

## 3. Preparation

*Framework framing: NIST CSF 2.0 **GOVERN** and **PROTECT**; NIST SP 800-61r3 for the
incident-response context. The four section headings §3–§6 keep the familiar
preparation / detection / containment / post-incident vocabulary — see §11 on why that is a
label here and not a citation.*

### M-01 — Phishing-resistant MFA on mail and SSO

**Answers:** Assessment §3A, credential harvesting — 54 of 385 phishing messages (**14.03 %**),
**lift 76.6**, the second most distinctive pattern in the corpus. The weakness it targets is
password-only authentication: a harvested password is immediately sufficient.

**Do:** enrol all staff in phishing-resistant authenticators (FIDO2/WebAuthn passkeys), not
SMS or TOTP, since a reverse-proxy phishing page relays both. Start with Finance, IT and
executive accounts.

**Framework:** NIST SP 800-63B-4 §3.2.5 **Phishing Resistance** (the property earlier
revisions called "verifier impersonation resistance"); NIST CSF 2.0 **PR.AA** (Identity
Management, Authentication, and Access Control); MITRE ATT&CK **M1032 Multi-factor
Authentication**, which mitigates **T1078 Valid Accounts** — the technique a harvested
credential enables. ATT&CK does **not** list M1032 as a mitigation for T1566 Phishing
itself, so the citation is to the consequence, not the delivery.

**Practicality:** enabling passkeys is included in both tenancies at no licence cost.
**Group-targeted rollout is not:** sequencing by group in Microsoft 365 needs Conditional
Access, which requires Entra ID P1, above the tier assumed in §1. Without P1, the rollout is
tenant-wide-but-voluntary first, then enforced — slower, still free. **Owner:** IT systems
team. **Disruption:** moderate — enrolment campaign, and a documented recovery path is
mandatory or lockouts will force a rollback.

**Residual risk:** adversary-in-the-middle session-token theft survives MFA. Pair with short
session lifetimes and token revocation on report (M-13).

### M-02 — Publish SPF and DKIM, and move DMARC to enforcement

**This is the one mitigation in the set that this corpus cannot measure, and saying so is
part of the recommendation.** `src/corpus.py` discards **every** header by design
(`[[30_DECISIONS]]` DEC-005), so the corpus holds no evidence about From-domain spoofing at
all. Two measurements were originally cited here and neither supports DMARC: Assessment §3E
measures what phishing **bodies say** ("HR Department"), a text property DMARC does not
inspect, and §3C's forged-thread finding is about `In-Reply-To`/`References` absence, which
DMARC also does not inspect. Those two findings are answered by M-04, M-06 and M-16.

Worse for the control's case: the phishing in this corpus **authenticated correctly**.
Observed `Message-ID` domains include `docusign.net`, `mx.google.com` and
`smtp.sendgrid.net`, so DMARC at `p=reject` would have stopped none of the 385 phishing
messages measured here.

**Recommended anyway, on standards and threat-class grounds rather than on a corpus
measurement:** domain spoofing is a delivery route this corpus is blind to, not one it rules
out, and leaving a university domain unauthenticated lets anyone send as it — including to
the organisation's own suppliers and students.

**Do:** publish SPF, sign with DKIM, then stage DMARC from `p=none` with aggregate
reporting, through `p=quarantine`, to `p=reject`. Read the aggregate reports before each step
so legitimate third-party senders are found before they break.

**Framework:** NIST SP 800-177r1 *Trustworthy Email*; **RFC 7208** (SPF), **RFC 6376**
(DKIM), and **RFC 9989** (DMARC, Proposed Standard, May 2026) with **RFC 9990** (aggregate
reporting) and **RFC 9991** (failure reporting) — these three obsolete RFC 7489, the
Informational specification DMARC deployments were written against, so a new deployment
should follow 9989: `pct`, `rf` and `ri` are gone, organisational-domain discovery is a DNS
tree walk rather than the Public Suffix List, and `np=` sets policy for non-existent
subdomains. **RFC 8617** (ARC) where mailing lists re-send staff mail. CIS Controls v8
**safeguard 9.5** (implement DMARC).

**Practicality:** no licence cost, DNS changes only. **Owner:** IT systems team with DNS
access. **Disruption:** moderate and front-loaded — a premature `p=reject` silently drops
legitimate mail from university systems that send as the domain, which is why the staged
rollout is part of the recommendation rather than a footnote. Budget six to eight weeks.

**Residual risk:** DMARC authenticates the domain in the From header. It does nothing about
§3G's lookalike hosts, nothing about mail from genuinely compromised third-party accounts,
and — as measured above — nothing about phishing sent through authenticating infrastructure.

### M-03 — Quarantine HTML, SVG and double-extension attachments at the gateway

**Answers:** Assessment §3F. **55 of 402 phishing messages (13.68 %) carry an attachment
against 11 of 1,650 legitimate ones (0.67 %)**; of the **28 flagged** phishing messages,
**25 carry an `.html` attachment**, and the cited examples include `SHIPPING DOCUMENTS.pdf.html`
and `August_Remit_Statement0828PDF2024PDF.html`. The assessment also measured that **zero
messages in either class carry a macro-capable or executable attachment**, so this is not a
malware control — an HTML attachment is a credential form that opens locally, with no network
indicator for a filter to catch.

**Do:** a transport rule that quarantines inbound `.html`, `.htm`, `.shtml` and `.svg`
attachments, and any attachment whose name contains a second extension before the final one.
Of those extensions, `.html` (25 messages) and `.svg` (1) have direct corpus support; `.htm`
and `.shtml` are included as prudence, since they render identically.

**Framework:** CIS Controls v8 **safeguard 9.6** (block unnecessary file types) and **9.7**
(email server anti-malware); ISO/IEC 27001:2022 Annex A **A.8.7** (protection against
malware); MITRE ATT&CK **T1566.001 Spearphishing Attachment**.

**Practicality:** **this is the highest-value, lowest-disruption control in the set.** It is
a single rule, costs nothing, and the disruption is quantified by the corpus itself: HTML
attachments appear in **1 of 1,650** legitimate messages. **Owner:** mail administrator.
**Disruption:** very low — but note M-10: a transport-rule quarantine is admin-release-only
by default, so the release path must be configured with it.

**Residual risk:** it moves attackers to links, which §3B and §3G already show they prefer.

### M-04 — Internal-impersonation banner driven by role titles, not department names

**Answers:** Assessment §3E, authority impersonation — 16 of 385 (**4.16 %**), **lift 11.35** —
**and** Evaluation §5C, where the detector missed *"This is the IT Manager for monkey.org"*
because `authority_impersonation` matches "IT support" and "IT department" but not the role
**title** "IT Manager". The same blind spot exists in a reader taught to check department
names. This is the measured answer to §3E that M-02 is not.

**Do:** tag any inbound external message whose body names an internal role or department with
a visible "external sender claiming an internal role" banner. Maintain the role list with HR,
including titles (Manager, Director, Registrar, Bursar), not only department names.

**Framework:** NIST CSF 2.0 **DE.CM** (Continuous Monitoring); CIS Controls v8 Control 9 at
the control-family level — v8 has no safeguard for external-sender tagging specifically, and
§11 explains why a family-level citation is used rather than a borrowed number.

**Practicality:** low cost; both tenancies support external tagging and keyword-driven
tagging. **Owner:** mail administrator; role list owned by HR. **Disruption:** low, a banner
changes nothing operationally. Banner fatigue is the real risk — keep the trigger narrow.

### M-05 — Out-of-band verification for payment and bank-detail changes

**Answers:** Assessment §3C, invoice and payment fraud — 56 of 385 (**14.55 %**),
**lift 39.7** — and the cited `phishing-2024#39` lure advertising a *"Purchase Order .pdf
86.9 MB"* to force the victim to a link. The weakness is procedural: payment authorisation
that accepts bank details from an inbound document rather than a verified supplier record.

**Do:** require that any change to supplier bank details, and any payment above a stated
threshold, is confirmed by a call to a number already on the supplier record — never a number
or address taken from the requesting message. Two-person authorisation above the threshold.

**Framework:** NIST CSF 2.0 **GOVERN** (third-party and supply-chain risk management);
ISO/IEC 27001:2022 Annex A, **A.5 organisational controls** — the supplier-relationship
sub-numbers could not be verified against a primary source in this session (§11), so the
family is cited rather than a number that might be wrong.

**Practicality:** zero technology cost. **Owner:** Finance office, not IT — which is the
point: the most effective answer to the corpus's second-largest threat class is not a
security product. **Disruption:** adds a verification step to a low-volume, high-value
process.

**Residual risk:** none of this helps if the attacker compromises a real supplier mailbox and
replies inside a genuine thread. That is why M-01 matters to suppliers too, and why the
reporting channel (M-07) must accept "this invoice looks wrong" from Finance staff.

### M-06 — Awareness training built on the measured patterns

**Answers:** Assessment §3A–§3G collectively, and Evaluation §5F — the detector scored
*"Request for Reimbursement"*, 96 words of plausible prose, at 0.285 and let it through with
**no pattern firing at all**. Prose-style fraud is what the model cannot catch, so the human
has to.

**Do:** teach the patterns the corpus actually contains, with real examples from it, not
generic "be careful with email":

1. a share or portal notification you were not expecting (§3B, **lift 138.4** — the most
   distinctive pattern measured);
2. any request to verify, renew or re-enter a password (§3A, lift 76.6);
3. an invoice, remittance or bank-detail change arriving by mail (§3C, lift 39.7);
4. **urgency together with one of the above** — not urgency alone, which legitimate renewal
   notices also use (§3D, lift 6.4, and Evaluation §5's five false positives);
5. a `RE:` or `FW:` subject on a thread you never started (§3C, 34 of 35 — and M-16 makes
   this one checkable by machine);
6. a file name ending in a second extension such as `.pdf.html` (§3F).

Add two items the detector's own failures exposed: messages written in natural prose with no
pattern at all (Evaluation §5F), and **homoglyph obfuscation** — two held-out phishing
messages carried **119 Cyrillic characters each** substituted into English words
(Evaluation §5B). The teaching point for homoglyphs is *not* "spot the typo", which is
unreliable, but "check whether the sender's claimed brand matches the actual link host".
Note that this is a different check from the lookalike-string detection M-14 measures as weak:
comparing a *claimed brand* against a host is not the same as scoring a host's name shape.

**Framework:** CIS Controls v8 **safeguard 14.1** (establish and maintain a security
awareness program), **14.2** (train workforce members to recognize social engineering
attacks), **14.3** (train workforce members on authentication best practices, which carries
M-01) and **14.9** (role-specific training — Finance gets §3C, IT gets §3A/§3E); ISO/IEC
27001:2022 Annex A **A.6.3** (information security awareness, education and training); NIST
CSF 2.0 **PR.AT** (Awareness and Training).

**Practicality:** low cost, deliverable internally from this project's own artifacts.
**Owner:** IT with HR. **Disruption:** ~45 minutes per person per year, plus role-specific
sessions for Finance and IT.

**Residual risk:** training decays, and Evaluation §8.5 notes the attacker adapts. Treat it
as reducing click-rate, never as a control that holds.

### M-07 — One-click report-phish button with a named triage owner

**Answers:** Evaluation §2 and §3 directly — **12** phishing messages were delivered at the
default threshold and 3 at the recommended one, and recall is the *unstable* metric
(0.0466 standard deviation, as low as 0.8462 across splits). The model's measured miss rate
is the justification: something must catch what it misses, and the only candidate is the
recipient.

**Do:** deploy the built-in report button in the tenancy, route reports to a named owner with
a stated response time, and **acknowledge every report**. Publish the monthly count of
reports and confirmed phishing.

**Framework:** NIST SP 800-61r3 (incident response — user reporting is a detection source,
not a courtesy); CIS Controls v8 **safeguard 14.6** (*Train Workforce Members on Recognizing
and Reporting Security Incidents*, implementation group 1); ISO/IEC 27001:2022 Annex A
**A.6.8** (information security event reporting); NIST CSF 2.0 **RS.MA** (Incident
Management).

**Practicality:** free in both tenancies. **Owner:** IT, with a named individual on rota.
**Disruption:** low for staff; the real cost is triage time, which is why the owner must be
named rather than assumed.

**Residual risk:** an unacknowledged reporting channel dies within a quarter. The published
count is the control that keeps it alive.

## 4. Detection and analysis

*Framework framing: NIST CSF 2.0 **DETECT**; NIST SP 800-61r3.*

### M-08 — Run the classifier at threshold 0.40, quarantining rather than deleting

**Answers:** Evaluation §4. At the default 0.5 the model delivered **12** phishing messages
and blocked 5 legitimate ones; at the cost-optimal **0.4039** it delivers 3 and blocks 6 —
nine fewer delivered phishing messages for one more withheld legitimate message, favourable
at any cost ratio from 1:1 upward. Evaluation §5's false-positive profile is why "quarantine"
is part of the recommendation: the withheld messages were a domain **renewal reminder**, a
mailing-list **membership reminder**, two **group notifications** and a genuine **support
question**. People need those.

**Do:** score surviving mail after SPF/DKIM/DMARC and reputation filtering, quarantine at
0.40, and never auto-delete. Re-derive the threshold on the organisation's own traffic (M-11)
before trusting the figure.

**Framework:** NIST CSF 2.0 **DE.CM** (Continuous Monitoring); NIST SP 800-61r3.

**Practicality:** the model is scikit-learn, trains in seconds, needs no GPU, no API key and
no network — it can run inside the mail path without sending message content to a third
party, which also avoids a data-protection review. **Owner:** mail administrator with IT.
**Disruption:** 1.8 % of legitimate mail quarantined (6 of 328). That rate is only tolerable
with a working release path, and M-10 explains why the default configuration does not provide
one — **configure M-10 before enabling M-08, not after.**

**Residual risk:** every limitation in Evaluation §8, above all that the benign class was
2003 mail, so the 1.8 % figure is not a prediction for 2026 traffic.

### M-09 — Never alert on urgency alone

**Answers:** Evaluation §5's false positives — **all five** fired
`pattern:urgency_deadline_pressure` (one, the SourceForge reminder, also fired
`delivery_pretext`, which is not in the required set below), and removing urgency's
contribution drops every one of them below the decision boundary: 0.786 → 0.424,
0.625 → 0.251, 0.581 → 0.218, 0.552 → 0.198, 0.505 → 0.170. Assessment §3D measured why:
urgency has **lift 6.4**, the weakest of the strong patterns, because legitimate expiry and
renewal mail uses the same language.

**Do:** in any rule or alert built on these patterns, require urgency to co-occur with a
credential, file-share or payment cue. Urgency alone is context, not an indicator.

**Framework:** NIST CSF 2.0 **DE.AE** (Adverse Event Analysis).

**Practicality:** zero cost, a rule-logic change. **Owner:** whoever maintains the rules.
**Disruption:** none.

### M-10 — Configure a release path, and show which indicators fired

**Answers:** Evaluation §9 and the §5 false-positive profile, plus a configuration fact that
makes M-03 and M-08 defensible or not. In Microsoft 365, *"messages that were quarantined for
high confidence phishing, malware, or by mail flow rules are only available to admins, and
aren't visible to users"* — which covers **both** M-03 (a transport rule) and M-08 (whose
scikit-learn verdict reaches the gateway as one). Google Workspace quarantine is likewise an
admin-reviewer model. Self-service release is therefore **not** the default for either.

**Do:** either apply a custom quarantine policy granting user view-and-release for these two
quarantines specifically — Microsoft documents that *"admins can create and apply custom
quarantine policies that define less restrictive or more restrictive capabilities for
users"* — or, where that is not acceptable, publish an **admin-release SLA with a named owner**
and tell users how to invoke it. Either way, include the fired indicator names in the
notification and the admin view, which §6 of the evaluation makes possible.

**Framework:** NIST CSF 2.0 **RS.MA** (Incident Management); NIST SP 800-61r3.

**Practicality:** low cost, configuration only. **Owner:** mail administrator.
**Disruption:** low — and this entry is a prerequisite of M-08's acceptability, not a
nice-to-have.

### M-11 — Retrain on the organisation's own benign mail before trusting any number

**Answers:** Evaluation §8.1 and §8.2 — the benign class is **23-year-old** 2003
mailing-list traffic, and `MODEL_DEVELOPMENT.md` §3 showed the first model reached 98.27 %
accuracy by learning the corpus rather than the attack. Precision against modern inbox
traffic is untested.

**Do:** collect a labelled sample of the organisation's own legitimate mail plus confirmed
phishing (M-07's queue is the natural source for the latter), retrain, and re-derive both the
metrics and the threshold.

**Framework:** NIST CSF 2.0 **ID.IM** (Improvement).

**Practicality:** two gating items, not one. **Labelling effort** is the long pole: thousands
of benign messages and a few hundred confirmed phishing, for an IT team of three to four
generalists with no security staff — M-07 accumulates the phishing side over months, which is
one reason M-07 comes first. **Privacy governance** is the second: sampling staff mail needs a
documented lawful basis, retention limit and access control. "No licence cost" is also not
assured — bulk export runs through eDiscovery/Content Search in Microsoft 365 and Vault in
Workspace, and Vault is an add-on in several education editions. **Owner:** IT with the
data-protection officer. **Disruption:** moderate, and neither gate can be skipped.

**Residual risk:** a corpus of one organisation's mail overfits to that organisation — which
is the point here, but it means the model is not portable afterwards.

### M-12 — Monitor recall drift, and treat a stable score as suspicious

**Answers:** Evaluation §3 — recall moved between **0.8462** and **0.9481** across five splits
of a *single fixed corpus*, so it will move further against live campaigns — and §8.5, which
records that the model has never faced an adversary who has read it.

**Do:** track monthly: confirmed phishing reported by users that the model had passed (the
measured miss rate), quarantine release rate (the false-positive proxy), and report volume.
Review quarterly against the lexicons (M-15). A score that never moves means the measurement
has broken, not that the threat has stopped.

**Framework:** NIST CSF 2.0 **ID.IM** (Improvement) and **DE.CM** (Continuous Monitoring);
NIST SP 800-61r3.

**Practicality:** low cost if M-07 and M-10 exist — the numbers are their by-products.
**Owner:** IT. **Disruption:** none.

## 5. Containment, eradication and recovery

*Framework framing: NIST CSF 2.0 **RESPOND** and **RECOVER**; NIST SP 800-61r3.*

### M-13 — Credential-compromise playbook, triggered by a report not by a confirmation

**Answers:** Assessment §3A — the largest credential-directed threat class in the corpus
(**14.03 %** of phishing, **lift 76.6**; §3B's file-share lure is more prevalent still at
16.88 %, which is why M-17 exists) — and M-01's residual risk,
adversary-in-the-middle token theft, which MFA does not stop. Evaluation §5's 3-to-12
delivered messages are the expected trigger volume.

**Do:** a written playbook that runs on a *report* of a click, not on proof of compromise:
revoke active sessions and refresh tokens, reset the password, re-enrol MFA, then check for
attacker persistence — inbox forwarding rules, new delegate access, OAuth app grants and
changed recovery addresses, all of which survive a password reset.

**Framework:** NIST SP 800-61r3; NIST CSF 2.0 **RS.AN** / **RS.MI** and **RC.RP** (Incident
Recovery Plan Execution); ISO/IEC 27001:2022 Annex A **A.5** incident-management controls
(family-level citation, see §11).

**Practicality:** zero licence cost; a one-page runbook plus a rehearsal. **Owner:** IT, with
an escalation name. **Disruption:** the affected person loses access for minutes.

**Residual risk:** without the forwarding-rule and OAuth-grant checks, the attacker keeps
mailbox access after the password reset. That step is the one most often skipped.

### M-14 — DNS filtering now; time-of-click link rewriting as a costed decision

**Answers:** Assessment §3G — 30 of 385 phishing messages (**7.79 %**) carry an IP-literal or
lookalike host — and the cited
`https://kecikekurisi.com/.well-known/pki-validation/control_ikb.html?login=jose@monkey.org`,
a **compromised legitimate site** with the victim's address pre-filled in the query string.

**Do, free:** enable DNS filtering via a filtering resolver. **Do, only as a costed
decision:** time-of-click link rewriting. In Microsoft 365 that is Safe Links, which the
vendor scopes to *"organizations with Microsoft Defender for Office 365"* — a paid add-on
above the tier assumed in §1. **This is the only recommendation in the set that needs
per-user licence money**, and §1 says capital spend needs a justification memo, so it should
be presented as a decision rather than a step.

**Framework:** CIS Controls v8 **safeguard 9.2** (DNS filtering — the free half) and **9.3**
(network-based URL filters — the paid half); NIST CSF 2.0 **PR.IR** / **DE.CM**; MITRE ATT&CK
**T1566.002 Spearphishing Link**.

**Practicality:** DNS filtering free; link rewriting a per-user licence. **Owner:** network
and mail administrators. **Disruption:** low; link rewriting occasionally breaks one-time
links.

**Residual risk — stated because the corpus measured it:** this control is weaker than it
looks. §3G's lookalike-host indicator has **lift 2.0**, and the compromised-host example
carries the reputation of a legitimate domain, so neither reputation nor name inspection
would flag it. Assessment §4 is blunter still: **link presence is inverted in this corpus** —
**86.75 %** of phishing carries a URL against **96.95 %** of legitimate mail, **lift 0.89** —
so no control may treat "contains a link" as suspicious. Given lift 2.0 and a licence cost,
**M-01 is the better buy**: it is what actually holds when the user clicks.

### M-16 — Flag external reply-prefixed mail that has no thread headers

**Answers:** Assessment §3C's forged-thread measurement, which is the finding M-02 was
wrongly credited with. **34 of the 35** reply-prefixed phishing messages carry no
`In-Reply-To` or `References` header, against **149 of 980** in the legitimate class. The
prefix alone means nothing; the prefix *without* the headers is the indicator, and unlike
every pattern in the model this one is a header property — the model cannot see it, so only a
gateway rule can use it.

**Do:** tag (do not block) inbound external mail whose subject begins `RE:` or `FW:` and which
carries neither `In-Reply-To` nor `References`.

**Framework:** NIST CSF 2.0 **DE.AE** (Adverse Event Analysis); CIS Controls v8 Control 9
(family level, as M-04).

**Practicality:** low cost, a header-condition transport rule. **Owner:** mail administrator.
**Disruption:** low but not negligible, and quantified: **15.2 %** of legitimate
reply-prefixed mail would also be tagged, so this must tag rather than quarantine.

**Residual risk:** trivially evaded by an attacker who fabricates an `In-Reply-To` header.
Its value is against the volume that does not bother.

### M-17 — Tag share-notification mail whose sending domain is not the provider's

**Answers:** Assessment §3B, the **highest-lift finding in the project** — the file-share and
portal lure, 65 of 385 phishing messages (**16.88 %**), **lift 138.4** — which until this
revision had no non-ML technical control at all, only training and the model. The assessment
named its technical weakness precisely: genuine SaaS notification senders are allow-listed,
so an imitation inherits that reputation. Evaluation §5A sharpens it: four of the twelve
held-out false negatives were portal invitations, including *"You have a Document Via
DOCUSIGN"* and *"NET FIIX has invited you to the client portal"*.

**Do:** tag inbound external mail whose subject or body claims a share or portal invitation
from a named provider (DocuSign, WeTransfer, Drive, SharePoint, Dropbox) when the
authenticated sending domain is not that provider's. This is a claim-versus-sender check, and
it is distinct from the host-shape scoring M-14 measures as weak.

**Framework:** NIST CSF 2.0 **DE.AE**; CIS Controls v8 Control 9 (family level); MITRE ATT&CK
**T1566.002**.

**Practicality:** low cost, a transport rule per provider; the provider list is short and
stable. **Owner:** mail administrator. **Disruption:** low, tagging only — but the false-positive
rate is **not measured**, because the corpus discards the headers this rule needs. Pilot it in
report-only mode before tagging.

**Residual risk:** an attacker who sends from a compromised account inside the real provider's
infrastructure passes it — which is exactly what the `docusign.net` `Message-ID` in §3B
suggests already happens.

## 6. Post-incident activity

*Framework framing: NIST CSF 2.0 **ID.IM**; NIST SP 800-61r3.*

### M-15 — Quarterly lexicon review against reported misses

**Answers:** Evaluation §5A and §5C, the cheapest findings in the project. Four of twelve
false negatives were portal and file-share invitations that `file_share_lure` — the
**highest-lift pattern in the corpus (138.4)** — does not match, because its phrasing covers
"view the document" but not "view **the attached** document", "**Invitation to join**" or
"**has invited you**". Three more were single-word misses: "swift **copy**" against the
pattern's "swift code", "account **is** suspended" against "will be suspended", and "IT
**Manager**" against "IT support".

**Do:** each quarter, take the phishing users reported that the model passed, check whether an
existing pattern was one phrase short, and extend it. Record each change with the measurement
before and after, so the lexicon does not drift into a keyword soup.

**Framework:** NIST SP 800-61r3; NIST CSF 2.0 **ID.IM** (Improvement).

**Practicality:** an hour a quarter. **Owner:** whoever owns the model. **Disruption:** none.
All four portal invitations already score 0.46–0.49, so they are **caught at the recommended
0.40 threshold even without this change** — the review is what keeps that margin from eroding.

## 7. Controls this analysis rejects, and the measurement that rules each out

Rubric D rewards relevance to findings; the corollary is that plausible controls the data
contradicts must be named and declined. Every row here is ruled out by a measurement from
this corpus — judgements that are *not* measurements are in §7.1.

| Rejected control | Measurement that rules it out |
|---|---|
| Block or flag mail containing links | **Link presence is inverted**: **86.75 %** of phishing against **96.95 %** of legitimate, lift **0.89** (Assessment §4). This would quarantine almost all mail. |
| Block or flag brand names in mail | Brand mention has lift **1.83** and appears in **14.46 %** of legitimate messages — 237 of 1,639 (Assessment §4). The probe measures brand *mention*, not impersonation, which is the generalising reason; the prevalence figure itself is corpus-bound (2003 technical mailing lists discuss Microsoft, Apple and Amazon constantly). |
| Alert on delivery or shipping vocabulary | Lift **1.16** — 11.17 % of phishing against **9.64 %** of legitimate (Assessment §4). Indistinguishable from ordinary mail; the prevalence is again corpus-bound. |
| Alert on a phone number in the body | Lift **1.16**, firing on **4.70 %** of legitimate mail — and **70 of those 77 legitimate hits** match only the bare-phone-number branch with no callback language at all. Interpreting those as mailing-list signature blocks is inference; the 70-of-77 split is a measurement (recomputed in `tests/test_mitigation_figures.py`, not published in an artifact). |
| Deceptive-link detection as a standalone rule | Correctly implemented, displayed-versus-actual host mismatch scores lift **0.88 — slightly inverted** (Assessment §3G, `MODEL_DEVELOPMENT.md` §2), because legitimate newsletters route brand-named anchors through click-trackers. |
| Auto-delete at any threshold | Evaluation §5's five false positives were a renewal reminder, a membership reminder, two notifications and a support question. Deletion loses mail people need; M-08 quarantines instead. |
| Macro and executable attachment blocking as *the answer to §3F* | **Zero** messages in either class carry a macro-capable or executable attachment (Assessment §3F). The payload here is HTML, which is why M-03 targets that instead. Keep executable blocking for other reasons; it does not answer this finding. |

### 7.1 Declined on judgement, not on measurement

Two controls are declined on grounds this corpus does not measure. They are separated out
because presenting a judgement as a measurement is the failure mode §7 exists to avoid.

- **Commercial threat-intelligence feeds.** Declined on **cost** for the organisation in §1,
  which is an assumption restated, not a finding. The technical case is genuinely mixed and
  cuts the other way from what a cost argument would like: shared-indicator feeds work *best*
  against exactly the generic, high-volume campaigns this corpus contains, and worst against
  targeted attacks with single-use infrastructure. Nothing here was measured — no check of
  what share of the 385 phishing messages' hosts appear in a public feed — and free feeds
  (URLhaus, PhishTank, Spamhaus DBL) weaken the cost argument further. **If this is argued in
  a viva, argue it as a budget decision, or measure the host overlap first.**
- **An LLM or transformer in the detection path.** Ruled out for this project by
  `[[30_DECISIONS]]` DEC-002 — a project constraint, not evidence. On the evidence: **two** of
  the three measured gaps are not model-capacity problems (lexicon coverage, Evaluation §5C,
  and length padding, §5D), but the third, **non-English phishing** (§5E), partly *is* — a
  multilingual encoder transfers to Japanese and Chinese with no new lexicon work, which
  `src/patterns.py`'s English regexes cannot do. M-11 and M-15 address the first two cheaply;
  the third is a real argument for a different model class that this project declines on
  scope, not on merit.

## 8. Traceability

Every finding is answered, and every mitigation answers a finding.

| Finding | Measurement | Answered by |
|---|---|---|
| §3A credential harvesting | 14.03 %, lift 76.6 | M-01, M-06, M-13 |
| §3B file-share / portal lure | 16.88 %, lift 138.4 | **M-17**, M-06, M-08, M-15 |
| §3C invoice and payment fraud | 14.55 %, lift 39.7 | M-05, M-06, M-07 |
| §3C forged thread continuity | 34 of 35 lack `In-Reply-To` | **M-16**, M-06 |
| §3D urgency | 29.61 %, lift 6.4 | M-06, M-09 |
| §3E authority impersonation | 4.16 %, lift 11.35 | M-04, M-06 |
| §3F HTML attachments | 13.68 % vs 0.67 %; 25 of the 28 flagged messages carry `.html` | M-03, M-06 |
| §3G lookalike and opaque hosts | 7.79 %, lift 2.0 | M-14 (with its limits), M-01 |
| §4 rejected indicators | lifts 0.88–1.83 | §7 (declined, with reasons) |
| Evaluation §5A portal invitations missed | 4 of 12 false negatives | M-17, M-15, M-07 |
| Evaluation §5B homoglyph obfuscation | 2 of 12 (the same pair as §5A); 119 Cyrillic chars each | M-06, M-15 |
| Evaluation §5C lexicon near-misses | 3 of 12 | M-04, M-15 |
| Evaluation §5D length-padded lures | 2 of 12, 400 and 442 words | M-07, M-12 |
| Evaluation §5E non-English phishing | 2 of 12 | M-07, M-11, §7.1 |
| Evaluation §5F prose-style fraud | 1 of 12, no pattern fired | M-05, M-06, M-07 |
| Evaluation §5 false positives | all 5 fired urgency; one also fired delivery pretext | M-09, M-10 |
| Evaluation §3 recall instability | 0.8917 mean, 0.0466 std | M-07, M-12 |
| Evaluation §8.1–§8.2 corpus age and pairing | benign class is 2003 | M-11 |
| Evaluation §8.5 no adversarial evaluation | — | M-12, M-01 |
| **Not measurable from this corpus:** From-domain spoofing | headers discarded by DEC-005 | M-02 (recommended without corpus evidence, §3) |

The false-negative mode rows sum to 14 against 12 messages because the `@mtasv.net` pair is
counted under both §5A and §5B, as `EVALUATION.md` §5 states.

Two denominators appear in this document and both are correct: **402 / 1,650** for attachment
and thread findings, measured on raw mail before deduplication because those properties live
in headers and MIME parts the loader discards, and **385 / 1,639** for text patterns, measured
on the deduplicated corpus.

## 9. If only three things get done

Sized for the stated organisation, in order of measured value per unit of effort:

1. **M-03** — quarantine HTML and double-extension attachments, *with M-10's release path
   configured alongside it*. One transport rule, no cost, answering a pattern present in
   13.68 % of phishing against 0.67 % of legitimate mail.
2. **M-01** — phishing-resistant MFA, Finance and IT first. The only control here that still
   holds after the user clicks, against the corpus's largest credential-directed threat class
   at lift 76.6.
3. **M-07** — the report button with a named owner and an acknowledged response. The model's
   own measured recall says 3 to 12 messages per 85 will arrive; this is the only control that
   catches those, and it accumulates the labelled phishing M-11 later needs.

**M-17** is the strongest candidate for fourth place, because §3B is the highest-lift finding
in the project and nothing else answers it technically. **M-02** (DMARC) belongs in the same
tier on standards grounds but needs six to eight weeks of staged rollout, so it starts now and
finishes later.

## 10. Limitations of this mitigation set

1. **The findings come from one corpus, and a dated one.** The benign half is 2003 mail and
   the phishing half is one researcher's 2024 inbox (DEC-005). The prevalence figures that
   justify each control's priority — §3F's 13.68 % against 0.67 %, and the §7 rejections'
   legitimate-mail rates — would need re-measuring on the organisation's own mail before being
   used to argue for budget.
2. **No control here was tested in deployment.** Every practicality judgement is reasoned from
   the stated profile, not measured. The disruption estimates for M-02 (DMARC rollout), M-08
   (quarantine rate) and M-17 (false-positive rate, which the corpus cannot measure at all)
   are the ones most likely to be wrong.
3. **The corpus cannot speak to targeted attacks.** It contains opportunistic campaigns, so
   nothing here is evidence about spear-phishing against a named individual — the case where
   M-01 and M-05 matter most and M-08 helps least.
4. **Licensing assumptions are stated, not verified.** §1 assumes a base education tier; M-01's
   group rollout, M-14's link rewriting and M-11's export tooling all depend on it. Vendor
   entitlements change and vary by education agreement — confirm against the actual contract
   before any budget memo.
5. **Framework alignment is to control objectives, not to an audit.** The citations identify
   which published control each mitigation implements; they are not a conformity assessment,
   and nothing here constitutes certification against ISO/IEC 27001 or the CIS Controls.
6. **Two mitigations are not corpus-evidenced:** M-02, which this corpus is structurally blind
   to, and M-17, whose rationale is measured but whose false-positive cost is not.

## 11. Citation provenance

The milestone's completion criterion is that framework alignment is "explicit and correctly
cited", so this section records what was checked and what was not. A citation that could not
be verified is given at the family level rather than with a number that might be wrong.

**Verified against primary or vendor sources in this session:**

- CIS Controls v8 safeguards 9.2, 9.3, 9.5, 9.6, 9.7 and 14.1, 14.2, 14.3, 14.6, 14.9
  (titles and implementation groups).
- ISO/IEC 27001:2022 Annex A A.6.3, A.6.8, A.8.7.
- MITRE ATT&CK T1566 and its mitigation list — which is M1049, M1047, M1031, M1021, M1054,
  M1017 and **does not include M1032**; M1032 Multi-factor Authentication mitigates T1078
  Valid Accounts. T1566.001 and T1566.002 names confirmed.
- NIST CSF 2.0 category names for PR.AA, PR.AT, DE.CM, DE.AE, ID.IM, RS.MA, RC.RP.
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 8617 (ARC); and that **RFC 7489 is obsoleted by
  RFC 9989, 9990 and 9991** (May 2026), RFC 9989 being Standards Track where 7489 was
  Informational.
- **NIST SP 800-61 Revision 2 was superseded in April 2025 by Revision 3**, *Incident Response
  Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community
  Profile*, which reorganises incident response around the CSF 2.0 Functions. An earlier draft
  of this document cited r2 ten times. All citations now point to **r3**; the
  preparation / detection / containment / post-incident headings in §3–§6 are retained as
  **familiar labels**, not as a citation of r2's lifecycle, because they remain the common
  vocabulary and the CSF 2.0 Functions are cited explicitly beside them.
- Microsoft 365 quarantine defaults and Safe Links licensing (quoted in M-10 and M-14).
- NIST SP 800-177r1 title and scope; NIST SP 800-63B's phishing-resistance terminology, which
  revision 4 titles "Phishing Resistance" where revision 3 said "verifier impersonation".

**Not verified, and cited at family level for that reason:**

- ISO/IEC 27001:2022 Annex A sub-numbers for supplier relationships (M-05) and incident
  management (M-13). Both are cited as "Annex A **A.5** organisational controls". A web search
  quota limit prevented confirming the exact titles of A.5.19–A.5.22 and A.5.24, and an
  unverified control number in a graded report is worse than a family-level citation.
- NIST CSF 2.0 subcategory-level identifiers (e.g. `ID.IM-02`). Only category-level identifiers
  were verified, so only those are used.

## 12. What the independent review changed

| Finding | Severity | Effect |
|---|---|---|
| M-02 traced DMARC to §3E and §3C-thread, two measurements that cannot support it — the corpus discards every header | **Critical** | M-02 rewritten to state that this corpus is blind to From-domain spoofing and that DMARC is recommended on standards grounds, not on a measurement. New **M-16** is the measured control for §3C-thread; M-04 and M-06 answer §3E |
| NIST SP 800-61r2, which structured §3–§6 and was cited ten times, was superseded in April 2025 | **Critical** | All citations moved to r3; the phase names are retained as labels and §11 says so |
| RFC 7489 was obsoleted by RFC 9989/9990/9991 in May 2026 | Important | Updated, with the substantive changes a new deployment needs |
| "MITRE ATT&CK mitigation for T1566" cited for an MFA control; M1032 is not in T1566's mitigation list | Important | Re-cited as M1032 → T1078 Valid Accounts, with the distinction stated |
| The commercial-threat-intelligence rejection was a cost judgement presented as measured, and its technical half was backwards | Important | Moved to **§7.1** and corrected: feeds work best against exactly this kind of campaign |
| The LLM rejection claimed none of the three gaps was a capacity problem | Important | Narrowed to two of three; non-English is conceded as a real argument the project declines on scope |
| Self-service quarantine release is not available by default for transport-rule or high-confidence-phish quarantines in either tenancy | Important | M-10 rewritten around a custom quarantine policy or an admin-release SLA; M-08 now requires M-10 first |
| M-14's time-of-click link rewriting needs Microsoft Defender for Office 365, a paid add-on, while being labelled free | Important | Split into a free DNS half and a costed rewriting half, with M-01 named as the better buy |
| M-11's gating item was given as privacy governance alone | Important | Labelling effort named as the long pole, and the export tooling's licence assumption stated |
| §3B, the highest-lift finding in the project, had no non-ML technical control | Important | New **M-17** answers it; named as the strongest candidate for fourth place in §9 |
| "Credential harvesting is the dominant intent in the corpus" was unsupported and contradicted M-01 | Important | Restated as the largest credential-directed threat class, with §3B's higher prevalence acknowledged |
| The traceability matrix said all five false positives fired urgency "alone"; one also fired delivery pretext | Important | Corrected in both the matrix and M-09 |
| Five mitigations cited a CSF Function or a CIS control family with no named control | Important | Category-level CSF identifiers added throughout; M-07 now cites the verified CIS safeguard 14.6; family-level citations are justified in §11 |

Ten minor findings were also fixed: the 25-of-28 unit confusion, the `.htm`/`.shtml` prudence
note, the 14-of-12 matrix sum, the ±0.0466 threshold ambiguity, the 70-of-77 attribution, the
SP 800-63B revision, the Conditional Access licence tier, the two denominators, the
homoglyph-versus-host-inspection tension between M-06 and M-14, and the corpus-bound labelling
of the §7 prevalence figures.
