# Dataset Provenance

Retrieval date: **2026-11-20**. Reproduce with `python -m src.corpus` (downloads only what is absent).
Raw and derived files are deliberately not committed; this file is the committed record.

## Sources

| File | URL | License | Class | Bytes | SHA-256 |
|---|---|---|---|---|---|
| `phishing-2024` | https://monkey.org/~jose/phishing/phishing-2024 | CC-BY-4.0 | phishing (1) | 15,457,816 | `60afa40a2757170093a2bde31ec9cda4e54d33992203ce04bfbbc86d2e5e5b99` |
| `20030228_easy_ham_2.tar.bz2` | https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham_2.tar.bz2 | Apache SpamAssassin public corpus | legitimate (0) | 1,077,892 | `b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38` |
| `20030228_hard_ham.tar.bz2` | https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2 | Apache SpamAssassin public corpus | legitimate (0) | 1,029,898 | `ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9` |

**Attribution (required by CC-BY-4.0):** Jose Nazario, *Phishing Corpus*, https://monkey.org/~jose/phishing/.
Per the corpus README: hand-classified from a personal inbox, representative rather than exhaustive,
later mailboxes not anonymized, and stated to contain no malicious executable attachments.

**SpamAssassin ham:** `easy_ham_2` is ordinary legitimate mail; `hard_ham` is legitimate mail that
superficially resembles spam (newsletters, HTML marketing from subscribed senders). `hard_ham` is
included on purpose so false positives in [[Evaluation]] carry a realistic cost.

## Frozen counts (from the run of 2026-11-20)

| label | source_file | rows |
|---|---|---|
| 1 (phishing) | `phishing-2024` | 385 |
| 0 (legitimate) | `20030228_easy_ham_2.tar.bz2` | 1,389 |
| 0 (legitimate) | `20030228_hard_ham.tar.bz2` | 250 |
| **total** | | **2,024** |

Class balance: 385 phishing / 1,639 legitimate = **19.02 % positive**.

Messages parsed but dropped by the loader: `pseudo_message` 1, `empty_body` 0, `duplicate_text` 28
(2,053 parsed → 2,024 retained). `tests/test_corpus.py::test_frozen_corpus_counts_match_provenance`
asserts these counts, so silent drift in the corpus or the parser fails the suite.

## What the loader keeps, and why

Only **Subject + message body** reach `data/processed/corpus.csv`. Every other header is discarded.

Two rules in the body extractor exist because measurement showed the naive version destroyed evidence:

1. **Link targets survive de-tagging.** `href` and `src` values are extracted and appended to the body
   text before tags are stripped. Without this the de-tagger deleted exactly the artifact that makes a
   phishing mail phishing.
2. **A stub `text/plain` part does not win over the HTML part.** In `multipart/alternative` phishing the
   plain part is often a one-token decoy (`"normal"`, `"."`) beside a multi-kilobyte HTML payload. When
   the plain part is under `STUB_PLAIN_RATIO` (0.4) of the de-tagged HTML length, the HTML is used.

Combined effect on the measured phishing class: URL-bearing share 32.8 % → 81.15 % → **86.75 %**, and
the retained phishing row count 378 → 382 → **385**, as near-duplicate decoy bodies became
distinguishable again.

The benign class is from 2003 and the phishing class from 2024, so header fields (`Received` chains,
`MIME-Version`, `X-Spam-*` scanner stamps, `Date`) would let a classifier separate *eras* rather than
*phishing from legitimate mail*. Discarding them removes the strongest form of that shortcut.
The residual confound — writing style and formatting drift between 2003 and 2024 — cannot be removed
by parsing and is disclosed as a limitation in `reports/VULNERABILITY_ASSESSMENT.md`.
