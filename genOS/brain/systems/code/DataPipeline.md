# DataPipeline

## Purpose
Own the path from a raw public phishing corpus to a clean, labeled, reproducibly split dataset that every other code system consumes.

## Status
`active` — acquisition, parsing and labeling are implemented and under test (M1). The fixed-seed stratified,
**campaign-aware** split exists as `corpus.split()` and is the only split any consumer may use
(`[[30_DECISIONS]]` DEC-008).

## Responsibilities
- Dataset acquisition, provenance recording (source URL, license, retrieval date), and local storage layout
- Cleaning and normalization: encoding, header/body separation, deduplication, null and malformed-row handling
- Label normalization to a single binary convention
- Fixed-seed train/test split, produced **once** and reused by all downstream systems

## Dependencies
- none (root of the code pipeline)

## Runtime References
- `src/corpus.py` — `fetch()` (download + SHA-256), `load_report()` (parse → frame + drop counts),
  `load()`, `campaign_groups()` (cosine 0.9 clustering), `split()` (stratified + campaign-aware,
  `TEST_SIZE=0.2`, `SEED=42`)
- `tests/test_corpus.py` — loader contract, 16 tests, no network
- `data/PROVENANCE.md` — sources, licenses, digests, frozen counts
- `data/raw/`, `data/processed/corpus.csv` — gitignored artifacts

## Invariants
- The split happens **before** any fitting, vectorizing, or statistic that touches the target. No transformer is fit on test data.
- Exact-text deduplication is not enough on its own: campaign resends differ only in a tracking
  URL or reference number, so the split groups near-duplicates and draws whole groups.
- Random seeds are fixed and recorded; two runs on the same input produce the same split.
- Dataset provenance is recorded in the repo, never only in chat or in someone's memory.
- Raw downloaded data is never edited in place — cleaning writes a derived artifact.

## Notes
- Public phishing corpora carry real historical addresses and URLs. Treat them as toxic data: never render links live, never contact any address found in the corpus.
- Class imbalance is expected and must be measured, not assumed. Measured: 18.92 % positive.
- Only Subject + body reach the frame. Headers are discarded because the two classes come from
  different years, and `Received`/`MIME-Version`/`X-Spam-*` would let a model separate eras instead of
  phishing (see `[[30_DECISIONS]]` DEC-005).
- HTML `href`/`src` targets are extracted before tags are stripped. Dropping them once hid the
  corpus's most security-relevant artifact and understated the phishing URL share by 48 points.

## Future Changes
- Anything that needs the HTML structure must be extracted during parsing, where it still exists.
  `link_text_mismatch` is the precedent: the anchor text and its href are only paired before
  flattening. Attachment metadata would need the same treatment.
