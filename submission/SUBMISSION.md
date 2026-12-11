# Submission — IT113 Final Term Project

## AI- and Machine Learning–Based Vulnerability Assessment and Threat Analysis System

**Course:** IT113 Information Assurance and Security 2

**Institution:** Caraga State University · 1st Semester, A.Y. 2025–2026

**Authors:** Mercado · Gonzaga

**Report due:** 2026-12-15, 12:00nn · **Presentation:** 2026-12-16, 08:00AM

---

## The four expected outputs, and where each one is

| # | Expected output | Submitted as | Also readable at |
|---|---|---|---|
| 1 | A documented vulnerability assessment supported by AI analysis | `group_name_IT113_Mercado_Gonzaga_vulnerability_assessment.pdf` — and §3 of the analytical report | `reports/VULNERABILITY_ASSESSMENT.md` in the repository |
| 2 | A working AI/ML model for security threat detection | The runnable project: one-click in Google Colab, or the repository, or the offline archive below | `src/`, `scripts/` and `notebooks/IT113_walkthrough.ipynb` |
| 3 | An analytical report explaining methodology, results and mitigation strategies | `group_name_IT113_Mercado_Gonzaga.pdf` — 19 pages, 4 figures, 15 tables | `reports/FINAL_REPORT.md` in the repository |
| 4 | Final project presentation | `group_name_IT113_Mercado_Gonzaga_presentation.pptx`, and the same deck as `..._presentation.pdf` | 22 slides, with speaker notes on every slide |

Every file above is in this folder. Nothing needs to be downloaded or installed to read items 1, 3 and 4.

## Running the model (output 2)

The model is not a binary we ship; it is code that rebuilds itself from the published corpora,
so that every figure in the report can be reproduced rather than taken on trust.

**One click, nothing to install** — opens in Google Colab, fetches the project and the corpora
itself, and runs end to end in about a minute. Reading it there needs no account; running it
needs a free Google sign-in, because Colab has to attach a machine to run on:

https://colab.research.google.com/github/ajjandreimercado/IT113_FINALPROJECT/blob/main/notebooks/IT113_walkthrough.ipynb

**Or read it without running it.** The notebook is stored with all of its outputs, so it can be
read straight through:

https://github.com/ajjandreimercado/IT113_FINALPROJECT/blob/main/notebooks/IT113_walkthrough.ipynb

**Or run it locally**, from the repository or the offline archive:

```
pip install -r requirements.txt
python -m src.corpus            # download and parse the corpora (~17 MB)
python -m scripts.explore       # corpus statistics and figures
python -m scripts.probe         # attack-pattern prevalence and lift
python -m scripts.train         # train all three model variants
python -m scripts.evaluate      # metrics, thresholds, error analysis
python -m scripts.build_report  # re-render this report PDF
python -m pytest tests/ -q      # the whole suite, figure audits included
python -m scripts.demo          # score real held-out messages
```

**Repository (public, no account needed):**
https://github.com/ajjandreimercado/IT113_FINALPROJECT

**Whole project as a ZIP:**
https://github.com/ajjandreimercado/IT113_FINALPROJECT/archive/refs/heads/main.zip

## Headline results

Held out on 413 messages, 85 of them phishing, with a campaign-aware split:

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Logistic regression (chosen) | 0.9588 | 0.9359 | 0.8588 | 0.8957 |
| Multinomial naive Bayes (baseline) | 0.9007 | 1.0000 | 0.5176 | 0.6822 |
| 12 security features, no vocabulary | 0.8547 | 0.6712 | 0.5765 | 0.6203 |

At the recommended threshold of 0.40: 82 of 85 attacks caught, 3 delivered, 6 legitimate
messages withheld. Across five different splits, F1 is 0.9177 ± 0.0289.

## Declarations

- **AI assistance** was used during this project and is disclosed in full: `reports/AI_USAGE_LOG.md`
  and §9 of the analytical report record what it did on each milestone and how we checked its output.
- **No large language model is used anywhere in the detection path.** Everything that makes a
  decision is scikit-learn with fixed seeds.
- **Data provenance** is committed in `data/PROVENANCE.md`: source URLs, licences, retrieval date
  and SHA-256 digests. The corpora are third-party data and are not redistributed; the code
  re-fetches them. The phishing corpus is Jose Nazario's, used under CC-BY-4.0; the legitimate
  mail is the Apache SpamAssassin public corpus.
- **Ethics:** no live mailbox was scraped, no link in either corpus was opened, and no address in
  them was contacted. The corpora are public research datasets.
- **Reproducibility:** fixed seed 42, and a test suite that rebuilds every number quoted in the
  prose from the stored artifacts and fails if the writing and the data disagree.
