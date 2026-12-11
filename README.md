# AI- and Machine Learning-Based Vulnerability Assessment and Threat Analysis System

**IT113 — Information Assurance and Security 2 · Final Term Project**
Mercado · Gonzaga — Caraga State University, 1st Semester A.Y. 2025–2026

A phishing-detection study on 2,024 real email messages: what threats the corpus actually
contains, whether an interpretable model can detect them, and what an organisation should do
about the ones it misses.

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/ajjandreimercado/IT113_FINALPROJECT/blob/main/notebooks/IT113_walkthrough.ipynb)

Runs end to end in the browser — no account needed to read it, no install to run it.

---

## Results at a glance

| | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| **Logistic regression** (chosen) | **0.9588** | 0.9359 | 0.8588 | **0.8957** |
| Multinomial naive Bayes (baseline) | 0.9007 | 1.0000 | 0.5176 | 0.6822 |
| 12 security features, no vocabulary | 0.8547 | 0.6712 | 0.5765 | 0.6203 |

Held out on 413 messages, 85 of them phishing: **73 caught, 12 delivered, 5 legitimate
messages withheld.** At the recommended threshold of 0.40, 82 caught and 3 delivered.

Our most important result is a negative one. Our first model scored **98.27 %** — and it had
learned the recipient's own name, `https` against `http`, and the hostnames of the 2003 mailing
lists in the benign half. The figures above are what is left after we removed that, and they are
the defensible ones.

## The reports

Everything is written up in Markdown and renders directly in GitHub — click any of these.

| Report | What is in it |
|---|---|
| **[Final report](reports/FINAL_REPORT.md)** | The whole study end to end. This is the source of the submitted PDF. |
| [Vulnerability assessment](reports/VULNERABILITY_ASSESSMENT.md) | Seven attack patterns measured in **both** classes, each cited to real messages, plus five candidate indicators we rejected because the data said no |
| [Model development](reports/MODEL_DEVELOPMENT.md) | The twelve security features and why each one exists, the leakage investigation, and the model-selection argument |
| [Evaluation](reports/EVALUATION.md) | Full metrics, stability across five splits, the decision threshold derived from the cost of each error, all 17 held-out mistakes inspected |
| [Mitigation strategy](reports/MITIGATION_STRATEGY.md) | 17 mitigations traced item-by-item to measured findings, nine controls we rejected, and a record of which framework citations we verified |
| [AI usage log](reports/AI_USAGE_LOG.md) | How we used an AI assistant on each milestone, and how we checked its output |

Supporting evidence: [`reports/eda/`](reports/eda) holds the corpus statistics and figures,
[`reports/model/`](reports/model) holds the metrics, the confusion matrix, the threshold curve
and [every held-out error](reports/model/errors.md).

The submitted PDF is [`submission/group_name_IT113_Mercado_Gonzaga.pdf`](submission).

## The notebook

[`notebooks/IT113_walkthrough.ipynb`](notebooks/IT113_walkthrough.ipynb) steps through the whole
study interactively and is committed with its outputs, so it reads without being run. It imports
the code in `src/` rather than containing a copy, so it cannot drift away from the report.

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/ajjandreimercado/IT113_FINALPROJECT/blob/main/notebooks/IT113_walkthrough.ipynb)

That link opens this notebook in Google Colab, where the first cell clones the project and
fetches the corpora by itself. Reading it needs no Google account; running it needs a free one.

## Reproducing it

```bash
pip install -r requirements.txt

python -m src.corpus            # download and parse the corpora (~17 MB)
python -m scripts.explore       # corpus statistics and figures
python -m scripts.probe         # attack-pattern prevalence and lift
python -m scripts.train         # train all three model variants
python -m scripts.evaluate      # metrics, thresholds, error analysis
python -m scripts.build_report  # render the submission PDF

python -m pytest tests/ -q      # the whole suite, figure audits included
python -m scripts.demo          # score real held-out messages
```

Seeds are fixed at 42 and two runs on the same input produce the same split and the same model.
The corpora are **not** committed — they are third-party data under their own licences, so
[`data/PROVENANCE.md`](data/PROVENANCE.md) records the source URLs, licences, retrieval date and
SHA-256 digests instead, and `src/corpus.py` re-fetches them.

## How we keep the numbers honest

Every figure quoted in every report is rebuilt from the stored JSON artifacts by the test suite,
which fails if the prose and the data disagree. That mechanism caught stale figures from a
superseded run, and once caught six values that had been written from plausibility rather than
read from the data — which is disclosed in the report rather than quietly fixed.

Each milestone was also reviewed in a fresh context before being accepted, and a defect graded
critical was found in **every one of the first four**. What each review changed is recorded at the
end of the report it affected.

## What this is not

A scoring component for a layered defence, not a product. Known limits, all measured and written
up in [the report's limitations](reports/FINAL_REPORT.md):

- The benign half of the corpus is 2003 mail and the phishing half is 2024, so **every figure is
  an upper bound**
- English only — two of twelve missed messages were Japanese and Chinese
- Padding a lure to 400 words already defeats it, and homoglyph substitution is already in use
- It should not be used for automatic deletion, as a compliance claim, or for any decision about
  a person

## Licence and attribution

Coursework, shared for assessment. The phishing corpus is Jose Nazario's
[phishing corpus](https://monkey.org/~jose/phishing/), used under CC-BY-4.0; the legitimate mail
is the [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/).
No link in either corpus was opened and no address in them was contacted.
