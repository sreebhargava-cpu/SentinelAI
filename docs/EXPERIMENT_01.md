# Experiment 01: unseen Bot detection across CIC-IDS2017 capture days

> **Audit correction: this is an exploratory, contaminated baseline.** Preparation version 1 let a conflicting test label remove a matching training vector. Test information could therefore influence the fitted model. The figures below preserve the historical run; they are not independent holdout evidence. Preparation version 2 fixes the dependency, with regression tests showing that changes to test labels/features cannot change prepared training bytes. This historical model is no longer selected automatically by the launcher. Friday morning has also been inspected and must not be reused as an untouched final test while guiding improvements.

**Result: this baseline does not achieve useful unseen-Bot detection.** The hybrid detector identified **16 of 769 Bot flows (2.08%)**, while flagging **1,110 of 59,231 benign flows (1.87%)**. These are offline results on the deduplicated, sampled capture files described below.

## Source and provenance

- Source: [chethuhn/network-intrusion-dataset on Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset), supplied by the user.
- Dataset context and original citation: [Canadian Institute for Cybersecurity, CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).
- Archive SHA-256: `51c868a526d3ad493ca0cdd6630d9cb608b6818c19a5bb883c017bf3ad48b666`.
- The archive contains eight capture CSVs with the required feature headers. Archive contents passed ZIP CRC checks during extraction. Their authenticity was not independently verified against a publisher checksum.
- Raw and prepared captures stay under Git-ignored `data/private/`; the GitHub repository contains aggregate records and code only.

## Fixed experiment design

- Training captures: Tuesday and Wednesday. Test capture: Friday morning. The split was chosen before reading evaluation results and is based on the supplied capture filenames, not independently authenticated timestamps.
- Uniform, seeded sample after cleaning and conservative feature-vector deduplication: **120,000 training rows**, **60,000 test rows**. Seed: 42.
- Test labels: **59,231 Benign**, **769 Bot**. Bot is excluded from classifier training. No test-set oversampling or class balancing was applied.
- Features: ten normalized flow measurements with `log1p`. Random Forest: 140 trees, minimum two rows per leaf, balanced training class weights. Isolation Forest: 140 trees, fit on 71,273 benign rows, calibrated on a separate 23,758 benign rows.
- Anomaly threshold: fixed at the 98th benign-calibration percentile. No threshold, feature selection, or hyperparameter was changed after seeing this test result.

## Detection results

| Measure | Value |
|---|---:|
| Bot anomaly recall (Isolation Forest alone) | 2.08% |
| Bot recall (hybrid detector) | 2.08% |
| Benign false-positive rate (Isolation Forest alone) | 1.65% |
| Benign false-positive rate (hybrid detector) | 1.87% |
| Hybrid attack precision | 1.42% |
| Hybrid attack F1 | 0.0169 |

| Actual / predicted | Benign | Suspicious |
|---|---:|---:|
| Benign | 58,121 | 1,110 |
| Bot | 753 | 16 |

The hybrid flags a flow when either Random Forest predicts a known attack or Isolation Forest reaches the anomaly threshold. Detecting an unseen flow as suspicious does not identify it as Bot. The anomaly percentile and the UI threat score are not calibrated probabilities of attack.

### Known-class metric limitation

Friday morning contains no test examples from the attack classes trained on Tuesday/Wednesday. The known-class test subset is therefore **Benign only**. Its recorded macro F1 is **0.1248**: the current metric averages over the union of true and predicted labels, including attack labels with zero true support. It must not be cited as a multiclass known-attack benchmark. Neither high benign accuracy nor an overall accuracy number would establish useful Bot detection on this imbalanced test set.

## Cleaning and overlap audit

| Capture | Raw rows | Valid rows | Rejected rows |
|---|---:|---:|---:|
| Tuesday-WorkingHours.pcap_ISCX.csv | 445,909 | 445,892 | 17 |
| Wednesday-workingHours.pcap_ISCX.csv | 692,703 | 692,682 | 21 |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | 191,033 | 191,024 | 9 |

The 47 rejected rows had negative values in the selected feature contract. Preparation examined 1,329,598 valid rows, found 1,079,906 unique feature vectors and 249,692 repeated occurrences, excluded all 678 conflicting-label vectors, and identified 16,727 feature vectors shared across splits. Same-label shared vectors were omitted from test. Matching ten model features can represent distinct underlying full flows; this conservative policy can remove legitimate recurring patterns. Its effect is part of this result's scope.

Training class distribution after preparation and sampling:

| Label | Rows |
|---|---:|
| Benign | 95,031 |
| DoS GoldenEye | 1,285 |
| DoS Hulk | 21,416 |
| DoS Slowhttptest | 661 |
| DoS slowloris | 632 |
| FTP-Patator | 581 |
| Heartbleed | 1 |
| SSH-Patator | 393 |

Only one Heartbleed training example survived the uniform sample; this run supports no reliable Heartbleed claim. The sample limits were chosen for a first CPU-sized experiment, not a publication benchmark.

## Reproduce and run locally

See [the real-data walkthrough](REAL_DATA.md) for the preparation and training commands. Use the supplied archive and the source hashes below, `--encoding cp1252`, `--max-train-rows 120000`, `--max-test-rows 60000`, and `--holdout-label Bot`. Source metadata can be recorded with `--source-name "CIC-IDS2017 (Kaggle mirror)" --source-url "https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset"`.

The complete [machine-readable model record](../models/cic-kaggle-experiment-01.json) contains the preparation manifest, confusion matrices, class support, runtime versions, and seed. Model binary SHA-256: `e93ec0c58c2e009b25557f11e2888f8bc31be95b460c269e75632bf52d16f980`. Training-data fingerprint: `e04cebe0504307db05fe221a4b045737341084a75a0fb510c4d708b1f09fbcca`.

The historical binary remains local at `models/cic-kaggle-experiment-01.joblib` and is retained in the local downloadable project package for explicit reproduction; it is not committed to GitHub. `start.cmd` does not select this preparation-v1 artifact automatically. Its parameters and numerical results are preserved, with an audit warning added to its metadata. Reproducing the original preparation/training requires the historical code at commit `f07f409`; the corrected training CLI rejects v1 manifests. Cloning GitHub alone does not download model binaries. The hosted Site continues to use synthetic browser rules and does not run this Python model.

Source-file SHA-256 hashes:

- `Tuesday-WorkingHours.pcap_ISCX.csv`: `52b8692ae8c7d2ed04671fe2b98335693c0a92c7ab157d8c8b534d6523080851`
- `Wednesday-workingHours.pcap_ISCX.csv`: `893c27dc968bf7a8adef1689f90be55ca4a4dc3088fb63d6ff247ac56856df2a`
- `Friday-WorkingHours-Morning.pcap_ISCX.csv`: `53a41c24d570ea83b7ac55b2e94df94e7a8216aeb80a2af0246b6bc8bb543000`

Prepared train SHA-256: `e8f1d0a997e2e393a1a5780b6fc192f0308b7455da61fdd7c835bea8a17788be`. Prepared test SHA-256: `ee0584c1b57aa61b337090f5617c32a47058577bc8ac74c11e18327d5e1f5391`.

## What to investigate next

Treat this run as a failed first unseen-attack baseline. The selected ten aggregate flow features and benign-only detector do not separate most Bot flows at this operating point. Before modifying the detector, establish a separate validation capture and reserve an additional untouched test scenario. Evaluate richer traffic and timing features, false-positive budgets, and class support using validation data. Any future use of Friday Bot results to guide design makes this Friday split an exploratory benchmark rather than an untouched final test. No operational network protection or zero-day detection claim is supported by this experiment.
