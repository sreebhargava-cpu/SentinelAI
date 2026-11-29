# First real-data experiment

This workflow prepares and evaluates independently selected capture files. It does not download a dataset, infer capture dates from filenames, or claim capture independence automatically.

## Obtain the source CSVs

Use the [official CIC-IDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) and select its dataset download link. The relevant archive is `MachineLearningCSV.zip`; packet captures are unnecessary for this stage. The publisher's portal currently presents a registration form and may report a server error. Complete any required registration yourself, or retry when the publisher restores access. The code never submits your personal information to the publisher.

Extract the CSVs under `data/private/raw/`. They are excluded from Git. Keep their original capture filenames. Do not commit the dataset or captured network records to the public repository.

The [publisher documents](https://www.unb.ca/cic/datasets/ids-2017.html) captures from Monday through Friday, with different attacks on different days. A day-separated evaluation therefore measures transfer to different capture conditions and often to unseen attack classes; it is not automatically a closed-set multiclass benchmark.

## Choose capture boundaries explicitly

For a first CPU-sized experiment, choose Tuesday and Wednesday as training captures and Friday morning as the independent test capture. Friday's Bot attack is unseen by the classifier in this setup. Some known training attack classes may be absent from the test set, so inspect per-class support and the full hybrid metrics rather than citing macro F1 alone.

Use the exact paths of the files you downloaded. The following examples assume their original filenames:

```powershell
$env:PYTHONPATH='backend'
.venv\Scripts\python.exe -m sentinel.prepare `
  --train data/private/raw/Tuesday-WorkingHours.pcap_ISCX.csv data/private/raw/Wednesday-workingHours.pcap_ISCX.csv `
  --test data/private/raw/Friday-WorkingHours-Morning.pcap_ISCX.csv `
  --output-dir data/private/experiment-01 `
  --max-train-rows 120000 --max-test-rows 60000
```

If the CSV uses Windows-1252 text encoding, add `--encoding cp1252`. The default is UTF-8 with optional BOM. Parse errors are surfaced; the tool does not silently skip malformed CSV lines. Use a new output directory for each experiment; existing output directories are never overwritten.

## What preparation does

1. Hash each source file, reject the same path or identical file content across splits, and read bounded chunks (50,000 raw rows by default).
2. Map the ten required features, convert CIC microsecond durations to milliseconds, and normalize `BENIGN` labels to `Benign`.
3. Reject nonnumeric, nonfinite, negative, excessive, fractional-count, or unlabeled rows. Save per-file invalid-row counts and reasons. A row can have multiple invalid reasons, so those reason counts need not sum to the number rejected.
4. Hash the normalized feature vector and deduplicate across chunks and files. Exclude conflicting-label vectors within training using training labels only. Omit test vectors matching the training feature index regardless of the test label. Repeated test vectors retain their first occurrence; later test labels never decide which rows are retained. Version 2 of this policy prevents test-label conflicts from deleting training examples. Training-index overlap filtering is deliberately conservative, including vectors excluded from the eventual training sample.
5. Optionally apply a reproducible uniform sample of unique feature vectors, without balancing or oversampling test classes. Rare labels may disappear in a small sample; the manifest records pre-sampling and sampled class counts. Remove the row limits for a full prepared experiment after checking resource needs.
6. Save `train.csv`, `test.csv`, and `manifest.json`, including source and prepared-file SHA-256 hashes, label distributions, deduplication counts, selected limits, and seed.

The tool compares only the ten features used by this model. Matching feature vectors can represent distinct full flows. This conservative policy can remove legitimate repeated patterns and changes the evaluation population; report its counts and caveat alongside results. It is not a substitute for verifying capture-session separation, near-duplicate leakage, or temporal distribution shifts. Raw inputs remain unchanged.

Preparation uses a temporary SQLite index on disk rather than retaining every raw flow in memory. A failed preparation has no final manifest; use a new output directory after resolving its error.

## Train and evaluate the actual model

```powershell
.venv\Scripts\python.exe -m sentinel.train `
  --train-csv data/private/experiment-01/train.csv `
  --test-csv data/private/experiment-01/test.csv `
  --dataset-manifest data/private/experiment-01/manifest.json `
  --holdout-label Bot `
  --output models/cic-experiment-01.joblib
```

Check the manifest's label counts first: use the exact label your CSV contains. `--holdout-label Bot` ensures Bot is excluded even if you later add training captures containing that class. The explicit test file remains unchanged; excluded training attack examples are discarded rather than moved into test. If sampling removes every instance of the requested held-out class, use a larger sample or a full experiment.

`--dataset-manifest` verifies the prepared-file hashes before training and embeds the preparation record in the model metadata. This verifies reproducibility of the supplied files, not their authenticity or independence. Without the flag, arbitrary CSVs still work and retain an unverified-provenance description.

The training CLI rejects preparation-v1 manifests because that version could use test labels to alter training selection. Prepare into a new directory with version 2 or later. The original Friday-morning experiment is now exploratory; use [the revised evaluation protocol](EVALUATION_PROTOCOL.md) before designing further comparisons.

The engine fits Random Forest on known training labels and Isolation Forest on a benign-only training subset, using a disjoint benign calibration subset for anomaly percentiles. No test rows fit either model or calibrate its threshold. Hyperparameter and threshold tuning should use a third, independent validation capture; do not repeatedly optimize against the final test capture.

## Read the report

`models/cic-experiment-01.json` includes:

- Known-class macro F1, class support, the classification report, and confusion matrix.
- The classes actually represented in the known-class test subset and counts of test labels unseen during classifier training.
- Hybrid attack-versus-benign precision, recall, F1, confusion matrix, and benign false-positive rate. A flow is suspicious when either the classifier predicts an attack or anomaly percentile reaches 0.98.
- Per-attack anomaly recall and hybrid recall, including whether each label was known to the classifier.
- Explicit held-out attack anomaly recall and sample count.
- The complete preparation audit, model seed, and training-data fingerprint.

A high anomaly percentile is not a calibrated probability of attack. Unseen-attack recall measures suspicious-flow detection, not correct identification of an unknown attack category. Always report false positives and sample counts alongside detection recall.

## Run the trained artifact locally

```powershell
$env:SENTINEL_MODEL='models/cic-experiment-01.joblib'
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

Open `http://127.0.0.1:8765`, inspect Model lab, and import held-out flow batches. Model files are ignored by Git. Check generated JSON before choosing to publish an experiment report. The first experiment using a user-supplied Kaggle mirror has now completed; see [its results and limitations](EXPERIMENT_01.md). Unit tests continue to use synthetic data.

Dataset citation: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.
