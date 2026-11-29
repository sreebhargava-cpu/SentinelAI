# Reproducing the known-Bot transfer experiment

This procedure reproduces an already exposed research benchmark. It does not create a new independent final score. New model changes require another untouched final capture. Read [the complete results and failures](IMPROVEMENT_RESULTS.md) first: the selected model remains unsuitable for network protection.

## Inputs and roles

- CIC-IDS2017 archive supplied by the user from [Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset), under `data/private/kaggle-51c868a526d3/`.
- Existing experiment-02 prepared training/calibration/Web/DDoS samples, with hashes verified before reuse. Its DDoS result is explicitly developmental for this later experiment.
- Complete 2017 Friday-morning Bot capture joins the training data. All training conflict resolution, class caps, and sampling are independent of calibration/development/final labels. Bot is now a supervised known class.
- Re-decontaminated Monday benign calibration and separate Web/DDoS development groups. Each candidate must keep benign false positives at or below 1% in each development group.
- Official 2018 Friday-02-03 Bot capture, reserved until all model weights, thresholds, score code, file hashes, and the selected ensemble are frozen. No 2018 fitting, imputation/scaling statistics, threshold selection, or feature-distribution inspection.

Training combines the fixed earlier Tuesday/Wednesday training sample with the raw Bot capture. It keeps at most 60,000 benign rows and 30,000 per attack class, yielding 122,013 retained rows including 1,953 Bot examples. This is an explicit source-mixture/class-cap policy rather than an estimate of natural network prevalence. The final sample is uniform over eligible unique feature vectors, with no class balancing.

## Obtain the official final file

[Publisher documentation](https://www.unb.ca/cic/datasets/ids-2018.html) and the [AWS Open Data registry](https://registry.opendata.aws/cse-cic-ids2018/) provide anonymous access, without an AWS account. Download only the processed Bot CSV rather than the entire packet-capture collection:

```text
aws s3 cp --no-sign-request --region ca-central-1 "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv" data/private/cic2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv
```

The same object is available [directly over HTTPS](https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv). Original experiment size: 352,368,373 bytes. SHA-256: `d96f38e7496aba83475031e6fb8c6fdf1abf6aa1b71325a917798f3c7de93de1`.

Verify the bytes and copy the matching [source record](../experiments/04/official-source.json) into the private folder:

```powershell
Get-FileHash -Algorithm SHA256 data/private/cic2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv
Copy-Item experiments/04/official-source.json data/private/cic2018/source-manifest.json
```

Do not silently substitute different source bytes or extractor versions. Header compatibility is checked by fixed mappings in `backend/sentinel/cic2018.py`; unknown required columns are errors, never dynamically dropped. Nominal field/unit matching is an assumption, not proof of identical extraction semantics.

## Reproduce the historical development inputs

The experiment-02 protocol and scripts are described in [EXPERIMENT_02_PROTOCOL.md](EXPERIMENT_02_PROTOCOL.md). Its final DDoS capture is no longer a final test for subsequent work. Experiment 03 was rejected before opening the 2018 final because every candidate had zero 2017 Bot recall under the fixed development false-positive budgets; it need not be rerun to reproduce the final known-Bot model.

## Fit and freeze the final model

```powershell
$env:PYTHONPATH='backend'
$env:OMP_NUM_THREADS='6'
$env:OPENBLAS_NUM_THREADS='6'
.venv\Scripts\python.exe -m sentinel.known_bot `
  --previous-run data/private/cic-experiment-02 `
  --raw-2017 data/private/kaggle-51c868a526d3 `
  --final-manifest data/private/cic2018/source-manifest.json `
  --output-dir data/private/cic-experiment-04
```

Use a new output directory if the named directory already exists. The fit phase never parses the 2018 final CSV. It fits compact/rich Random Forest, port-free Random Forest, port-free histogram gradient boosting, benign-only Isolation Forest components, and one benign-only autoencoder. Classifier imputers fit all training rows; anomaly imputers/scaling/reconstruction fit benign training only. No learned preprocessing is fitted to calibration, development, or final data.

The autoencoder has a 32–8–32 bottleneck, 60-epoch maximum, training-loss stopping, and no internal validation partition. It received zero selected weight; no neural-network improvement is claimed. Its maximum-epoch warning is recorded rather than treated as successful convergence.

The ensemble search is fixed to 70 nonnegative .25-step weight tuples summing to one. Component score normalization and a strict `score > threshold` operating point are selected on the two development captures. Selection maximizes the minimum per-capture macro attack recall, then mean macro recall, lower worst benign false-positive rate, fewer active members, and fixed grid order. The chosen blend is 50% rich RF hybrid score plus 50% port-free HGB hybrid score, threshold 0.8210077494778218.

The original run added its previous project model as an immutable historical comparator before final parsing and enabled supported-class identification metrics. This changed no selected parameters or threshold. The public freeze record includes that evaluation audit. A clean reproduction can evaluate only the selected model and its same-training compact comparator unless that historical comparator is explicitly frozen as well.

## Evaluate once

```powershell
.venv\Scripts\python.exe -m sentinel.robust evaluate `
  --output-dir data/private/cic-experiment-04 `
  --final-raw-dir data/private/cic2018 `
  --deploy-path models/sentinel-v5.joblib
```

Before parsing final rows, the evaluator checks model, threshold-containing artifact, prediction/preparation code, protocol, development report, feature-index, and final-source hashes. It writes an attempt marker before reading labels. An attempted or completed evaluation cannot silently rerun in the same directory. It reports selected/compact/historical metrics without changing the selected model. Source hashes and these checks address specific known paths; they do not certify label correctness or every possible dependence between dataset records.

Seeds and pinned library versions support reproducibility but do not guarantee byte-identical artifacts across timestamps, platforms, or parallel floating-point execution. Each run binds its own internally consistent hashes before evaluation.

## Run the local research app

The downloadable package includes `models/sentinel-v5.joblib`. Run `start.cmd`; no model binary is included in GitHub itself. The app displays the failed final detection status and actual metrics. Import the package's `data/example-enriched-flows.csv`, or export a bounded, label-free batch:

```powershell
.venv\Scripts\python.exe -m sentinel.export_batch --csv data/private/cic-experiment-04/development-web.csv --output data/private/example.csv --rows 500
```

The exporter and API support the explicit CIC-2017/CIC-2018 headers. Base measurements are strict; enriched missing cells use training-fitted imputation. Missing whole enriched columns are rejected. Synthetic replay and the compact synthetic sample are disabled for enriched models. The hosted Site remains a browser demo; no Python API is hosted there.

Citation: A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018), accessed 29 November 2026 from https://registry.opendata.aws/cse-cic-ids2018/; publisher details at https://www.unb.ca/cic/datasets/ids-2018.html.
