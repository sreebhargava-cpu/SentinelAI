# SentinelAI — Network Threat Lab

[![Build and test](https://github.com/sreebhargava-cpu/SentinelAI/actions/workflows/ci.yml/badge.svg)](https://github.com/sreebhargava-cpu/SentinelAI/actions/workflows/ci.yml)

A runnable intrusion detection research project: React dashboard, FastAPI service, capture-based training, classifier ensembles, benign-only anomaly components, SQLite event review, and CSV ingestion.

**Latest result: useful Bot detection was not achieved.** The frozen ensemble detected only **15/14,006 Bot flows (0.11%)** on an independent official 2018 capture, with **1.80% benign false positives**. Ranking improved over the previous model, but recall remains unsuitable for network protection. Read [the full results, including failed experiments](docs/IMPROVEMENT_RESULTS.md) and [the reproducible protocol](docs/EXPERIMENT_04_PROTOCOL.md). These controls address identified leakage paths; they do not certify every possible dependence in the source data.

## Start on Windows

Requirements: **Python 3.14**, **Node.js 20.19+ or 22.12+**, and an internet connection for the first dependency install. This project was tested on Python 3.14 and Node 24.

Double-click `start.cmd`, or run from this directory:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start.ps1
```

Open **http://127.0.0.1:8765**. API documentation: **http://127.0.0.1:8765/docs**. Stop with Ctrl+C. The downloadable package includes `models/sentinel-v5.joblib`; the launcher selects it and displays its research-only quality notice. Import `data/example-enriched-flows.csv` for actual inference. Enriched models require 40 raw measurements and disable compact synthetic replay.

GitHub excludes model binaries and capture data. A source-only checkout creates a small synthetic model when no configured artifact exists; its replay is generated traffic, not packet capture. Reproduce the research artifact using the protocol above. An explicitly configured missing artifact is an error, rather than a fallback to synthetic predictions. The API starts with an empty event database.

The [first real-data experiment](docs/EXPERIMENT_01.md) is retained as an exploratory baseline: an audit found test-label-dependent cleaning in preparation version 1. The corrected version 2 keeps training selection independent of test labels/features. The Windows launcher no longer selects the historical version-1 artifact automatically. The local downloadable package retains it for explicit reproduction; GitHub excludes model binaries. Future artifacts at that path may be selected automatically only when their companion record declares preparation version 2 or later. This version check is a compatibility guard, not proof that an experiment is free of every leakage risk.

## What is built

- Overview with flow volume, suspicious traffic, attack distribution, and event drill-down.
- Event explorer with IP/type/ID search, severity/status/time filters, JSON export, and review labels.
- Model lab with actual evaluation metadata when connected to the Python API.
- CSV ingestion with explicit CIC-IDS2017/CIC-IDS2018 mappings, unit conversion, strict base measurements, and training-fitted imputation of missing enriched cells.
- Persisted events and analyst labels in `data/events.sqlite3`.
- Reproducible train/test metadata, model fingerprint, confusion matrix, known macro F1, benign anomaly false-positive rate, and optional held-out attack recall.
- Dockerfile for the complete Python + built React application.

The hosted static dashboard is an **illustrative browser demo**. It uses explicit rules and synthetic traffic, saves its latest 500 events in browser local storage, and works without Python. Its scores are not ML predictions. Running locally serves the same dashboard and actual Python model on one origin. There is no remote API URL setting or automatic network monitoring.

## Train with real data

The latest [XGBoost and compatibility enhancements](docs/XGBOOST_ENHANCEMENTS.md) add training-only balanced weights, versioned feature transforms, and a correctly specified 210-combination ensemble search. These are implementation improvements; no new independent detection gain is claimed. Historical experiments retain their original results and configurations.

For chunked cleaning, explicit capture splits, duplicate-feature checks, reproducible sampling, and a verified preparation manifest, follow [the real-data walkthrough](docs/REAL_DATA.md).

For future improvements, use [the evaluation protocol](docs/EVALUATION_PROTOCOL.md): independent train/calibration/validation/final-test roles, training-only learned preprocessing, and no tuning against the already inspected Friday capture.

Obtain CIC-IDS2017 from the official dataset page: https://www.unb.ca/cic/datasets/ids-2017.html. Full source captures are not bundled or downloaded automatically; the local package includes only a small label-free measurement example. Put private datasets under `data/private/` (ignored by Git).

```powershell
$env:PYTHONPATH='backend'
.venv\Scripts\python.exe -m sentinel.train --train-csv data/private/train.csv --test-csv data/private/test.csv --output models/sentinel.joblib
```

Use independent capture days/sessions for train and test. The training CLI does not infer capture boundaries, remove duplicate flows, rebalance the test set, or prove that your supplied files are independent. Run `sentinel.prepare` first for audited cleaning and duplicate-feature exclusion; see the walkthrough for its limitations. Avoid splitting related flows across training and evaluation. CSV labels must include benign (`BENIGN` is normalized to `Benign`) and at least one attack class. At least 40 benign training rows are required. Labels from other datasets are preserved exactly.

An unseen attack experiment, with the exact attack label from your CSV:

```powershell
.venv\Scripts\python.exe -m sentinel.train --train-csv data/private/train.csv --test-csv data/private/test.csv --holdout-label "Bot" --output models/sentinel.joblib
```

All examples of the held-out attack are excluded from classifier training. With explicit train/test files, evaluation uses only the original test file; held-out rows from the training file are discarded. For a random smoke-test split, held-out rows from both partitions are evaluated. Isolation Forest is fitted only on a benign subset, with a separate benign calibration subset. The held-out metric measures whether anomaly percentile reaches 0.98; it does not claim identification of the attack category. Macro F1 is reported only on known classes. The JSON report records both sample counts and split description. Training with no CSV uses synthetic data and a stratified random smoke-test split. The test set is never used for fitting or anomaly calibration. Restart the API to load a newly trained artifact.

## Feature contract

The selected v5 ensemble requires **40 raw measurements**, producing 46 derived predictors (45 for its port-free member). `GET /api/contract` and **Data studio** expose the exact required columns. Missing whole columns are rejected. Rich missing cells follow fixed normalization and training-fitted imputation. IDs, protocol, timestamps, filenames, and labels are excluded from predictors. Nominal CIC-2018 field mappings do not establish identical extractor semantics across datasets.

The compact ten-measurement contract used by the original CLI and synthetic demo is:

| Normalized column | CIC-IDS2017 column | Unit |
|---|---|---|
| `duration_ms` | Flow Duration | ms (CIC µs divided by 1000) |
| `fwd_packets` | Total Fwd Packets | integer count |
| `bwd_packets` | Total Backward Packets | integer count |
| `fwd_bytes` | Total Length of Fwd Packets | integer bytes |
| `bwd_bytes` | Total Length of Bwd Packets | integer bytes |
| `packet_length_mean` | Packet Length Mean | bytes |
| `iat_mean_ms` | Flow IAT Mean | ms (CIC µs divided by 1000) |
| `syn_count` | SYN Flag Count | integer count |
| `rst_count` | RST Flag Count | integer count |
| `dst_port` | Destination Port | integer 0–65535 |

Training also needs `label` or `Label`. Optional `src_ip`, `dst_ip`, and `protocol` are metadata, excluded from training. Protocol values: TCP, UDP, ICMP, OTHER. Whitespace around CSV headers is stripped. Missing, fractional count, negative, NaN, or infinite feature values are rejected. Clean invalid capture rows explicitly and record how many were removed. Imports allow 2 MB / 2,000 rows per batch; large training CSVs are loaded into memory by the CLI.

The Python API marks an unspecified protocol as `OTHER`; it does not infer TCP from the flow features. Dataset source names/URLs can be recorded with the training CLI's `--source-name` and `--source-url` flags. These declarations and local file hashes do not authenticate a dataset publisher.

## Scoring and explanations

The v5 model combines rich Random Forest and port-free histogram gradient boosting hybrid scores with equal weights. Learned preprocessing fits training data only. Isolation Forest components fit benign training rows and use separate benign calibration. Development Web/DDoS captures select score normalization, weights, and a strict threshold of **0.8210077494778218**. That threshold was frozen before the independent 2018 evaluation; it is unchanged after the failed final check. The compared autoencoder received zero selected weight. **Anomaly percentiles and ensemble scores are not probabilities of attack.** See the results/protocol for exact selection rules and assumptions.

The original compact model uses `log1p` of ten nonnegative features, a class-balanced Random Forest with 140 trees/minimum two rows per leaf, and a benign-only Isolation Forest with 140 trees. Its raw outlier score is mapped to an empirical percentile against held-out benign calibration rows. The 98th-percentile threshold is a starting heuristic, not an optimized operating point.

For the original compact model, a non-benign classifier prediction is suspicious. A benign classification with anomaly percentile ≥ 0.98 becomes **Unknown anomaly**. Its threat score is a documented heuristic; see `backend/sentinel/engine.py`. Research ensembles use their frozen hybrid operating point instead. Classifier confidence is uncalibrated. Neither score should be interpreted as calibrated security risk.

Explanations show the largest absolute deviations from benign medians, divided by benign interquartile ranges (floored at 1). They are baseline comparisons, **not SHAP or causal feature attribution**. The browser demo uses a fixed illustrative reference instead of a fitted benign distribution.

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Connection and model data provenance |
| `GET /api/models` | Training metadata and metrics |
| `GET /api/contract` | Loaded model's required raw measurements |
| `GET /api/events` | Latest 500 events |
| `POST /api/predict` | `{ "flows": [ ...normalized flow objects ] }` (max 2,000) |
| `POST /api/import` | Raw CSV body (`Content-Type: text/csv`) |
| `POST /api/replay` | `{ "count": 24 }` synthetic flows (max 200); rejected for enriched models |
| `PATCH /api/events/{id}` | `{ "status": "resolved", "label": "Benign" }` |
| `GET /api/feedback` | Up to 100,000 labeled event records for review/export |

Review status: `open`, `investigating`, `resolved`. The view retains the latest 500 events; SQLite keeps historical records. Feedback never retrains automatically. Validate labels, build a separate training dataset, rerun evaluation, and explicitly replace the model. Artifacts are joblib files: only load your own trusted artifacts.

## Development and checks

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q
npm ci
npm run test:demo
npm run build
```

For hot reload, run the API and Vite in separate terminals:

```powershell
$env:PYTHONPATH='backend'
.venv\Scripts\python.exe -m uvicorn sentinel.app:app --host 127.0.0.1 --port 8765
# In a second terminal:
npm run dev
```

Vite proxies `/api` to port 8765. `SENTINEL_MODEL` and `SENTINEL_DB` override artifact and SQLite paths.

Docker (the image build requires internet):

```text
docker build -t sentinelai .
docker run --rm -p 127.0.0.1:8765:8000 sentinelai
```

Use named volumes at `/app/data` and `/app/models` for durable container state. The included Dockerfile has not been runtime-tested unless noted in VALIDATION.md.

## Scope and next steps

This is a portfolio prototype, not a validated network protection product. No Scapy sensor, PCAP parser, automatic blocking, XGBoost, PyTorch autoencoder, SHAP, automated retraining, authentication, or cross-dataset validation is included yet. Localhost is the intended API boundary; add authentication, quotas, retention policies, and deployment hardening before exposing the Python service. Synthetic data is intentionally easy and provides no evidence of real-world performance.

Next: train on independent CIC capture days; inspect false positives and class imbalance; hold out an attack family; compare XGBoost to Random Forest; then test whether an autoencoder improves detection at the same false-positive budget. UNSW-NB15 requires an explicit feature/semantic adapter rather than blindly renaming columns.

Technical references: [Random Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html), [Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html), [FastAPI](https://fastapi.tiangolo.com/).

