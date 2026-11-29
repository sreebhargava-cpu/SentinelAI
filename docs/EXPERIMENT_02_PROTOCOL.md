# Experiment 02: richer flow features with frozen final evaluation

The machine-readable [preregistration](../experiments/02/protocol.json) was committed before validation candidate scoring and final evaluation. This is a new experiment, not a repaired final score for the previously inspected Friday-morning Bot capture.

## Capture roles

| Role | Capture | Permitted use |
|---|---|---|
| Training | Tuesday and Wednesday | Fit classifier, benign-only Isolation Forest, and each pipeline's imputation |
| Benign calibration | Monday | Estimate classifier/Isolation Forest score scales without refitting models |
| Validation | Thursday morning Web Attacks | Select candidate and decision threshold |
| Final | Friday afternoon DDoS | Evaluate the frozen candidates once; keep the validation-selected model |

The archive was supplied by the user from [Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset). Its hashes identify the exact supplied files; publisher authenticity and session independence are not authenticated. Day/capture filenames provide the grouping proxy available in these machine-learning CSVs. Related DoS classes occur in training even though the DDoS label is held out, so this protocol does not establish unseen-family or zero-day detection. Friday-morning Bot results do not select any candidate in this experiment.

## Fixed preparation

The base ten measurements retain the strict physical constraints used by the application. Thirty additional measurements cover packet lengths, interarrival variation, TCP flags, header sizes, initial windows, active/idle behavior, and active forward packets. Invalid enriched cells and the initial-window sentinel -1 become missing under fixed rules; each fitted pipeline learns median imputation and missingness indicators from its own training partition. No validation/test statistic fits preprocessing. Six fixed rates and ratios bring the rich feature set to 46 predictors; the port-free set has 45. Missing whole enriched columns are errors at inference rather than silently filled defaults.

Preparation reads bounded chunks and fingerprints the 40-field raw enriched contract excluding labels. Within training, conflicting training labels are excluded. Later roles never alter the prepared training data. Cross-role overlap is filtered using features alone, and repeated vectors retain their first occurrence. These are model-feature matches rather than verified full-connection identities; filtering changes the evaluated population and can remove legitimate repeated patterns. The reference index contains eligible source vectors, including rows not eventually sampled.

Training caps: 60,000 benign rows and 30,000 rows per attack class, retaining all available examples of rare classes up to those caps. Other roles use uniform seeded feature-vector samples: 40,000 calibration, 60,000 validation, and at most 80,000 final rows. No test balancing or oversampling. Seed 42. All input and prepared-file hashes, rejection counts, missing-cell counts, class support, overlap removals, and sampling limits are recorded.

## Candidate set and selection

1. Compact 10-feature Random Forest + Isolation Forest comparator.
2. Rich 46-feature Random Forest + Isolation Forest.
3. Rich 45-feature variant excluding destination port.
4. Rich port-free histogram gradient boosting + Isolation Forest.

Random Forest: 140 trees, minimum two rows per leaf, balanced class weights. Isolation Forest: 140 trees, benign training only. Histogram gradient boosting: 150 iterations, 15 leaves, learning rate .07, L2 regularization 1, balanced class weights, no internal early-stopping split. Each estimator has its own pipeline of fixed signed log1p and training-fitted median imputation plus missingness indicators.

Score scaling uses Monday benign calibration: classifier attack probability divided by its calibration 99th percentile (floored at .05); Isolation Forest raw outlier score centered by calibration median and divided by its 99th-minus-50th percentile spread (floored at 1e-6). Their maximum is the hybrid score. Unlike an empirical percentile alone, this score preserves ordering beyond the calibration range. It is not a calibrated attack probability. The UI separately reports an empirical Isolation Forest anomaly percentile for context.

For each candidate, validation benign scores set the smallest observed threshold that permits at most 1% false positives under the strict `score > threshold` rule. Ties are conservative. Select the highest validation macro attack recall, breaking ties by total attack recall, lower benign false-positive rate, fewer features, and preregistered candidate order. The validation budget is an experiment-design choice; the final capture can exceed it under distribution shift.

## Freeze and final evaluation

The freeze record contains all fitted artifact hashes, prediction/preparation code hashes, protocol and preparation hashes, validation comparison hash, feature-index hash, selected candidate, fixed thresholds, and final-source hashes. Final labels are parsed only after these checks pass. An attempt marker is written before parsing final labels; an interrupted or completed attempt cannot silently rerun in the same experiment directory. All preregistered candidates may be described on the final capture, but final scores cannot change the selected model. Any subsequent design choice informed by that result makes that capture developmental for future experiments.

Metrics: per-attack recall, macro attack recall, benign false-positive rate, precision, F1, average precision, confusion counts, and class support. The final capture contains no known attack classes if it matches the declared labels, so known-attack multiclass F1 is not claimed. Confidence intervals treating correlated flow rows as independent would be misleading with only one final capture; stronger generalisation evidence needs additional independent capture sessions.

## Commands

```powershell
$env:PYTHONPATH='backend'
.venv\Scripts\python.exe -m sentinel.research fit --raw-dir data/private/kaggle-51c868a526d3 --output-dir data/private/cic-experiment-02
# Review validation-comparison.json and freeze.json without opening the final capture.
.venv\Scripts\python.exe -m sentinel.research evaluate --raw-dir data/private/kaggle-51c868a526d3 --output-dir data/private/cic-experiment-02 --deploy-path models/sentinel-v3.joblib
```

Use a new output directory for a new development experiment. Do not recreate runs merely to choose a favourable final score. The trained binary stays outside Git; aggregate records and source code may be published. The static hosted Site remains a browser demo; Python inference runs locally.

To create an importable, label-free batch from a prepared capture:

```powershell
.venv\Scripts\python.exe -m sentinel.export_batch --csv data/private/cic-experiment-02/validation.csv --output data/private/validation-batch.csv --rows 500
```

The exporter enforces the dashboard's 2,000-row and 2 MB limits, removes labels/identifiers, and refuses to overwrite an existing file. It does not fit or tune a model.
