# Validation record — 29 November 2026

Environment: Windows, Python 3.14, Node 24.15.0, npm 11.12.1.

- `npm ci` / dependency installation: succeeded; npm reported zero known vulnerabilities at installation.
- `npm run build`: succeeded (Vite production build).
- `python -m pytest -q`: **9 passed**. Tests cover held-out exclusion, preserved explicit capture boundaries, benign-only anomaly behavior, CIC unit conversion, invalid feature rejection, prediction and CSV APIs, oversized uploads, review/label persistence, and reproducible training.
- One dependency deprecation warning remains: Starlette's TestClient currently advises replacing httpx with httpx2. All tests pass with the pinned httpx dependency.
- Browser QA on the local Python-backed application: replay/pause; event drill-down and baseline explanations; label and resolve an event; search with no results; actual model metrics; download a synthetic sample CSV and upload it for inference. Imported 24 rows successfully. No browser console errors were observed.
- Layout inspected at 1440 × 1000 and 390 × 844; event tables scroll horizontally on small screens. Temporary browser viewport overrides were reset.
- PowerShell launcher parsed without syntax errors. Its dependency/build/server steps were exercised separately with the task's test environment; a separate fresh launcher-created virtual environment was not installed during QA.
- Synthetic held-out Botnet experiment: 1,689 training rows, 711 evaluation rows, Botnet absent from classifier classes, 148 held-out rows, anomaly recall approximately 0.9392 at the 98th benign percentile. This is an intentionally separable toy dataset, **not evidence of real-world intrusion detection capability**. See `models/holdout-demo.json` for the complete record.

At the initial demo stage, Docker runtime, CIC capture data, cross-dataset transfer, live network capture, authentication, production deployment of the Python API, and security operating performance had not been validated. The published Site contains the static browser demo; the complete ML service runs from the supplied local project. The later Kaggle experiment is recorded below.

## GitHub and preparation follow-up

The project was imported into `sreebhargava-cpu/SentinelAI` while preserving the repository's existing MIT license and history. The next stage adds chunked dataset preparation, source/prepared-file hashes, duplicate-feature exclusion, conflicting-label exclusion, deterministic sampling, manifest verification, and hybrid/per-attack detection metrics. The backend suite now has **13 passing tests**, including cross-chunk duplicate removal, explicit split separation, invalid-row audit reasons, file-content overlap rejection, and reproducible sampling across chunk sizes. GitHub Actions runs the backend checks, browser-demo contract checks, and production build on pushes and pull requests. Real CIC training was pending at that stage; the subsequent experiment is recorded below.

## First Kaggle capture experiment

The user supplied an eight-CSV archive from `chethuhn/network-intrusion-dataset` on Kaggle. The archive was hashed and CRC-checked during extraction into a Git-ignored directory. The declared mirror was not independently verified against publisher checksums. Preparation used Tuesday/Wednesday training captures and Friday-morning test captures, with 120,000 sampled training rows and 60,000 sampled test rows after audited filtering. Random Forest and Isolation Forest were trained with the original fixed configuration and evaluated once without tuning to this test. The hybrid detected **16/769 unseen Bot flows (2.08% recall)** and flagged **1,110/59,231 benign flows (1.87% false positives)**. This baseline does not establish useful unseen-attack detection. See `docs/EXPERIMENT_01.md` and `models/cic-kaggle-experiment-01.json` for the full audit and metric limitations. The model binary remains local and is included only in the downloadable project package.

The actual trained artifact was loaded through FastAPI and checked for its declared Kaggle provenance, 120,000/60,000 training/test record, held-out sample count, and predictions for 40 held-out capture flows. Missing protocol metadata is now returned as `OTHER` rather than assuming TCP. The 13-test backend suite passes with that contract change, and the modified Windows launcher parses without syntax errors. The hosted dashboard continues to use its existing synthetic browser demo.

## Subsequent leakage audit and correction

An audit found that preparation v1 allowed conflicting test labels to remove training vectors. The first capture experiment is therefore retained as an exploratory baseline, not independent holdout evidence. No claim that passing the original tests guaranteed absence of leakage was warranted. New regression tests reproduced the dependency before the fix. Preparation v2 restricts conflict resolution to training labels, filters cross-split overlap without consulting test labels, and keeps the first repeated test vector independent of later labels. The tests require identical prepared training bytes after test-label and test-feature changes, and identical evaluation features after changes to later duplicate test labels. Training rejects v1 manifests, and the Windows launcher does not auto-select the historical v1 artifact. The revised backend suite has 17 tests. These protections address the identified dependencies; they do not prove source authenticity, capture independence, or the absence of every possible leakage path. No improved model or fresh final-test score was produced during this correction.

The browser-demo suite passes **3 tests** for CSV round-trip behavior, invalid feature rejection, score bounds, and explicit synthetic provenance. The production build passes. A separate synthetic CLI smoke run completed preparation, manifest-verified training, held-out evaluation, and rejection of a prepared CSV changed after its manifest was written. This checks the workflow's wiring and does not validate real-data detection performance.

## Executed improvement and independent transfer check

The final backend suite passes **30 tests**. New checks cover training invariance under evaluation-label/feature changes, training-only learned preprocessing, conservative threshold ties, enriched schema enforcement, capture sampling equivalence, benign-only autoencoder fitting, serialization, and hash/attempt guards against changed or repeated final evaluation. Three expected warnings remain: the Starlette/httpx deprecation and the deliberately tiny autoencoder test’s batch clipping and two-epoch convergence warning.

The browser-demo suite passes **4 tests**, including fixed CIC-2018 aliases and unit conversion. The production build and PowerShell launcher syntax checks pass. Existing responsive layout QA is recorded above.

Actual v5 artifact browser QA used a separate empty local SQLite database. The app displayed the research-only failure notice, official 2018 scope and final metrics, development-group metrics, and the exact 40-measurement contract. Importing a label-free enriched CSV analyzed 100 flows and opened the event explorer; event details showed actual scores, uncalibrated confidence, and baseline explanations. Compact synthetic replay and sample download were disabled for the enriched model. No live packet capture or production Python deployment was introduced.

All negative experiments are retained in `docs/IMPROVEMENT_RESULTS.md`. The selected v5 model detected **15/14,006 Bot flows (0.11%)**, with **1,185/65,994 benign false positives (1.80%)** on the independent official CSE-CIC-IDS2018 sample. The exposed final data did not reselect the model or threshold. This result fails a useful detection check despite improved ranking and reduced false positives relative to the previous frozen comparator. The app remains a research demonstration.
