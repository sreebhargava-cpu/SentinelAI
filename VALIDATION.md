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

Not validated: Docker runtime, actual CIC capture data, cross-dataset transfer, live network capture, authentication, production deployment of the Python API, or security operating performance. The published Site contains the static browser demo; the complete ML service runs from the supplied local project.
