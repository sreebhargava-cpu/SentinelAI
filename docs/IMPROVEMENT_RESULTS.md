# Training improvements and independent transfer results

**Outcome: ranking improved and false positives fell, but useful Bot detection at the frozen operating point was not achieved.** On the official 2018 final capture, the selected ensemble detected **15 of 14,006 Bot flows (0.11%)**, with **1,185 of 65,994 benign flows falsely flagged (1.80%)**. It remains a research artifact, not a network protection model.

## One independent 2018 final evaluation

The previous model, new compact comparator, selected ensemble, thresholds, data hashes, feature adapter, and scoring code were fixed before any official 2018 data row/label was parsed. The [protocol](../experiments/04/protocol.json) was committed before fitting. The [local freeze record](../experiments/04/freeze.json) timestamps model selection before final parsing. Public source/freeze publication followed the local freeze; no public-commit timestamp is substituted for the local gate. The final source was accessed once for evaluation, and the run state rejects a second evaluation. No model was reselected or threshold lowered after these results.

All three rows below use the same 80,000 sampled, decontaminated final flows, including 14,006 Bot and 65,994 Benign examples:

| Frozen model | Average precision | Bot detection recall | Benign false positives | Attack precision |
|---|---:|---:|---:|---:|
| Previous selected model (no Bot training) | 0.2098 | 0.15% (21/14,006) | 2.59% (1,711/65,994) | 1.21% |
| Known-Bot compact comparator | 0.4645 | 0.00% (0/14,006) | 2.60% (1,719/65,994) | 0.00% |
| Frozen selected known-Bot ensemble | 0.4102 | 0.11% (15/14,006) | 1.80% (1,185/65,994) | 1.25% |

Average precision is a ranking metric across operating thresholds, not accuracy or recall at the selected threshold. The final Bot prevalence is 17.51%. The compact comparator has the highest final average precision, while the selected ensemble has lower false positives. Selection remains unchanged because choosing the final winner after seeing this table would invalidate the holdout. The selected detector's low recall and 1.25% attack precision are not operationally useful.

The ensemble's underlying supported-class macro F1 is 0.4519 over Benign and Bot. It correctly identifies only 0.03% of Bot flows as Bot. Benign-heavy accuracy is not evidence of attack detection, and the other trained attack classes have no true support in this final capture.

## Development selection

Training used a fixed Tuesday/Wednesday sample plus the complete 2017 Friday-morning Bot capture. Cleaning and conflict resolution used training data only. Total retained training rows: **122,013**, including **1,953 Bot examples**. Calibration used a separate, re-decontaminated Monday benign sample. The Web and DDoS captures remained separate development groups; weights and thresholds had to keep benign false positives at or below 1% in each group.

| Development group | Rows | Attack recall | Macro attack recall | Benign false positives |
|---|---:|---:|---:|---:|
| web | 59,614 | 44.13% | 54.34% | 0.98% |
| ddos | 79,901 | 63.86% | 63.86% | 1.00% |

Selection examined the preregistered 70 convex combinations on a .25 grid. The winner is 50% rich Random Forest hybrid score and 50% port-free gradient-boosting hybrid score. The compact, port-free RF, and benign-only autoencoder candidates receive zero weight. No neural-network gain is claimed; the fixed-epoch autoencoder reached its epoch cap and did not improve the development selection criterion. Each underlying imputer/classifier was fitted on training only; Isolation Forest and autoencoder fitting used benign training rows only. Normalizers, combination weights, and the final threshold were learned on development data, never the official 2018 test.

Training support:

| Label | Rows |
|---|---:|
| Benign | 60,000 |
| Bot | 1,953 |
| DoS GoldenEye | 10,286 |
| DoS Hulk | 29,999 |
| DoS Slowhttptest | 5,228 |
| DoS slowloris | 5,384 |
| FTP-Patator | 5,933 |
| Heartbleed | 11 |
| SSH-Patator | 3,219 |

Rare labels such as Heartbleed still have insufficient independent support for a strong claim, even though all 11 available training examples were retained.

## Negative results preserved

1. Experiment 01's 2017 Bot baseline had a preparation-v1 test-to-training leakage path and remains exploratory.
2. Experiment 02 improved Web validation recall from 13.5% to 70.8% but failed its untouched DDoS holdout: the selected model had 22.3% recall and 13.0% benign false positives. See [its recorded final evaluation](../experiments/02/final-evaluation.json). That DDoS capture became development data only in later experiments.
3. Experiment 03 reused fixed classifiers, compared a benign-only autoencoder, and required a 1% false-positive budget across Web/DDoS/Bot-2017 development captures. Every candidate had zero Bot recall at that budget, so the run was explicitly rejected **before** opening the official 2018 test. See [its state](../experiments/03/state.json).
4. Experiment 04 fitted the known Bot class on 2017 training data and performed the single independent 2018 transfer evaluation above. No additional final-test-driven tuning was done.

## Official final data and assumptions

Source: [CSE-CIC-IDS2018 on AWS](https://registry.opendata.aws/cse-cic-ids2018/), documented by [the Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2018.html). File: `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`. Downloaded anonymously from the publisher's public S3 bucket over HTTPS; a timed-out transfer was resumed using validated, ETag-conditional byte ranges. Final size: 352,368,373 bytes. SHA-256: `d96f38e7496aba83475031e6fb8c6fdf1abf6aa1b71325a917798f3c7de93de1`. Only the header was inspected for the fixed schema adapter before the final gate opened; no feature distribution or label value selected the model.

The fixed adapter maps corresponding CICFlowMeter-V3 names and nominal units into the 40 raw measurements. Protocol, timestamps, identifiers, filenames, and labels are excluded from predictors. Matching names and units do not prove identical feature semantics across extractor versions; this transfer benchmark is conditional on that mapping. All 1,048,575 source rows passed the fixed base contract. Enriched missing-window sentinels are imputed using training-fitted values, not target statistics.

The label-independent final sampler removed 495 occurrences matching development feature vectors and 224,453 repeated final vectors, leaving 823,627 eligible unique vectors. It selected the smallest 80,000 seeded hash priorities without balancing classes. Feature-vector matching can remove legitimate repeated traffic and is not an authenticated connection/session identifier; the resulting prevalence and performance describe this prepared population, not a real operating network. Source hashes identify exact bytes but do not certify dataset labels or extraction correctness.

Bot labels are present in 2017 classifier training. The final is a new Bot capture/environment from 2018, **not an unseen attack-family or zero-day benchmark**. There is one final capture, so independent-session uncertainty cannot be estimated from flow counts alone.

## Running and next valid work

The updated local package includes `models/sentinel-v5.joblib` and a label-free enriched example CSV. Run `start.cmd`; the launcher loads the selected research artifact and shows its failed final detection status. Import `data/example-enriched-flows.csv` to inspect actual inference. The hosted Site remains a synthetic browser demo; it does not run Python.

See [the final training protocol](EXPERIMENT_04_PROTOCOL.md) for reproduction. The complete [model record](../models/sentinel-v5.json), [development comparison](../experiments/04/development-comparison.json), and [final evaluation](../experiments/04/final-evaluation.json) retain all outcomes and hashes. Frozen selected artifact SHA-256: `a1a37e9361c0c9fb11369db8d6bdd6f73083e865b2ccd7724b73ce2213296b8d`. The deployed copy adds final metrics and a research-only quality notice; its model parameters and decision threshold are unchanged. Deployed artifact SHA-256: `86b268bba9ef074b3eeec6acfee63687aa91496621e992a3ea3aeba63f1c4b58`.

Further improvements may investigate extractor semantics, richer connection/host behavior, or calibration using a separate earlier target-environment benign capture. Those choices must be validated on development data with another untouched final capture. The 2018 result above is now exposed and cannot be reused as a fresh final score after such changes. Do not lower the threshold using its labels, report a random row split as independent transfer, or advertise reliable Bot/zero-day protection from this run.

Citation: A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018), accessed 29 November 2026 from https://registry.opendata.aws/cse-cic-ids2018/. Dataset context: Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.
