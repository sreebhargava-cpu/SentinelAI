# Improving SentinelAI without leaking evaluation information

## Audit finding and correction

Preparation v1 put training and test vectors into a shared index and marked any conflicting labels as unusable. A test label could therefore remove a training vector. The first CIC experiment is an exploratory baseline with known test-to-training leakage; preserve its results for audit, not as independent evaluation evidence.

Preparation v2 only checks conflicting labels among training rows. Test matches against the training feature index are excluded without looking at test labels; repeated test vectors retain their first occurrence independent of later labels. Regression tests change test labels and test features and require exactly identical prepared training-file bytes. A separate test checks that changing a later duplicate test label cannot remove evaluation features. These tests address the identified path; they do not certify capture independence or all possible leakage.

## Freeze a protocol before the next experiment

Choose capture/session boundaries before feature selection or model fitting. Keep related flows from the same connection, host activity window, or attack session together. Prefer chronological evaluation for future-traffic claims. With only day-labelled machine-learning CSVs and no connection identifiers or timestamps, the present archive cannot establish connection/session separation beyond its declared files. Obtain the corresponding metadata when stronger grouping is required.

Use training captures for learning model parameters. Use a separate validation capture or grouped, forward-looking folds to choose feature subsets, models, hyperparameters, and thresholds. Keep a separate benign calibration partition for the anomaly reference. Reserve an independent final capture for one assessment after the choices are frozen. Overlapping windows and temporally adjacent flows may need a gap when designing folds; random row splits do not establish independence.

Friday morning has already been inspected and may guide exploratory research only. The remaining unsampled rows from that same capture are not automatically an independent replacement. To claim improved unseen-Bot detection, acquire another independent Bot capture with compatible feature definitions. Holding out another attack family in an unused capture answers a different question and should be labelled accordingly. Once a final test result drives another design decision, that dataset is part of development rather than a fresh final test.

## Fit every learned operation in its training fold

Deterministic unit conversion and fixed schema constraints may be applied consistently everywhere. Fit imputation values, clipping limits inferred from data, scaling, encoding vocabularies, feature selection, PCA, autoencoders, probability calibration, and other learned transformations using the designated training/calibration partition only. Put fitted preprocessing and estimators inside a scikit-learn Pipeline for cross-validation. Apply resampling or oversampling only inside the training fold; preserve validation/test class distributions. Isolation Forest and any benign-only autoencoder must fit benign training examples only.

Exclude labels and label-derived columns from features. Do not treat filenames, capture dates, Flow IDs, or raw IP addresses as attack predictors. Ports may be legitimate predictors but can encode laboratory setup; compare a predeclared port-free variant on validation data. Any window/host statistic must use information available by prediction time, without future packets or outcomes.

## Improve candidate models on validation data

Start with richer packet-length, interarrival, directionality, active/idle, and flag statistics already supported by the raw dataset, after checking their extraction semantics and availability at the chosen prediction time. Do not assume all raw columns are trustworthy or useful. Keep adequate training support for rare labels: the first uniform sample retained only one Heartbleed row. Training-only stratified sampling or class weights can address that issue without balancing the test set; one surviving example cannot establish performance.

Compare Random Forest, a gradient-boosted tree baseline, and the existing Isolation Forest under the same fixed folds and feature contracts. Evaluate an autoencoder only as another candidate. Extra model complexity is not evidence of improved generalisation. Hold attack families out of training in development experiments; use different validation attack families from the final unseen-family test when possible.

Choose the operating threshold using validation/calibration information. For example, preregister a target benign false-positive rate of at most 1% and compare attack recall at that target on validation data. The 1% value is an experiment-design choice, not a universal operational requirement. Freeze the selected threshold before the final test; final-test false positives may exceed the target under distribution shift.

## Report the right outcomes

Report recall by attack family, benign false-positive rate, precision, PR-AUC when applicable, confusion matrices, class counts, and uncertainty that respects capture/session dependence. Separate known-attack classification from unseen-attack detection. A test containing only benign and unseen Bot cannot establish known-attack multiclass performance. Natural attack prevalence strongly affects precision. Also document which records were removed by cleaning and deduplication, because feature-vector matching can remove legitimate repeated patterns.

Retain source hashes, split manifests, grouping assumptions, seeds, library versions, threshold-selection records, and every attempted experiment. Hashes support reproducibility, not independence or authenticity. Report negative results and resist choosing a favourable seed or final test after examining outcomes.

References: [scikit-learn leakage guidance](https://scikit-learn.org/stable/common_pitfalls.html), [grouped and temporal evaluation](https://scikit-learn.org/stable/modules/cross_validation.html), [threshold tuning](https://scikit-learn.org/stable/modules/classification_threshold.html).
