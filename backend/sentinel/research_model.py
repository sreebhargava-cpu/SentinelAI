"""Fitted pipelines and a decision threshold chosen without final-test access."""
from datetime import datetime, timezone
from importlib.metadata import version
import hashlib
import platform
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier, IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support
from .engine import Engine
from .schema import FEATURES
from .rich_features import RAW_FEATURES, FEATURE_SETS, model_matrix, log_transform, FEATURE_TRANSFORM_VERSION

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False


class WrappedXGB(ClassifierMixin, BaseEstimator):
    def __init__(self, n_estimators=150, max_depth=6, learning_rate=0.08, subsample=0.8, colsample_bytree=0.8, random_state=42):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate
        self.subsample = subsample
        self.colsample_bytree = colsample_bytree
        self.random_state = random_state

    def fit(self, X, y, sample_weight=None):
        self.classes_, y_enc = np.unique(y, return_inverse=True)
        self.clf_ = xgb.XGBClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            learning_rate=self.learning_rate,
            subsample=self.subsample,
            colsample_bytree=self.colsample_bytree,
            random_state=self.random_state,
            eval_metric='mlogloss' if len(self.classes_) > 2 else 'logloss',
            tree_method='hist',
            n_jobs=-1
        )
        self.clf_.fit(X, y_enc, sample_weight=sample_weight)
        return self

    def predict(self, X):
        return self.classes_[self.clf_.predict(X)]

    def predict_proba(self, X):
        return self.clf_.predict_proba(X)


CANDIDATES = [
    dict(name='compact_rf_if',feature_set='compact',classifier='random_forest'),
    dict(name='rich_rf_if',feature_set='rich',classifier='random_forest'),
    dict(name='rich_no_port_rf_if',feature_set='rich_no_port',classifier='random_forest'),
    dict(name='rich_no_port_hgb_if',feature_set='rich_no_port',classifier='hist_gradient_boosting'),
    dict(name='rich_no_port_xgb_if',feature_set='rich_no_port',classifier='xgboost'),
    dict(name='rich_xgb_if',feature_set='rich',classifier='xgboost'),
]


def empirical_percentile(reference, values):
    return np.searchsorted(reference,values,side='right')/len(reference)


def choose_threshold(benign_scores, false_positive_budget=.01):
    scores=np.sort(np.asarray(benign_scores,dtype=float))[::-1]
    if not len(scores): raise ValueError('Validation needs benign examples for threshold selection.')
    if not 0<=false_positive_budget<1: raise ValueError('False-positive budget must be in [0,1).')
    allowed=int(np.floor(false_positive_budget*len(scores)))
    # Decisions use strictly greater than this threshold, making ties conservative.
    return float(scores[min(allowed,len(scores)-1)])


def detection_metrics(labels,scores,threshold,known_classes=()):
    labels=np.asarray(labels,dtype=str); truth=labels!='Benign'; predicted=np.asarray(scores)>threshold
    precision,recall,f1,_=precision_recall_fscore_support(truth,predicted,average='binary',zero_division=0)
    per_attack={label:dict(rows=int((labels==label).sum()),recall=float(predicted[labels==label].mean()),
                known_to_classifier=label in known_classes) for label in sorted(set(labels)-{'Benign'})}
    macro=float(np.mean([item['recall'] for item in per_attack.values()])) if per_attack else None
    return dict(rows=len(labels),label_counts={label:int((labels==label).sum()) for label in sorted(set(labels))},
        precision=float(precision),recall=float(recall),f1=float(f1),macro_attack_recall=macro,
        benign_false_positive_rate=float(predicted[~truth].mean()) if (~truth).any() else None,
        average_precision=float(average_precision_score(truth,scores)) if truth.any() and (~truth).any() else None,
        confusion_labels=['Benign','Attack'],confusion_matrix=confusion_matrix(truth,predicted,labels=[False,True]).tolist(),
        per_attack=per_attack,threshold=float(threshold),decision_rule='score > threshold')


class ResearchEngine(Engine):
    @classmethod
    def fit(cls,train,calibration,spec,*,seed=42,trees=140,boost_iterations=150):
        if train.label.nunique()<2 or train.label.eq('Benign').sum()<40:
            raise ValueError('Training requires benign flows and at least one attack class.')
        if not calibration.label.eq('Benign').all(): raise ValueError('Calibration must be benign only.')
        feature_set=spec['feature_set']; matrix=model_matrix(train,feature_set,FEATURE_TRANSFORM_VERSION)
        cal_matrix=model_matrix(calibration,feature_set,FEATURE_TRANSFORM_VERSION)
        if spec['classifier']=='random_forest':
            estimator=RandomForestClassifier(n_estimators=trees,min_samples_leaf=2,class_weight='balanced_subsample',random_state=seed,n_jobs=-1)
        elif spec['classifier']=='xgboost':
            if not XGBOOST_AVAILABLE: raise RuntimeError('xgboost is required for this candidate.')
            estimator=WrappedXGB(n_estimators=boost_iterations,max_depth=6,learning_rate=.08,subsample=.8,colsample_bytree=.8,random_state=seed)
        elif spec['classifier']=='hist_gradient_boosting':
            estimator=HistGradientBoostingClassifier(max_iter=boost_iterations,max_leaf_nodes=31,min_samples_leaf=20,learning_rate=.07,
                l2_regularization=1,class_weight='balanced',early_stopping=False,random_state=seed)
        else:
            raise ValueError('Unknown classifier: '+spec['classifier'])
        def pipeline(model):
            return Pipeline([('log',FunctionTransformer(log_transform)),
                ('imputer',SimpleImputer(strategy='median',add_indicator=True,keep_empty_features=True)),('model',model)])
        classifier=pipeline(estimator)
        fit_options={}
        if spec['classifier']=='xgboost':
            fit_options['model__sample_weight']=compute_sample_weight('balanced',train.label)
        classifier.fit(matrix,train.label,**fit_options)
        benign=train.label.eq('Benign').to_numpy()
        isolation=pipeline(IsolationForest(n_estimators=trees,contamination='auto',random_state=seed,n_jobs=-1))
        isolation.fit(matrix[benign])
        classes=classifier.classes_.tolist(); benign_index=classes.index('Benign')
        rf_ref=np.sort(1-classifier.predict_proba(cal_matrix)[:,benign_index])
        if_ref=np.sort(-isolation.score_samples(cal_matrix))
        benign_values=matrix[benign]
        with np.errstate(invalid='ignore'):
            median=np.nanmedian(benign_values,axis=0)
            q75,q25=np.nanpercentile(benign_values,[75,25],axis=0)
        median=np.nan_to_num(median,nan=0); spread=np.maximum(np.nan_to_num(q75-q25,nan=1),1)
        required=FEATURES if feature_set=='compact' else RAW_FEATURES
        metadata=dict(engine_type='research_v3',name=spec['name'],classifier_name=spec['classifier'],
            provenance='CIC-IDS2017 (Kaggle mirror; capture experiment 02)',
            dataset_source=dict(name='chethuhn/network-intrusion-dataset',url='https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset',verification='User-supplied mirror; publisher checksum not authenticated.'),
            trained_at=datetime.now(timezone.utc).isoformat(),seed=seed,train_rows=len(train),calibration_rows=len(calibration),
            benign_fit_rows=int(benign.sum()),classes=classes,features=FEATURE_SETS[feature_set],
            raw_features_required=required,requires_enriched=feature_set!='compact',feature_set=feature_set,
            preprocessing='Fixed signed log1p; median imputation and missingness indicators fitted independently inside each training pipeline.',
            feature_transform_version=FEATURE_TRANSFORM_VERSION,
            class_balancing='training-only balanced sample weights' if spec['classifier']=='xgboost' else ('balanced_subsample' if spec['classifier']=='random_forest' else 'balanced'),
            estimator_parameters=estimator.get_params(),
            trees=trees,boost_iterations=boost_iterations,holdout='DDoS label (related DoS labels occur in training)',
            explanation_method='Training benign median/IQR deviations, not causal attribution or SHAP.',
            split='Tue/Wed training; Monday benign calibration; Thursday morning validation; Friday afternoon DDoS final capture, opened only after selection freeze.',
            fingerprint=hashlib.sha256(train[RAW_FEATURES+['label']].to_csv(index=False).encode()).hexdigest(),
            runtime_python=platform.python_version(),library_versions={name:version(name) for name in (['scikit-learn','numpy','pandas','joblib']+(['xgboost'] if spec['classifier']=='xgboost' else []))},
            evaluation_warnings=['Capture filenames provide a day-group proxy; the machine-learning CSVs do not authenticate independent sessions.',
                'The final DDoS label is absent from training, but related DoS behaviors are present. This is not proof of zero-day or unseen-family detection.',
                'Feature-vector decontamination and sampling alter the evaluated population. No improved Bot-detection claim is supported.'])
        return cls(dict(engine_type='research_v3',classifier=classifier,isolation=isolation,
            classifier_reference=rf_ref,isolation_reference=if_ref,feature_set=feature_set,
            classifier_scale=max(float(np.quantile(rf_ref,.99)),.05),
            isolation_center=float(np.median(if_ref)),isolation_scale=max(float(np.quantile(if_ref,.99)-np.median(if_ref)),1e-6),
            baseline=median,spread=spread,metadata=metadata,threshold=None))

    def components(self,frame):
        values=model_matrix(frame,self.artifact['feature_set'],self.artifact['metadata'].get('feature_transform_version',1))
        probabilities=self.artifact['classifier'].predict_proba(values)
        classes=self.artifact['classifier'].classes_.tolist()
        attack=1-probabilities[:,classes.index('Benign')]
        raw_anomaly=-self.artifact['isolation'].score_samples(values)
        anomaly_percentile=empirical_percentile(self.artifact['isolation_reference'],raw_anomaly)
        classifier_score=attack/self.artifact['classifier_scale']
        anomaly_score=(raw_anomaly-self.artifact['isolation_center'])/self.artifact['isolation_scale']
        return np.maximum(classifier_score,anomaly_score),anomaly_percentile,probabilities

    def select_threshold(self,validation,budget=.01):
        scores,_,_=self.components(validation)
        threshold=choose_threshold(scores[validation.label.eq('Benign').to_numpy()],budget)
        self.artifact['threshold']=threshold
        meta=self.artifact['metadata'];meta['decision_threshold']=threshold
        meta['validation_false_positive_budget']=budget
        meta['validation_metrics']=detection_metrics(validation.label,scores,threshold,meta['classes'])
        return meta['validation_metrics']

    def evaluate(self,frame):
        if self.artifact['threshold'] is None: raise ValueError('The validation threshold has not been frozen.')
        scores,_,_=self.components(frame)
        return detection_metrics(frame.label,scores,self.artifact['threshold'],self.artifact['metadata']['classes'])

    def predict(self,flows):
        required=self.artifact['metadata']['raw_features_required']
        for flow in flows:
            missing=[name for name in required if name not in flow]
            if missing: raise ValueError('This model requires enriched measurements: '+', '.join(missing))
        frame=pd.DataFrame(flows)
        scores,anomalies,probs=self.components(frame)
        values=model_matrix(frame,self.artifact['feature_set'],self.artifact['metadata'].get('feature_transform_version',1));classes=self.artifact['classifier'].classes_
        threshold=self.artifact['threshold']; output=[]
        for i,flow in enumerate(flows):
            flagged=bool(scores[i]>threshold); known=str(classes[probs[i].argmax()])
            risk=int(70+29*np.clip((scores[i]-threshold)/max(abs(threshold),1),0,1)) if flagged else int(30*np.clip(scores[i]/max(threshold,1),0,1))
            deviations=np.abs(values[i]-self.artifact['baseline'])/self.artifact['spread']
            eligible=np.flatnonzero(np.isfinite(deviations))
            top=eligible[np.argsort(deviations[eligible])[::-1][:3]]
            reasons=[dict(feature=self.artifact['metadata']['features'][j],value=float(values[i,j]),
                baseline=float(self.artifact['baseline'][j]),deviation=float(deviations[j]),
                direction='above' if values[i,j]>=self.artifact['baseline'][j] else 'below') for j in top]
            prediction=('Unknown anomaly' if known=='Benign' else known) if flagged else 'Benign'
            output.append(dict(**flow,prediction=prediction,known_prediction=known,confidence=float(probs[i].max()),
                anomaly_score=float(anomalies[i]),hybrid_score=float(scores[i]),risk=risk,
                severity='critical' if risk>=90 else 'high' if flagged else 'low',flagged=flagged,reasons=reasons,
                status='open',label=None,source='ml-api',provenance=self.artifact['metadata']['provenance']))
        return output
