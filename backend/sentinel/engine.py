from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import platform
from importlib.metadata import version
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, f1_score, confusion_matrix, precision_recall_fscore_support
from .schema import FEATURES

class Engine:
    def __init__(self, artifact):
        self.artifact = artifact

    @classmethod
    def train(cls, train, test=None, holdout=None, provenance='synthetic', seed=42):
        independent_test = test is not None
        if test is None:
            train, test = train_test_split(train, test_size=.25, stratify=train.label, random_state=seed)
            split = 'stratified random split (not a temporal generalisation benchmark)'
        else:
            split = 'explicit train/test files; verify these represent independent capture sessions'
        train = train.copy(); test = test.copy()
        if holdout:
            if holdout == 'Benign': raise ValueError('Benign cannot be the held-out attack.')
            # For a random smoke test, recover held-out rows from the training partition.
            # Explicit capture splits retain their original evaluation boundary.
            if not independent_test:
                test = __import__('pandas').concat([test, train[train.label.eq(holdout)]], ignore_index=True)
            train = train[train.label.ne(holdout)]
            if not test.label.eq(holdout).any(): raise ValueError('Held-out label is absent from the dataset.')
        if train.label.nunique() < 2: raise ValueError('Training needs benign and at least one attack class.')
        benign = train[train.label.eq('Benign')]
        if len(benign) < 40: raise ValueError('At least 40 benign training rows are required.')
        fit_benign, calibration = train_test_split(benign, test_size=.25, random_state=seed)
        forest = RandomForestClassifier(n_estimators=140,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=-1,random_state=seed)
        forest.fit(np.log1p(train[FEATURES].to_numpy(dtype=float)),train.label)
        isolation = IsolationForest(n_estimators=140,contamination='auto',random_state=seed,n_jobs=-1)
        isolation.fit(np.log1p(fit_benign[FEATURES].to_numpy(dtype=float)))
        reference = np.sort(-isolation.score_samples(np.log1p(calibration[FEATURES].to_numpy(dtype=float))))
        baseline = np.median(fit_benign[FEATURES].to_numpy(dtype=float),axis=0)
        spread = np.maximum(np.subtract(*np.percentile(fit_benign[FEATURES].to_numpy(dtype=float),[75,25],axis=0)),1)
        meta = dict(provenance=provenance, trained_at=datetime.now(timezone.utc).isoformat(),seed=seed,
            train_rows=len(train),test_rows=len(test),benign_fit_rows=len(fit_benign),calibration_rows=len(calibration),
            classes=forest.classes_.tolist(),features=FEATURES,holdout=holdout,split=split,anomaly_threshold=.98,
            explanation_method='Benign median/IQR deviations; not SHAP',
            runtime_python=platform.python_version(),
            library_versions={name:version(name) for name in ['scikit-learn','numpy','pandas','joblib']},
            fingerprint=hashlib.sha256(train[FEATURES+['label']].to_csv(index=False).encode()).hexdigest())
        engine = cls(dict(forest=forest,isolation=isolation,reference=reference,baseline=baseline,spread=spread,metadata=meta))
        pred = forest.predict(np.log1p(test[FEATURES].to_numpy(dtype=float)))
        known = test.label.isin(forest.classes_).to_numpy()
        names=forest.classes_.tolist()
        meta['metrics'] = dict(known_macro_f1=float(f1_score(test.label[known],pred[known],average='macro',zero_division=0)) if known.any() else None,
            known_test_rows=int(known.sum()),classification_report=classification_report(test.label[known],pred[known],zero_division=0,output_dict=True) if known.any() else {},
            confusion_labels=names,confusion_matrix=confusion_matrix(test.label[known],pred[known],labels=names).tolist())
        all_anomalies=engine.anomaly(test[FEATURES].to_numpy(dtype=float))
        hybrid=(pred!='Benign') | (all_anomalies>=.98)
        actual=test.label.ne('Benign').to_numpy()
        precision,recall,f1,_=precision_recall_fscore_support(actual,hybrid,average='binary',zero_division=0)
        metrics=meta['metrics']
        metrics['known_classes_in_test']=sorted(test.label[known].unique().tolist())
        metrics['unseen_label_counts']={str(label):int(count) for label,count in test.label[~known].value_counts().items()}
        metrics['hybrid_binary']=dict(precision=float(precision),recall=float(recall),f1=float(f1),
            confusion_labels=['Benign','Attack'],confusion_matrix=confusion_matrix(actual,hybrid,labels=[False,True]).tolist(),
            benign_false_positive_rate=float(hybrid[~actual].mean()) if (~actual).any() else None)
        metrics['per_attack_detection']={}
        for label in sorted(test.label.unique()):
            mask=test.label.eq(label).to_numpy()
            if label!='Benign':
                metrics['per_attack_detection'][str(label)]=dict(rows=int(mask.sum()),known_to_classifier=label in names,
                    anomaly_recall=float((all_anomalies[mask]>=.98).mean()),hybrid_recall=float(hybrid[mask].mean()))
        if holdout:
            unseen = test[test.label.eq(holdout)]
            scores=engine.anomaly(unseen[FEATURES].to_numpy(dtype=float))
            meta['metrics']['unseen_anomaly_recall']=float(np.mean(scores>=.98))
            meta['metrics']['unseen_rows']=len(unseen)
        benign_test=test[test.label.eq('Benign')]
        meta['metrics']['benign_anomaly_false_positive_rate']=float(np.mean(engine.anomaly(benign_test[FEATURES].to_numpy(dtype=float))>=.98)) if len(benign_test) else None
        return engine

    def anomaly(self, values):
        raw=-self.artifact['isolation'].score_samples(np.log1p(values))
        ref=self.artifact['reference']
        return np.searchsorted(ref,raw,side='right')/len(ref)

    def predict(self, flows):
        values=np.array([[f[c] for c in FEATURES] for f in flows],dtype=float)
        probs=self.artifact['forest'].predict_proba(np.log1p(values))
        anomalies=self.anomaly(values)
        classes=self.artifact['forest'].classes_
        benign_idx=list(classes).index('Benign')
        output=[]
        for i, flow in enumerate(flows):
            confidence=float(probs[i].max()); known=str(classes[probs[i].argmax()])
            anomaly=float(anomalies[i]); attack_probability=1-float(probs[i][benign_idx])
            unknown=known=='Benign' and anomaly>=.98
            flagged=known!='Benign' or unknown
            risk=int(round(100*max(attack_probability, .55+.4*anomaly if unknown else .2*anomaly)))
            severity='critical' if risk>=90 else 'high' if risk>=70 else 'medium' if flagged else 'low'
            deviations=np.abs(values[i]-self.artifact['baseline'])/self.artifact['spread']
            order=np.argsort(deviations)[::-1][:3]
            reasons=[dict(feature=FEATURES[j],value=float(values[i,j]),baseline=round(float(self.artifact['baseline'][j]),3),
                deviation=round(float(deviations[j]),2),direction='above' if values[i,j]>=self.artifact['baseline'][j] else 'below') for j in order]
            output.append(dict(**flow,prediction='Unknown anomaly' if unknown else known,known_prediction=known,
                confidence=round(confidence,4),anomaly_score=round(anomaly,4),risk=risk,severity=severity,
                flagged=flagged,reasons=reasons,status='open',label=None,source='ml-api',provenance=self.artifact['metadata']['provenance']))
        return output

    def save(self,path):
        path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
        joblib.dump(self.artifact,path)
        path.with_suffix('.json').write_text(json.dumps(self.artifact['metadata'],indent=2),encoding='utf-8')

    @classmethod
    def load(cls,path):
        # Only load artifacts that you trained yourself; joblib is executable serialization.
        artifact=joblib.load(path)
        if artifact.get('engine_type')=='robust_v4':
            from .robust import RobustEngine
            return RobustEngine(artifact)
        if artifact.get('engine_type')=='research_v3':
            from .research_model import ResearchEngine
            return ResearchEngine(artifact)
        return cls(artifact)
