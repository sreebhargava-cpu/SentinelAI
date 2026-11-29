"""Benign-only bottleneck reconstruction candidate; no target-domain fitting."""
import copy
import numpy as np
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer,StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.neural_network import MLPRegressor
from .research_model import ResearchEngine,empirical_percentile
from .rich_features import model_matrix,log_transform


class AutoencoderEngine(ResearchEngine):
    @classmethod
    def fit_benign(cls,train,calibration,reference_classifier,iterations=60):
        if not calibration.label.eq('Benign').all():
            raise ValueError('Calibration must be benign only.')
        transform_version=reference_classifier.artifact['metadata'].get('feature_transform_version',1)
        matrix=model_matrix(train.loc[train.label.eq('Benign')],'rich_no_port',transform_version)
        transform=Pipeline([('log',FunctionTransformer(log_transform)),
            ('imputer',SimpleImputer(strategy='median',add_indicator=True,keep_empty_features=True)),('scale',StandardScaler())])
        encoded=transform.fit_transform(matrix)
        effective_batch=min(256, len(encoded))
        network=MLPRegressor(hidden_layer_sizes=(32,8,32),activation='relu',solver='adam',batch_size=effective_batch,
            max_iter=iterations,early_stopping=False,learning_rate_init=.001,tol=1e-4,n_iter_no_change=8,random_state=42)
        network.fit(encoded,encoded)
        cal_matrix=model_matrix(calibration,'rich_no_port',transform_version);cal_encoded=transform.transform(cal_matrix)
        errors=np.mean((network.predict(cal_encoded)-cal_encoded)**2,axis=1)
        reference=np.sort(errors);center=float(np.median(reference));scale=max(float(np.quantile(reference,.99)-center),1e-6)
        meta=copy.deepcopy(reference_classifier.artifact['metadata'])
        meta.update(name='benign_autoencoder',classifier_name='reference_hgb_plus_autoencoder',
            reconstruction_architecture=[encoded.shape[1],32,8,32,encoded.shape[1]],
            reconstruction_iterations=int(network.n_iter_),reconstruction_training_loss=float(network.loss_),
            reconstruction_training_rows=len(encoded),reconstruction_stopping='Fixed maximum epochs or training-loss plateau; no internal validation partition.')
        return cls(dict(engine_type='benign_autoencoder',transform=transform,network=network,error_reference=reference,
            error_center=center,error_scale=scale,classifier=reference_classifier.artifact['classifier'],feature_set='rich_no_port',
            baseline=reference_classifier.artifact['baseline'],spread=reference_classifier.artifact['spread'],threshold=None,metadata=meta))

    def components(self,frame):
        matrix=model_matrix(frame,'rich_no_port',self.artifact['metadata'].get('feature_transform_version',1));encoded=self.artifact['transform'].transform(matrix)
        error=np.mean((self.artifact['network'].predict(encoded)-encoded)**2,axis=1)
        score=(error-self.artifact['error_center'])/self.artifact['error_scale']
        # Keep nonnegative component scores to define a stable convex mixture.
        score=np.maximum(score,0)
        anomaly=empirical_percentile(self.artifact['error_reference'],error)
        probabilities=self.artifact['classifier'].predict_proba(matrix)
        return score,anomaly,probabilities
