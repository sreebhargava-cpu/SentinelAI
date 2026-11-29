import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import pytest

from sentinel.dataset import synthetic
from sentinel.rich_features import EXTRA_SPECS, RAW_FEATURES, canonical_rich, model_matrix
from sentinel.research_data import prepare_role
from sentinel.research_model import CANDIDATES, ResearchEngine, choose_threshold
from sentinel.research import CAPTURES, fit_experiment, evaluate_frozen
from sentinel.engine import Engine


def rich_sample(count,seed):
    data=synthetic(count,seed=seed)
    rng=np.random.default_rng(seed)
    for name,(_,_,minimum,maximum) in EXTRA_SPECS.items():
        data[name]=rng.uniform(max(0,minimum),min(1000,maximum),count)
    data.loc[data.label.ne('Benign'),'fwd_length_std']*=3
    data.loc[data.index[::11],'init_window_bwd']=np.nan
    return data


def test_rich_contract_and_deterministic_ratios():
    frame=rich_sample(30,1)
    cleaned,_,missing=canonical_rich(frame)
    assert len(cleaned)==30 and missing['init_window_bwd']>0
    assert model_matrix(cleaned,'rich').shape==(30,46)
    assert model_matrix(cleaned,'rich_no_port').shape==(30,45)
    with pytest.raises(ValueError,match='requires column'):
        canonical_rich(frame.drop(columns=['idle_mean_ms']))


def test_threshold_respects_strict_false_positive_budget_with_ties():
    benign=np.array([0]*97+[1]*3)
    threshold=choose_threshold(benign,.01)
    assert threshold==1
    assert (benign>threshold).mean()<=.01
    for budget in [0,.01,.1]:
        scores=np.arange(1000)/1000
        assert (scores>choose_threshold(scores,budget)).mean()<=budget


def test_later_role_labels_do_not_change_training_rows(tmp_path):
    train=rich_sample(100,2); test=rich_sample(50,3)
    conflict=train.iloc[[0]].copy(); conflict['label']='Unseen test annotation'
    test=pd.concat([test,conflict],ignore_index=True)
    a=tmp_path/'train-source.csv';b=tmp_path/'test-source.csv'
    train.to_csv(a,index=False);test.to_csv(b,index=False)
    prepare_role([a],'train',tmp_path/'train.csv',tmp_path/'index.sqlite3',benign_cap=100,attack_cap=100)
    original=(tmp_path/'train.csv').read_bytes()
    report=prepare_role([b],'final',tmp_path/'test.csv',tmp_path/'index.sqlite3')
    assert original==(tmp_path/'train.csv').read_bytes()
    assert report['overlap_removed']>=1


def test_validation_and_evaluation_cannot_refit_preprocessing():
    train=rich_sample(300,4); cal=rich_sample(100,5);cal['label']='Benign'
    valid=rich_sample(100,6)
    engine=ResearchEngine.fit(train,cal,CANDIDATES[1],trees=12)
    classifier_hash=joblib.hash(engine.artifact['classifier'])
    isolation_hash=joblib.hash(engine.artifact['isolation'])
    engine.select_threshold(valid)
    test=rich_sample(100,7);test['fwd_length_std']=1e7
    engine.evaluate(test)
    assert classifier_hash==joblib.hash(engine.artifact['classifier'])
    assert isolation_hash==joblib.hash(engine.artifact['isolation'])
    with pytest.raises(ValueError,match='enriched'):
        engine.predict([train.iloc[0][['duration_ms','fwd_packets']].to_dict()])


def test_rich_artifact_api_contract_and_csv_roundtrip(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel.app import create_app
    train=rich_sample(250,11);cal=rich_sample(100,12);cal['label']='Benign'
    valid=rich_sample(100,13)
    engine=ResearchEngine.fit(train,cal,CANDIDATES[1],trees=10)
    engine.select_threshold(valid)
    path=tmp_path/'rich.joblib';engine.save(path)
    assert isinstance(Engine.load(path),ResearchEngine)
    with TestClient(create_app(path,tmp_path/'events.sqlite3')) as client:
        contract=client.get('/api/contract').json()
        assert contract['requires_enriched'] is True
        assert len(contract['required_features'])==40
        base={name:float(train.iloc[0][name]) for name in ['duration_ms','fwd_packets','bwd_packets','fwd_bytes','bwd_bytes',
             'packet_length_mean','iat_mean_ms','syn_count','rst_count','dst_port']}
        assert client.post('/api/predict',json={'flows':[base]}).status_code==422
        assert client.post('/api/replay',json={'count':5}).status_code==422
        sample=valid.iloc[:5]
        response=client.post('/api/import',content=sample.to_csv(index=False),headers={'Content-Type':'text/csv'})
        assert response.status_code==200,response.text
        assert len(response.json())==5
        assert all(row['provenance'].startswith('CIC-IDS2017') for row in response.json())
        assert [row['src_ip'] for row in response.json()]==sample.src_ip.tolist()
        invalid=sample.drop(columns=['idle_mean_ms'])
        assert client.post('/api/import',content=invalid.to_csv(index=False)).status_code==422
        assert len(client.get('/api/events').json())==5


def test_missing_configured_model_is_not_replaced_by_demo(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel.app import create_app
    path=tmp_path/'not-trained.joblib'
    with pytest.raises(RuntimeError,match='Configured model artifact is missing'):
        with TestClient(create_app(path,tmp_path/'events.sqlite3')):
            pass
    assert not path.exists()


def test_port_free_model_predictions_ignore_port_and_metadata():
    train=rich_sample(250,61);cal=rich_sample(100,62);cal['label']='Benign'
    validation=rich_sample(100,63)
    engine=ResearchEngine.fit(train,cal,CANDIDATES[2],trees=10)
    engine.select_threshold(validation)
    original=validation[RAW_FEATURES].iloc[[1]].to_dict('records')[0]
    changed={**original,'dst_port':65535,'src_ip':'different-metadata','capture_file':'not-a-predictor'}
    predictions=engine.predict([original,changed])
    assert predictions[0]['hybrid_score']==predictions[1]['hybrid_score']
    assert predictions[0]['confidence']==predictions[1]['confidence']
    assert predictions[0]['prediction']==predictions[1]['prediction']


def test_frozen_final_capture_cannot_be_evaluated_twice(tmp_path,monkeypatch):
    raw=tmp_path/'raw';raw.mkdir()
    for i,(role,names) in enumerate(CAPTURES.items()):
        for j,name in enumerate(names):
            data=rich_sample(180,20+i*4+j)
            if role=='calibration':data['label']='Benign'
            data.to_csv(raw/name,index=False)
    run=tmp_path/'run'
    freeze=fit_experiment(raw,run,trees=8,boost_iterations=5,benign_cap=100,attack_cap=100,
                         calibration_limit=120,validation_limit=120,final_limit=120)
    assert not (run/'final.csv').exists()
    monkeypatch.setattr('sentinel.research.prediction_code_hashes',lambda:{'changed':'code'})
    with pytest.raises(ValueError,match='code changed'):
        evaluate_frozen(raw,run,tmp_path/'tampered.joblib')
    assert not (run/'final.csv').exists()
    monkeypatch.undo()
    output=tmp_path/'deployed.joblib'
    result=evaluate_frozen(raw,run,output)
    assert result['selected']==freeze['selected']
    assert result['selection_changed_after_test'] is False
    with pytest.raises(ValueError,match='not previously evaluated'):
        evaluate_frozen(raw,run,output)


def test_xgboost_candidate_fits_and_predicts(tmp_path):
    train=rich_sample(100,55); cal=rich_sample(50,56); cal['label']='Benign'
    valid=rich_sample(50,57)
    xgb_candidate=next(c for c in CANDIDATES if c['classifier']=='xgboost')
    engine=ResearchEngine.fit(train,cal,xgb_candidate,boost_iterations=5)
    metrics=engine.select_threshold(valid,.05)
    assert 0<=metrics['recall']<=1
    assert 0<=metrics['benign_false_positive_rate']<=0.05
    path=tmp_path/'xgb.joblib'
    engine.save(path)
    loaded=Engine.load(path)
    assert isinstance(loaded,ResearchEngine)
    assert loaded.artifact['metadata']['classifier_name']=='xgboost'


def test_feature_versions_preserve_legacy_ratios_and_zero_counts():
    from sentinel.rich_features import FEATURE_SETS
    frame=rich_sample(3,91)
    frame['fwd_packets']=[1,0,9];frame['bwd_packets']=[1,0,1]
    frame['fwd_bytes']=[10,0,90];frame['bwd_bytes']=[10,0,10]
    old=model_matrix(frame,'rich',1);new=model_matrix(frame,'rich',2)
    column=FEATURE_SETS['rich'].index('fwd_packet_fraction')
    np.testing.assert_allclose(old[:,column],[1/3,0,9/11])
    np.testing.assert_allclose(new[:,column],[.5,0,.9])
    np.testing.assert_array_equal(model_matrix(frame,'rich'),old)
    assert np.isfinite(new[:,column]).all()
    with pytest.raises(ValueError,match='Unsupported feature transform'):
        model_matrix(frame,'rich',99)


def test_unversioned_artifacts_dispatch_legacy_transform_after_loading(tmp_path,monkeypatch):
    train=rich_sample(160,92);cal=rich_sample(50,93);cal['label']='Benign'
    engine=ResearchEngine.fit(train,cal,CANDIDATES[1],trees=5)
    assert engine.artifact['metadata'].pop('feature_transform_version')==2
    path=tmp_path/'unversioned.joblib';engine.save(path)
    seen=[]
    def recording_matrix(frame,feature_set,transform_version=1):
        seen.append(transform_version)
        return model_matrix(frame,feature_set,transform_version)
    monkeypatch.setattr('sentinel.research_model.model_matrix',recording_matrix)
    loaded=Engine.load(path);loaded.select_threshold(cal)
    loaded.predict(train[RAW_FEATURES].head(3).to_dict('records'))
    assert seen and set(seen)=={1}


def test_xgboost_weights_are_training_only_and_estimator_is_classifier(monkeypatch):
    from sklearn.base import is_classifier,clone
    from sklearn.utils.class_weight import compute_sample_weight
    from sentinel.research_model import WrappedXGB
    assert is_classifier(clone(WrappedXGB()))
    captured=[];original=WrappedXGB.fit
    def record(self,X,y,sample_weight=None):
        captured.append(np.asarray(sample_weight).copy())
        return original(self,X,y,sample_weight=sample_weight)
    monkeypatch.setattr(WrappedXGB,'fit',record)
    train=rich_sample(180,94);cal=rich_sample(50,95);cal['label']='Benign'
    spec=next(c for c in CANDIDATES if c['classifier']=='xgboost')
    engine=ResearchEngine.fit(train,cal,spec,trees=5,boost_iterations=3)
    np.testing.assert_array_equal(captured[0],compute_sample_weight('balanced',train.label))
    assert len(np.unique(captured[0]))>1
    engine.select_threshold(cal);engine.evaluate(rich_sample(30,96))
    assert len(captured)==1
    assert 'xgboost' in engine.artifact['metadata']['library_versions']
    assert engine.artifact['metadata']['feature_transform_version']==2
