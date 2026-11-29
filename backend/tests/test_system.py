import json
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sentinel.app import create_app
from sentinel.dataset import normalize, synthetic
from sentinel.engine import Engine
from sentinel.schema import FEATURES

@pytest.fixture(scope='module')
def trained(tmp_path_factory):
    folder=tmp_path_factory.mktemp('model')
    engine=Engine.train(synthetic(1200),holdout='Botnet')
    path=folder/'test.joblib'; engine.save(path)
    return engine,path

def test_holdout_is_excluded_and_evaluated(trained):
    engine,_=trained
    meta=engine.artifact['metadata']
    assert 'Botnet' not in meta['classes']
    assert meta['metrics']['unseen_rows']>0
    assert 0<=meta['metrics']['unseen_anomaly_recall']<=1
    assert meta['calibration_rows']>0
    assert meta['metrics']['per_attack_detection']['Botnet']['known_to_classifier'] is False
    assert meta['metrics']['unseen_label_counts']['Botnet']==meta['metrics']['unseen_rows']
    assert sum(map(sum,meta['metrics']['hybrid_binary']['confusion_matrix']))==meta['test_rows']

def test_benign_only_anomaly_reference(trained):
    engine,_=trained
    data=synthetic(150,seed=77)
    pred=engine.predict(data.drop(columns='label').to_dict('records'))
    assert len(pred)==150
    assert all(0<=p['risk']<=100 and 0<=p['anomaly_score']<=1 for p in pred)
    benign=np.mean([p['anomaly_score'] for p,l in zip(pred,data.label) if l=='Benign'])
    dos=np.mean([p['anomaly_score'] for p,l in zip(pred,data.label) if l=='DoS'])
    assert dos>benign  # A useful smoke test on this intentionally separable toy generator.

def test_explicit_capture_boundary_is_preserved():
    train=synthetic(800,seed=42); test=synthetic(200,seed=88)
    engine=Engine.train(train,test,holdout='Botnet')
    meta=engine.artifact['metadata']
    assert meta['test_rows']==len(test)
    assert meta['metrics']['unseen_rows']==int(test.label.eq('Botnet').sum())
    assert 'Botnet' not in meta['classes']

def test_cic_units_and_whitespace():
    row=synthetic(1).drop(columns='label')
    row=row.rename(columns={'duration_ms':' Flow Duration','iat_mean_ms':' Flow IAT Mean'})
    row[' Flow Duration']=1000;row[' Flow IAT Mean']=2000
    clean=normalize(row)
    assert clean.duration_ms.iloc[0]==1
    assert clean.iat_mean_ms.iloc[0]==2

@pytest.mark.parametrize('value',[np.nan,np.inf,-1])
def test_invalid_features_rejected(value):
    row=synthetic(1);row.loc[0,'duration_ms']=value
    with pytest.raises(ValueError): normalize(row)

def test_api_workflow_and_persistence(trained,tmp_path):
    _,path=trained;db=tmp_path/'events.sqlite3'
    with TestClient(create_app(path,db)) as client:
        assert client.get('/api/health').json()['mode']=='ml-api'
        assert client.get('/api/events').json()==[]
        rows=client.post('/api/replay',json={'count':12})
        assert rows.status_code==200
        event=rows.json()[0]
        assert client.patch(f"/api/events/{event['id']}",json={'status':'resolved','label':'Benign'}).status_code==200
        assert client.get('/api/feedback').json()[0]['label']=='Benign'
        assert client.patch('/api/events/999999',json={'status':'open'}).status_code==404
        assert client.get('/api/missing').status_code==404
        flows=synthetic(3).drop(columns='label')
        assert client.post('/api/predict',json={'flows':flows.to_dict('records')}).status_code==200
        feature_only=flows[FEATURES].iloc[[0]].to_dict('records')
        assert client.post('/api/predict',json={'flows':feature_only}).json()[0]['protocol']=='OTHER'
        response=client.post('/api/import',content=flows.to_csv(index=False),headers={'Content-Type':'text/csv'})
        assert response.status_code==200 and len(response.json())==3
        assert client.post('/api/import',content='bad\n1').status_code==422
        assert client.post('/api/import',content=b'x'*2000001).status_code==413
        assert client.post('/api/predict',json={'flows':[{'duration_ms':-1}]}).status_code==422
    with TestClient(create_app(path,db)) as client:
        assert len(client.get('/api/events').json())==19
        assert client.get('/api/feedback').json()[0]['status']=='resolved'

def test_deterministic_training_fingerprint(trained):
    engine,_=trained
    other=Engine.train(synthetic(1200),holdout='Botnet')
    assert engine.artifact['metadata']['fingerprint']==other.artifact['metadata']['fingerprint']
    assert engine.artifact['metadata']['metrics']==other.artifact['metadata']['metrics']
