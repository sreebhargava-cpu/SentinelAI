import copy
import json
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
from sentinel.cic2018 import HEADERS,adapt_header
from sentinel.dataset import synthetic
from sentinel.rich_features import EXTRA_SPECS,canonical_rich,RAW_FEATURES
from sentinel.research_model import CANDIDATES,ResearchEngine
from sentinel.robust import RobustEngine,score_grid
from sentinel.engine import Engine
from sentinel.research_data import prepare_role
from sentinel.fast_eval_data import prepare_evaluation
from sentinel.autoencoder import AutoencoderEngine


def sample(count,seed):
    frame=synthetic(count,seed)
    rng=np.random.default_rng(seed)
    for name in EXTRA_SPECS:frame[name]=rng.uniform(1,500,count)
    return frame


def test_fixed_2018_header_adapter_keeps_measurement_units():
    original=sample(30,2)
    from sentinel.dataset import ALIASES
    to_cic={canonical:header for header,(canonical,_) in ALIASES.items()}
    for canonical,(header,_,_,_) in EXTRA_SPECS.items():to_cic[canonical]=header
    original=original.rename(columns=to_cic)
    inverse={value:key for key,value in HEADERS.items()}
    external=original.rename(columns=inverse)
    external['Flow Duration']=1000
    clean,_,_=canonical_rich(adapt_header(external))
    assert len(clean)==30 and clean.duration_ms.eq(1).all()
    external=external.drop(columns=['Pkt Len Std'])
    with pytest.raises(ValueError,match='requires column'):
        canonical_rich(adapt_header(external))


def test_grid_uses_each_development_groups_false_positive_budget():
    labels=np.array(['Benign']*100+['Attack']*20)
    rng=np.random.default_rng(5)
    groups={name:rng.uniform(0,1,(120,4)) for name in ['web','ddos','bot']}
    for scores in groups.values():scores[100:]+=2
    trials=score_grid(groups,{name:labels for name in groups},np.ones(4),['Benign','Attack'])
    assert len(trials)==35
    assert all(abs(sum(row['weights'])-1)<1e-12 for row in trials)
    assert all(item['benign_false_positive_rate']<=.01 for row in trials for item in row['groups'].values())


def test_ensemble_serialization_uses_frozen_members(tmp_path):
    train=sample(250,7);cal=sample(100,8);cal['label']='Benign';validation=sample(100,9)
    a=ResearchEngine.fit(train,cal,CANDIDATES[0],trees=8);a.select_threshold(validation)
    b=ResearchEngine.fit(train,cal,CANDIDATES[1],trees=8);b.select_threshold(validation)
    meta=copy.deepcopy(b.artifact['metadata']);meta.update(engine_type='robust_v4')
    engine=RobustEngine(dict(engine_type='robust_v4',members=[a,b],weights=[.5,.5],normalizers=np.ones(2),
        classifier=a.artifact['classifier'],feature_set='rich',baseline=b.artifact['baseline'],spread=b.artifact['spread'],
        threshold=1.2,metadata=meta))
    values=validation[RAW_FEATURES].head(5).to_dict('records')
    before=engine.predict(values)
    path=tmp_path/'ensemble.joblib';engine.save(path)
    loaded=Engine.load(path)
    assert isinstance(loaded,RobustEngine)
    after=loaded.predict(values)
    assert [row['hybrid_score'] for row in before]==[row['hybrid_score'] for row in after]


def test_bounded_sampler_matches_sql_preparation_without_label_selection(tmp_path):
    train=sample(150,71);test=sample(180,72)
    test=pd.concat([test,test.iloc[[0]],train.iloc[[0]]],ignore_index=True)
    a=tmp_path/'train-source.csv';b=tmp_path/'test-source.csv'
    train.to_csv(a,index=False);test.to_csv(b,index=False)
    prepare_role([a],'train',tmp_path/'train.csv',tmp_path/'index.sqlite3')
    import shutil
    shutil.copyfile(tmp_path/'index.sqlite3',tmp_path/'index-copy.sqlite3')
    slow=prepare_role([b],'final',tmp_path/'slow.csv',tmp_path/'index.sqlite3',limit=70)
    fast=prepare_evaluation([b],'final',tmp_path/'fast.csv',tmp_path/'index-copy.sqlite3',limit=70)
    assert slow['sha256']==fast['sha256']
    assert fast['overlap_removed']==slow['overlap_removed']
    assert fast['duplicates_removed']==slow['duplicates_removed']


def test_autoencoder_uses_only_benign_training_preprocessing():
    train=sample(250,81);cal=sample(100,82);cal['label']='Benign'
    reference=ResearchEngine.fit(train,cal,CANDIDATES[3],trees=8,boost_iterations=3)
    model=AutoencoderEngine.fit_benign(train,cal,reference,iterations=2)
    assert model.artifact['metadata']['reconstruction_training_rows']==int(train.label.eq('Benign').sum())
    before=model.artifact['transform'].named_steps['imputer'].statistics_.copy()
    validation=sample(30,83);validation['fwd_length_std']=1e7
    scores,percentiles,probs=model.components(validation)
    assert np.isfinite(scores).all() and probs.shape==(30,len(reference.artifact['metadata']['classes']))
    np.testing.assert_array_equal(before,model.artifact['transform'].named_steps['imputer'].statistics_)


def test_simplex_grid_matches_original_order_and_protocol_counts():
    import itertools
    from sentinel.robust import weight_grid,grid_spec
    from sentinel.research_model import CANDIDATES
    for count in (1,4,5,7):
        old=[np.array(row)/4 for row in itertools.product(range(5),repeat=count) if sum(row)==4]
        new=list(weight_grid(count))
        np.testing.assert_array_equal(new,old)
        assert len(new)==grid_spec(count)['combinations']
    assert grid_spec(len(CANDIDATES)+1)['combinations']==210
