import json
from pathlib import Path

import pandas as pd
import pytest

from sentinel.dataset import synthetic, normalize
from sentinel.prepare import clean_chunk, file_sha256, prepare
from sentinel.schema import FEATURES


def test_cleaning_reasons_and_cic_units():
    rows = synthetic(7)
    rows['duration_ms'] = rows.duration_ms.astype(str)
    rows.loc[0,'duration_ms']='Infinity'
    rows.loc[1,'duration_ms']='-1'
    rows['fwd_packets']=rows.fwd_packets.astype(float)
    rows.loc[2,'fwd_packets']=1.5
    rows.loc[3,'dst_port']=70000
    rows.loc[4,'label']=' '
    rows=rows.rename(columns={'duration_ms':' Flow Duration','iat_mean_ms':' Flow IAT Mean','label':' Label'})
    rows.loc[5,' Flow Duration']='1000'; rows.loc[5,' Flow IAT Mean']=2000
    clean,reason=clean_chunk(rows)
    assert len(clean)==2
    assert clean.loc[5,'duration_ms']==1 and clean.loc[5,'iat_mean_ms']==2
    assert reason==dict(nonfinite_or_nonnumeric=1,negative=1,above_maximum=1,fractional_count=1,missing_label=1)
    normalize(clean,require_label=True)


def test_duplicate_overlap_and_conflicting_labels(tmp_path):
    train=synthetic(80,seed=2)[FEATURES+['label']]
    test=synthetic(40,seed=3)[FEATURES+['label']]
    conflict=train.iloc[[1]].copy();conflict['label']='Conflicting annotation'
    train=pd.concat([train,train.iloc[[0]]],ignore_index=True)
    test=pd.concat([test,train.iloc[[0]],conflict],ignore_index=True)
    a=tmp_path/'tuesday.csv';b=tmp_path/'friday.csv'
    train.to_csv(a,index=False);test.to_csv(b,index=False)
    report=prepare([a],[b],tmp_path/'ready',chunksize=9)
    counts=report['deduplication_counts']
    assert counts['repeated_occurrences']==3
    assert counts['cross_split_feature_overlap']==2
    assert counts['conflicting_label_vectors']==1
    assert report['outputs']['train']['rows']==79
    assert report['outputs']['test']['rows']==40
    prepared_train=normalize(pd.read_csv(tmp_path/'ready/train.csv'),True)
    prepared_test=normalize(pd.read_csv(tmp_path/'ready/test.csv'),True)
    assert set(prepared_train.capture_file)=={'tuesday.csv'}
    assert set(prepared_test.capture_file)=={'friday.csv'}
    joined=prepared_train.merge(prepared_test,on=FEATURES)
    assert joined.empty
    assert file_sha256(tmp_path/'ready/train.csv')==report['outputs']['train']['sha256']
    assert not (tmp_path/'ready/_preparation.sqlite3').exists()


def test_identical_content_and_reused_files_rejected(tmp_path):
    a=tmp_path/'a.csv';b=tmp_path/'b.csv';synthetic(20).to_csv(a,index=False);b.write_bytes(a.read_bytes())
    with pytest.raises(ValueError,match='exactly once'):
        prepare([a],[a],tmp_path/'duplicate-path')
    with pytest.raises(ValueError,match='Identical file content'):
        prepare([a],[b],tmp_path/'duplicate-file')


def test_seeded_sampling_is_independent_of_chunk_size(tmp_path):
    a=tmp_path/'train.csv';b=tmp_path/'test.csv'
    synthetic(100,seed=9).to_csv(a,index=False);synthetic(60,seed=8).to_csv(b,index=False)
    for name,chunksize in [('one',7),('two',45)]:
        prepare([a],[b],tmp_path/name,chunksize=chunksize,max_train_rows=30,max_test_rows=20)
    assert (tmp_path/'one/train.csv').read_bytes()==(tmp_path/'two/train.csv').read_bytes()
    assert (tmp_path/'one/test.csv').read_bytes()==(tmp_path/'two/test.csv').read_bytes()
    with pytest.raises(ValueError,match='already exists'):
        prepare([a],[b],tmp_path/'one')
