"""Preregister -> prepare development roles -> select -> freeze -> evaluate once."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import joblib
import pandas as pd

from .prepare import file_sha256
from .research_data import prepare_role
from .research_model import CANDIDATES, ResearchEngine
from .rich_features import RAW_FEATURES, FEATURE_SETS, FEATURE_TRANSFORM_VERSION

CAPTURES={
    'train':['Tuesday-WorkingHours.pcap_ISCX.csv','Wednesday-workingHours.pcap_ISCX.csv'],
    'calibration':['Monday-WorkingHours.pcap_ISCX.csv'],
    'validation':['Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv'],
    'final':['Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv'],
}

def prediction_code_hashes():
    base=Path(__file__).parent
    return {name:file_sha256(base/name) for name in ['rich_features.py','research_model.py','research_data.py']}


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,allow_nan=False),encoding='utf-8')


def fit_experiment(raw_dir,output_dir,*,trees=140,boost_iterations=150,benign_cap=60000,
                   attack_cap=30000,calibration_limit=40000,validation_limit=60000,final_limit=80000):
    raw=Path(raw_dir).resolve(); output=Path(output_dir).resolve()
    if output.exists(): raise ValueError('Choose a new experiment directory; existing runs cannot be overwritten.')
    # Hashing is an integrity operation; the final CSV's rows/labels are not parsed here.
    sources={role:[dict(file=name,sha256=file_sha256(raw/name)) for name in names] for role,names in CAPTURES.items()}
    hashes=[item['sha256'] for values in sources.values() for item in values]
    if len(hashes)!=len(set(hashes)): raise ValueError('The same source bytes occur in multiple capture roles.')
    protocol=dict(format_version=3,created_at=datetime.now(timezone.utc).isoformat(),seed=42,
        sources=sources,raw_features=RAW_FEATURES,feature_sets=FEATURE_SETS,candidates=CANDIDATES,feature_transform_version=FEATURE_TRANSFORM_VERSION,
        trees=trees,boost_iterations=boost_iterations,training_benign_cap=benign_cap,training_attack_cap=attack_cap,
        calibration_limit=calibration_limit,validation_limit=validation_limit,final_limit=final_limit,
        validation_false_positive_budget=.01,decision_rule='score > threshold',
        score_rule='max(attack probability / max(calibration benign 99th percentile,.05), (IF raw outlier score - calibration median) / max(calibration 99th percentile minus median,1e-6))',
        selection='Maximize validation macro attack recall at <=1% benign FPR; ties by attack recall, lower FPR, then fewer features and candidate order.',
        final_claim='DDoS label held out; related DoS training labels present. Not a new Bot or zero-day-family claim.',
        source_url='https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset',
        limitations=['Capture-day filenames are a grouping proxy, not authenticated session identities.',
            'Cross-role full enriched-feature matching is label-independent but changes the evaluation population.',
            'Friday morning is previously inspected and excluded from model selection and final evaluation.'])
    output.mkdir(parents=True); write_json(output/'protocol.json',protocol)
    write_json(output/'state.json',{'stage':'development','protocol_sha256':file_sha256(output/'protocol.json')})
    reports={};frames={}
    index=output/'feature-index.sqlite3'
    for role in ['train','calibration','validation']:
        reports[role]=prepare_role([raw/name for name in CAPTURES[role]],role,output/f'{role}.csv',index,
            limit=calibration_limit if role=='calibration' else validation_limit,
            benign_cap=benign_cap,attack_cap=attack_cap)
        frames[role]=pd.read_csv(output/f'{role}.csv')
        write_json(output/'preparation.json',reports)
    results=[]
    for spec in CANDIDATES:
        print('Fitting '+spec['name'],flush=True)
        engine=ResearchEngine.fit(frames['train'],frames['calibration'],spec,trees=trees,boost_iterations=boost_iterations)
        metrics=engine.select_threshold(frames['validation'],.01)
        engine.artifact['metadata']['preparation']=reports
        engine.artifact['metadata']['protocol_sha256']=file_sha256(output/'protocol.json')
        path=output/(spec['name']+'.joblib');engine.save(path)
        row=dict(name=spec['name'],feature_count=len(engine.artifact['metadata']['features']),metrics=metrics,
                 artifact=path.name,sha256=file_sha256(path))
        results.append(row);write_json(output/'validation-comparison.json',results)
        print(json.dumps(dict(candidate=spec['name'],validation=metrics)),flush=True)
    def rank(row):
        metrics=row['metrics']
        return (metrics['macro_attack_recall'] or 0,metrics['recall'],-metrics['benign_false_positive_rate'],-row['feature_count'])
    selected=max(results,key=rank)
    freeze=dict(format_version=3,frozen_at=datetime.now(timezone.utc).isoformat(),selected=selected['name'],
        prediction_code_sha256=prediction_code_hashes(),
        protocol_sha256=file_sha256(output/'protocol.json'),preparation_sha256=file_sha256(output/'preparation.json'),
        feature_index_sha256=file_sha256(index),
        validation_comparison_sha256=file_sha256(output/'validation-comparison.json'),artifacts=results,
        final_source=sources['final'],final_limit=final_limit,
        note='All models and thresholds are frozen before final rows/labels are parsed. Selection uses validation only.')
    write_json(output/'freeze.json',freeze)
    write_json(output/'state.json',{'stage':'frozen','freeze_sha256':file_sha256(output/'freeze.json')})
    print('FROZEN: '+selected['name'],flush=True)
    return freeze


def evaluate_frozen(raw_dir,output_dir,deploy_path):
    output=Path(output_dir).resolve();raw=Path(raw_dir).resolve()
    state=json.loads((output/'state.json').read_text())
    if state['stage']!='frozen': raise ValueError('Final evaluation requires a frozen, not previously evaluated run.')
    if file_sha256(output/'freeze.json')!=state['freeze_sha256']: raise ValueError('Freeze record changed.')
    freeze=json.loads((output/'freeze.json').read_text())
    if freeze.get('prediction_code_sha256')!=prediction_code_hashes():
        raise ValueError('Prediction or final-preparation code changed after selection.')
    if file_sha256(output/'feature-index.sqlite3')!=freeze['feature_index_sha256']:
        raise ValueError('Feature decontamination index changed after selection.')
    for name,key in [('protocol.json','protocol_sha256'),('preparation.json','preparation_sha256'),('validation-comparison.json','validation_comparison_sha256')]:
        if file_sha256(output/name)!=freeze[key]: raise ValueError(f'{name} changed after selection.')
    for artifact in freeze['artifacts']:
        if file_sha256(output/artifact['artifact'])!=artifact['sha256']: raise ValueError('A fitted artifact changed after selection.')
    for source in freeze['final_source']:
        if file_sha256(raw/source['file'])!=source['sha256']: raise ValueError('Final source bytes changed.')
    # Commit an attempt marker before opening final labels; a partial attempt cannot silently retry.
    state['stage']='final-evaluation-started';write_json(output/'state.json',state)
    final_report=prepare_role([raw/item['file'] for item in freeze['final_source']], 'final',output/'final.csv',
        output/'feature-index.sqlite3',limit=freeze['final_limit'])
    frame=pd.read_csv(output/'final.csv')
    comparison=[]
    for row in freeze['artifacts']:
        engine=ResearchEngine(joblib.load(output/row['artifact']))
        metrics=engine.evaluate(frame)
        comparison.append(dict(name=row['name'],metrics=metrics))
    result=dict(format_version=3,evaluated_at=datetime.now(timezone.utc).isoformat(),selected=freeze['selected'],
        freeze_sha256=file_sha256(output/'freeze.json'),final_preparation=final_report,comparisons=comparison,
        selection_changed_after_test=False,
        claim='Single final DDoS-label capture. Related DoS classes present in training; not an unseen-Bot or general zero-day benchmark.')
    write_json(output/'final-evaluation.json',result)
    selected_row=next(item for item in freeze['artifacts'] if item['name']==freeze['selected'])
    engine=ResearchEngine(joblib.load(output/selected_row['artifact']))
    final=next(item['metrics'] for item in comparison if item['name']==freeze['selected'])
    metadata=engine.artifact['metadata']
    metadata.update(final_evaluation=result,validation_comparison=json.loads((output/'validation-comparison.json').read_text()),
        freeze_record=freeze,metrics_scope='Single frozen final DDoS-label capture',test_rows=final['rows'],
        metrics=dict(known_macro_f1=None,known_test_rows=final['label_counts'].get('Benign',0),
            unseen_anomaly_recall=None,unseen_rows=0,benign_anomaly_false_positive_rate=None,hybrid_binary=final),
        evaluation_stage='evaluated_once_after_freeze')
    engine.save(deploy_path)
    state['stage']='evaluated';state['result_sha256']=file_sha256(output/'final-evaluation.json');write_json(output/'state.json',state)
    print(json.dumps(result,indent=2),flush=True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage',choices=['fit','evaluate'])
    parser.add_argument('--raw-dir',type=Path,required=True)
    parser.add_argument('--output-dir',type=Path,required=True)
    parser.add_argument('--deploy-path',type=Path,default=Path('models/sentinel-v3.joblib'))
    args=parser.parse_args()
    if args.stage=='fit': fit_experiment(args.raw_dir,args.output_dir)
    else: evaluate_frozen(args.raw_dir,args.output_dir,args.deploy_path)


if __name__=='__main__': main()
