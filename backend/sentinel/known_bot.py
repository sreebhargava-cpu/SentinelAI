"""Train known Bot labels on 2017 only; reserve official 2018 Bot for final transfer."""
import argparse
import copy
from datetime import datetime,timezone
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from .autoencoder import AutoencoderEngine
from .fast_eval_data import prepare_evaluation
from .prepare import file_sha256
from .research import write_json
from .research_data import prepare_role
from .research_model import CANDIDATES,ResearchEngine,choose_threshold
from .rich_features import FEATURES,RAW_FEATURES,FEATURE_SETS,FEATURE_TRANSFORM_VERSION
from .robust import RobustEngine,score_grid,code_hashes,grid_spec


def fit_known_bot(previous_run,raw_2017,source_manifest,output_dir):
    previous=Path(previous_run);raw=Path(raw_2017);output=Path(output_dir)
    if output.exists():raise ValueError('Choose a new run directory.')
    source=json.loads(Path(source_manifest).read_text())
    original_preparation=json.loads((previous/'preparation.json').read_text())
    final02=json.loads((previous/'final-evaluation.json').read_text())
    expected={'train':original_preparation['train']['sha256'],
              'calibration':original_preparation['calibration']['sha256'],
              'validation':original_preparation['validation']['sha256'],'final':final02['final_preparation']['sha256']}
    for name,digest in expected.items():
        if file_sha256(previous/f'{name}.csv')!=digest:raise ValueError('An existing prepared development file changed.')
    output.mkdir(parents=True)
    protocol=dict(format_version=5,created_at=datetime.now(timezone.utc).isoformat(),seed=42,
        training_sources=[dict(file='experiment02/train.csv',sha256=expected['train']),
            dict(file='Friday-WorkingHours-Morning.pcap_ISCX.csv',sha256=file_sha256(raw/'Friday-WorkingHours-Morning.pcap_ISCX.csv'))],
        training_rule='Combine the immutable Tue/Wed training sample and the complete 2017 Bot capture; clean/deduplicate using training data only. Caps 60k benign and 30k per attack.',
        calibration='Re-decontaminated independent Monday-2017 benign sample; no target-dataset fitting.',
        development=['Re-decontaminated Thursday Web capture','Re-decontaminated Friday DDoS capture'],
        final_source=source,candidates=CANDIDATES,
        autoencoder=dict(features='rich_no_port',hidden=[32,8,32],epochs=60,early_stopping=False,fit='Benign training only'),
        combination_grid=grid_spec(len(CANDIDATES)+1),feature_transform_version=FEATURE_TRANSFORM_VERSION,
        normalizers='Maximum benign 99th-percentile strict threshold across the two development groups; floor .05.',
        selection='Maximize worst-capture macro attack recall at <=1% benign FPR in every development group; ties by mean macro recall, lower FPR, fewer members, fixed grid order.',
        final_limit=80000,
        claim='Known Bot-class cross-dataset transfer: Bot labels are explicitly fitted on 2017. Official 2018 features/statistics/labels do not select or fit the model. This is not unseen-Bot or zero-day detection.',
        limitations=['CICFlowMeter extractor versions/environments differ; nominal mappings are an assumption.',
            'Feature-vector decontamination changes the population and cannot certify source/session independence.',
            'Only one final 2018 capture is reserved; no final-result-driven model reselection.'])
    write_json(output/'protocol.json',protocol);write_json(output/'state.json',dict(stage='development'))
    index=output/'feature-index.sqlite3'
    prep={}
    prep['train']=prepare_role([previous/'train.csv',raw/'Friday-WorkingHours-Morning.pcap_ISCX.csv'],'train',output/'train.csv',index)
    prep['calibration']=prepare_evaluation([previous/'calibration.csv'],'calibration',output/'calibration.csv',index,limit=40000,update_index=True)
    prep['web']=prepare_evaluation([previous/'validation.csv'],'development_web',output/'development-web.csv',index,limit=60000,update_index=True)
    prep['ddos']=prepare_evaluation([previous/'final.csv'],'development_ddos',output/'development-ddos.csv',index,limit=80000,update_index=True)
    write_json(output/'preparation.json',prep)
    train=pd.read_csv(output/'train.csv');calibration=pd.read_csv(output/'calibration.csv')
    if not train.label.eq('Bot').any():raise ValueError('No usable supervised Bot examples remain.')
    groups={name:pd.read_csv(output/f'development-{name}.csv') for name in ['web','ddos']}
    members=[];names=[]
    for spec in CANDIDATES:
        print('Fitting known-Bot candidate '+spec['name'],flush=True)
        member=ResearchEngine.fit(train,calibration,spec)
        member.artifact['metadata']['training_includes_bot']=True
        member.save(output/(spec['name']+'.joblib'))
        members.append(member);names.append(spec['name'])
    print('Fitting benign-only reconstruction candidate',flush=True)
    ae=AutoencoderEngine.fit_benign(train,calibration,members[3]);ae.save(output/'benign_autoencoder.joblib')
    members.append(ae);names.append('benign_autoencoder')
    classes=members[0].artifact['metadata']['classes']
    raw_scores={name:np.column_stack([member.components(frame)[0] for member in members]) for name,frame in groups.items()}
    normalizers=np.array([max(.05,*[choose_threshold(raw_scores[name][frame.label.eq('Benign').to_numpy(),j],.01)
                           for name,frame in groups.items()]) for j in range(len(members))])
    scores={name:values/normalizers for name,values in raw_scores.items()}
    trials=score_grid(scores,{name:frame.label.to_numpy() for name,frame in groups.items()},normalizers,classes)
    selected=max(trials,key=lambda row:(row['worst_capture_macro_recall'],row['mean_capture_macro_recall'],
        -row['worst_benign_false_positive_rate'],-sum(weight>0 for weight in row['weights'])))
    used=[j for j,weight in enumerate(selected['weights']) if weight]
    feature_set='rich' if any('dst_port' in members[j].artifact['metadata']['features'] for j in used) else 'rich_no_port'
    if all(members[j].artifact['feature_set']=='compact' for j in used):feature_set='compact'
    baseline=next(member for member in members if member.artifact['feature_set']==feature_set)
    metadata=copy.deepcopy(baseline.artifact['metadata'])
    metadata.update(engine_type='robust_v4',name='known_bot_capture_ensemble',classifier_name='ensemble',
        model_version=5,features=FEATURE_SETS[feature_set],feature_set=feature_set,
        raw_features_required=RAW_FEATURES if feature_set!='compact' else FEATURES,requires_enriched=feature_set!='compact',
        train_rows=len(train),calibration_rows=len(calibration),training_includes_bot=True,
        training_label_counts=train.label.value_counts().to_dict(),holdout='Official 2018 Bot capture · known attack class',
        provenance='CIC-IDS2017 known-Bot training; official CSE-CIC-IDS2018 transfer test',
        split='2017 Tue/Wed sample + complete Friday Bot capture for training; Monday benign calibration; separate Web/DDoS development captures; official 2018 Bot final.',
        validation_description='2017 Web and DDoS development groups',validation_groups=selected['groups'],
        validation_metrics=dict(rows=sum(len(frame) for frame in groups.values()),recall=selected['worst_capture_macro_recall'],
            precision=None,f1=None,benign_false_positive_rate=selected['worst_benign_false_positive_rate']),
        validation_metric_definition='Development recall is the minimum of per-capture macro attack recall.',
        validation_false_positive_budget=.01,decision_threshold=selected['threshold'],
        ensemble_weights=dict(zip(names,selected['weights'])),normalizers=normalizers.tolist(),
        evaluation_warnings=[protocol['claim'],*protocol['limitations']],preparation=prep)
    engine=RobustEngine(dict(engine_type='robust_v4',members=members,weights=selected['weights'],normalizers=normalizers,
        classifier=members[0].artifact['classifier'],feature_set=feature_set,baseline=baseline.artifact['baseline'],
        spread=baseline.artifact['spread'],threshold=selected['threshold'],metadata=metadata))
    engine.save(output/'selected.joblib')
    compact=copy.deepcopy(members[0]);compact.artifact['threshold']=max(choose_threshold(raw_scores[name][frame.label.eq('Benign').to_numpy(),0],.01) for name,frame in groups.items())
    compact.artifact['metadata']['decision_threshold']=compact.artifact['threshold'];compact.save(output/'compact-comparator.joblib')
    write_json(output/'development-comparison.json',dict(selected=selected,trials=trials,member_names=names,
        normalizers=normalizers.tolist(),preparation=prep,source_models=[dict(name=name,sha256=file_sha256(output/(name+'.joblib'))) for name in names]))
    freeze=dict(format_version=5,frozen_at=datetime.now(timezone.utc).isoformat(),prediction_code_sha256=code_hashes(),
        protocol_sha256=file_sha256(output/'protocol.json'),development_sha256=file_sha256(output/'development-comparison.json'),
        feature_index_sha256=file_sha256(index),selected_sha256=file_sha256(output/'selected.joblib'),
        compact_sha256=file_sha256(output/'compact-comparator.joblib'),final_source_sha256=source['sha256'],
        final_source_file=source['file'],final_limit=80000)
    write_json(output/'freeze.json',freeze);write_json(output/'state.json',dict(stage='frozen',freeze_sha256=file_sha256(output/'freeze.json')))
    print(json.dumps(dict(selected=selected,weights=metadata['ensemble_weights'],training_labels=metadata['training_label_counts']),indent=2),flush=True)
    return freeze


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous-run',type=Path,required=True)
    parser.add_argument('--raw-2017',type=Path,required=True)
    parser.add_argument('--final-manifest',type=Path,required=True)
    parser.add_argument('--output-dir',type=Path,required=True)
    args=parser.parse_args()
    fit_known_bot(args.previous_run,args.raw_2017,args.final_manifest,args.output_dir)


if __name__=='__main__':main()
