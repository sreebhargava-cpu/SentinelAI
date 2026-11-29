"""Follow-up: select across inspected 2017 captures, then test once on official 2018 Bot."""
import argparse
import copy
from datetime import datetime,timezone
from math import comb
import json
from pathlib import Path
import shutil
import sqlite3
import joblib
import numpy as np
import pandas as pd

from .fast_eval_data import prepare_evaluation
from .prepare import file_sha256
from .research import write_json
from .research_data import prepare_role
from .research_model import ResearchEngine,choose_threshold,detection_metrics
from .rich_features import RAW_FEATURES,FEATURE_SETS
from .autoencoder import AutoencoderEngine
from sklearn.metrics import classification_report,f1_score


class RobustEngine(ResearchEngine):
    def components(self,frame):
        weights=np.asarray(self.artifact['weights'])
        scores=[];anomalies=[];probabilities=[]
        for weight,normalizer,member in zip(weights,self.artifact['normalizers'],self.artifact['members']):
            if weight==0:
                scores.append(np.zeros(len(frame)));anomalies.append(np.zeros(len(frame)));probabilities.append(None)
                continue
            score,anomaly,probability=member.components(frame)
            scores.append(weight*score/normalizer);anomalies.append(anomaly);probabilities.append(probability)
        contributions=np.column_stack(scores)
        dominant=np.where(weights[None,:]>0,contributions,-np.inf).argmax(axis=1)
        anomaly=np.column_stack(anomalies)[np.arange(len(frame)),dominant]
        probs=sum(weight*probability for weight,probability in zip(weights,probabilities) if probability is not None)
        return contributions.sum(axis=1),anomaly,probs


def weight_grid(member_count, units=4):
    """Yield simplex points in the historical lexicographic order without 5**N trials."""
    if member_count < 1 or units < 1:
        raise ValueError('Positive member count and grid units required.')
    def compositions(remaining, count):
        if count == 1:
            yield (remaining,)
        else:
            for value in range(remaining + 1):
                for tail in compositions(remaining-value, count-1):
                    yield (value,)+tail
    for values in compositions(units, member_count):
        yield np.asarray(values,dtype=float)/units


def grid_spec(member_count):
    return dict(member_count=member_count,units=4,step=.25,
                combinations=comb(member_count+3,4),sum=1)


def score_grid(group_scores,group_labels,normalizers,classes,budget=.01):
    trials=[]
    for weights in weight_grid(len(normalizers)):
        scores={name:matrix@weights for name,matrix in group_scores.items()}
        threshold=max(choose_threshold(scores[name][np.asarray(group_labels[name])=='Benign'],budget) for name in scores)
        metrics={name:detection_metrics(group_labels[name],values,threshold,classes) for name,values in scores.items()}
        macro=[item['macro_attack_recall'] or 0 for item in metrics.values()]
        trials.append(dict(weights=weights.tolist(),threshold=threshold,groups=metrics,
            worst_capture_macro_recall=min(macro),mean_capture_macro_recall=float(np.mean(macro)),
            worst_benign_false_positive_rate=max(item['benign_false_positive_rate'] for item in metrics.values())))
    return trials


def code_hashes():
    base=Path(__file__).parent
    return {name:file_sha256(base/name) for name in ['robust.py','known_bot.py','autoencoder.py','cic2018.py','fast_eval_data.py','research_model.py','rich_features.py','research_data.py']}


def fit_robust(previous_run,raw_2017,final_manifest,output_dir):
    previous=Path(previous_run).resolve();output=Path(output_dir).resolve()
    if output.exists():raise ValueError('Choose a new follow-up experiment directory.')
    source_manifest=json.loads(Path(final_manifest).read_text())
    previous_freeze=json.loads((previous/'freeze.json').read_text())
    if json.loads((previous/'state.json').read_text())['stage']!='evaluated':
        raise ValueError('The prior failed final result must be explicitly recorded before reusing it for development.')
    specs=previous_freeze['artifacts']
    for row in specs:
        if file_sha256(previous/row['artifact'])!=row['sha256']:raise ValueError('An original fitted model changed.')
    output.mkdir(parents=True)
    protocol=dict(format_version=4,created_at=datetime.now(timezone.utc).isoformat(),seed=42,
        training='Reuse the four immutable experiment-02 models fitted on Tuesday/Wednesday 2017; no model/preprocessor refit.',
        calibration='Reuse their independent Monday-2017 benign references.',
        development=['Thursday-2017 Web Attacks','Friday-2017 DDoS (failed experiment-02 final)','Friday-morning-2017 Bot (previously inspected exploratory data)'],
        final_source=source_manifest,source_models=[dict(name=row['name'],sha256=row['sha256']) for row in specs],
        weights=grid_spec(len(specs)+1),
        autoencoder=dict(name='benign_autoencoder',features='rich_no_port',training='Benign Tue/Wed only',
            preprocessing='Training-benign signed log1p, median imputation, missing indicators, standard scaling.',
            hidden_layers=[32,8,32],epochs=60,early_stopping=False,calibration='Independent Monday benign reconstruction errors.'),
        normalizers='Each member is divided by the maximum 99th-percentile strict benign threshold across the three 2017 development captures; floor .05.',
        score='Weighted arithmetic mean of normalized member scores. Threshold set for <=1% benign FPR in every development capture.',
        selection='Highest worst-capture macro attack recall, then mean capture macro recall, lower maximum FPR, fewer active members, then fixed grid order.',
        final_limit=80000,final_label='Bot',final_access='Header inspected for a fixed compatibility adapter; no 2018 feature distributions or label values used for selection.',
        claim='Zero target-dataset fitting. Bot is present in development validation, though absent from classifier fitting. This is cross-dataset Bot transfer, not a wholly unseen attack-family claim.',
        limitation='CICFlowMeter versions and environments differ. Nominal header/unit mapping does not prove semantic equivalence. Raw source hashes are not a guarantee of dataset correctness.')
    write_json(output/'protocol.json',protocol)
    write_json(output/'state.json',dict(stage='development',protocol_sha256=file_sha256(output/'protocol.json')))
    shutil.copyfile(previous/'feature-index.sqlite3',output/'feature-index.sqlite3')
    with sqlite3.connect(output/'feature-index.sqlite3') as db:
        db.execute("UPDATE seen SET role='development_ddos' WHERE role='final'")
    prep_bot=prepare_evaluation([Path(raw_2017)/'Friday-WorkingHours-Morning.pcap_ISCX.csv'],
        'development_bot',output/'development-bot.csv',output/'feature-index.sqlite3',limit=60000,update_index=True)
    paths=dict(web=previous/'validation.csv',ddos=previous/'final.csv',bot=output/'development-bot.csv')
    frames={name:pd.read_csv(path) for name,path in paths.items()}
    members=[ResearchEngine(joblib.load(previous/row['artifact'])) for row in specs]
    print('Fitting preregistered benign-only autoencoder',flush=True)
    autoencoder=AutoencoderEngine.fit_benign(pd.read_csv(previous/'train.csv'),pd.read_csv(previous/'calibration.csv'),members[3])
    autoencoder.save(output/'benign_autoencoder.joblib')
    specs=specs+[dict(name='benign_autoencoder',artifact='benign_autoencoder.joblib',sha256=file_sha256(output/'benign_autoencoder.joblib'))]
    members.append(autoencoder)
    classes=members[0].artifact['metadata']['classes']
    if any(member.artifact['metadata']['classes']!=classes for member in members):raise ValueError('Member class contracts differ.')
    raw_scores={name:np.column_stack([member.components(frame)[0] for member in members]) for name,frame in frames.items()}
    normalizers=np.array([max(.05,*[choose_threshold(raw_scores[name][frame.label.eq('Benign').to_numpy(),index],.01)
                                  for name,frame in frames.items()]) for index in range(len(members))])
    scores={name:values/normalizers for name,values in raw_scores.items()}
    labels={name:frame.label.to_numpy() for name,frame in frames.items()}
    trials=score_grid(scores,labels,normalizers,classes)
    def rank(row):
        return (row['worst_capture_macro_recall'],row['mean_capture_macro_recall'],
                -row['worst_benign_false_positive_rate'],-sum(weight>0 for weight in row['weights']))
    selected=max(trials,key=rank)
    used=[index for index,weight in enumerate(selected['weights']) if weight]
    feature_set='rich' if any('dst_port' in members[index].artifact['metadata']['features'] for index in used) else 'rich_no_port'
    if all(members[index].artifact['feature_set']=='compact' for index in used):feature_set='compact'
    baseline_member=next(member for member in members if member.artifact['feature_set']==feature_set)
    metadata=copy.deepcopy(baseline_member.artifact['metadata'])
    metadata.update(engine_type='robust_v4',name='development_selected_ensemble',classifier_name='ensemble',
        features=FEATURE_SETS[feature_set],feature_set=feature_set,raw_features_required=RAW_FEATURES if feature_set!='compact' else FEATURE_SETS['compact'],
        requires_enriched=feature_set!='compact',holdout='CSE-CIC-IDS2018 Bot capture',
        split='Immutable Tue/Wed-2017 classifiers; Monday-2017 calibration; inspected Web/DDoS/Bot-2017 development; untouched official March-2018 Bot final.',
        validation_description='2017 Web, DDoS and Bot development captures',
        provenance='CIC-IDS2017 development ensemble; official CSE-CIC-IDS2018 transfer evaluation',
        ensemble_weights=dict(zip([row['name'] for row in specs],selected['weights'])),normalizers=normalizers.tolist(),
        validation_groups=selected['groups'],validation_metrics=dict(rows=sum(len(frame) for frame in frames.values()),
            recall=selected['worst_capture_macro_recall'],precision=None,f1=None,benign_false_positive_rate=selected['worst_benign_false_positive_rate']),
        validation_metric_definition='Displayed development recall is worst-capture macro attack recall, not pooled attack recall.',
        decision_threshold=selected['threshold'],validation_false_positive_budget=.01,
        evaluation_warnings=[protocol['claim'],protocol['limitation'],
            'Weights and thresholds were selected on multiple already inspected 2017 captures. Development performance is optimistic; final 2018 labels remain excluded until freeze.'])
    engine=RobustEngine(dict(engine_type='robust_v4',members=members,weights=selected['weights'],normalizers=normalizers,
        classifier=members[0].artifact['classifier'],feature_set=feature_set,baseline=baseline_member.artifact['baseline'],
        spread=baseline_member.artifact['spread'],threshold=selected['threshold'],metadata=metadata))
    engine.save(output/'selected.joblib')
    compact=copy.deepcopy(members[0]);compact.artifact['threshold']=max(choose_threshold(raw_scores[name][frame.label.eq('Benign').to_numpy(),0],.01) for name,frame in frames.items())
    compact.artifact['metadata']['decision_threshold']=compact.artifact['threshold'];compact.save(output/'compact-comparator.joblib')
    write_json(output/'development-comparison.json',dict(selected=selected,trials=trials,
        member_names=[row['name'] for row in specs],normalizers=normalizers.tolist(),bot_preparation=prep_bot,
        source_csvs={name:dict(file=path.name,sha256=file_sha256(path),rows=len(frames[name])) for name,path in paths.items()}))
    freeze=dict(format_version=4,frozen_at=datetime.now(timezone.utc).isoformat(),prediction_code_sha256=code_hashes(),
        protocol_sha256=file_sha256(output/'protocol.json'),development_sha256=file_sha256(output/'development-comparison.json'),
        feature_index_sha256=file_sha256(output/'feature-index.sqlite3'),selected_sha256=file_sha256(output/'selected.joblib'),
        compact_sha256=file_sha256(output/'compact-comparator.joblib'),final_source_sha256=source_manifest['sha256'],
        final_source_file=source_manifest['file'],final_limit=80000)
    write_json(output/'freeze.json',freeze);write_json(output/'state.json',dict(stage='frozen',freeze_sha256=file_sha256(output/'freeze.json')))
    print(json.dumps(dict(selected_weights=metadata['ensemble_weights'],development=selected),indent=2),flush=True)
    return freeze


def evaluate_robust(run_dir,final_raw_dir,deploy_path):
    run=Path(run_dir);state=json.loads((run/'state.json').read_text())
    if state['stage']!='frozen':raise ValueError('This follow-up run is not awaiting its one final evaluation.')
    if file_sha256(run/'freeze.json')!=state['freeze_sha256']:raise ValueError('Freeze changed.')
    freeze=json.loads((run/'freeze.json').read_text())
    if code_hashes()!=freeze['prediction_code_sha256']:raise ValueError('Prediction/preparation code changed.')
    for name,key in [('protocol.json','protocol_sha256'),('development-comparison.json','development_sha256'),
                     ('feature-index.sqlite3','feature_index_sha256'),('selected.joblib','selected_sha256'),('compact-comparator.joblib','compact_sha256')]:
        if file_sha256(run/name)!=freeze[key]:raise ValueError(f'{name} changed after freeze.')
    historical=[]
    for record in freeze.get('historical_comparators',[]):
        path=run.parent/record['run']/record['file']
        if file_sha256(path)!=record['sha256']:raise ValueError('A historical comparator changed.')
        historical.append((record['name'],ResearchEngine(joblib.load(path))))
    final_source=Path(final_raw_dir)/freeze['final_source_file']
    if file_sha256(final_source)!=freeze['final_source_sha256']:raise ValueError('Official final-source bytes changed.')
    state['stage']='final-evaluation-started';write_json(run/'state.json',state)
    prep=prepare_evaluation([final_source],'official_2018_final',run/'final.csv',run/'feature-index.sqlite3',limit=freeze['final_limit'],schema='cic2018')
    adapter_report=dict(adapter='Fixed CICFlowMeter-V3 header/nominal-unit mapping; no target fitting.',
        source_rows=sum(item['rows'] for item in prep['files']),base_rejected=sum(item['rejected_rows'] for item in prep['files']),
        limitation='Names and nominal units do not establish identical extractor semantics across dataset versions.')
    frame=pd.read_csv(run/'final.csv')
    selected=RobustEngine(joblib.load(run/'selected.joblib'));compact=ResearchEngine(joblib.load(run/'compact-comparator.joblib'))
    metrics=selected.evaluate(frame);comparator=compact.evaluate(frame)
    historical_metrics={name:engine.evaluate(frame) for name,engine in historical}
    protocol=json.loads((run/'protocol.json').read_text())
    classifier_metrics=None
    if selected.artifact['metadata'].get('training_includes_bot'):
        scores,_,probabilities=selected.components(frame)
        classes=selected.artifact['classifier'].classes_
        predictions=classes[probabilities.argmax(axis=1)]
        supported=sorted(set(frame.label)&set(classes))
        mask=frame.label.eq('Bot').to_numpy()
        classifier_metrics=dict(classes_present=supported,
            supported_macro_f1=float(f1_score(frame.label,predictions,labels=supported,average='macro',zero_division=0)),
            report=classification_report(frame.label,predictions,labels=classes,output_dict=True,zero_division=0),
            bot_identification_recall=float((predictions[mask]=='Bot').mean()) if mask.any() else None,
            end_to_end_bot_identification_recall=float(((predictions[mask]=='Bot') & (scores[mask]>selected.artifact['threshold'])).mean()) if mask.any() else None)
    result=dict(format_version=freeze['format_version'],evaluated_at=datetime.now(timezone.utc).isoformat(),selected=metrics,compact=comparator,
                source_adapter=adapter_report,final_preparation=prep,selection_changed_after_test=False,
                historical_comparators=historical_metrics,
                classifier_metrics=classifier_metrics,freeze_sha256=file_sha256(run/'freeze.json'),
                claim=protocol.get('claim','Cross-dataset transfer to official 2018 Bot capture; Bot family used in 2017 development validation, not classifier fitting.'))
    write_json(run/'final-evaluation.json',result)
    meta=selected.artifact['metadata'];meta.update(final_transfer_evaluation=result,test_rows=len(frame),
        evaluation_stage='evaluated_once_after_freeze',metrics_scope='Official CSE-CIC-IDS2018 Bot transfer',
        freeze_record=freeze,metrics=dict(known_macro_f1=classifier_metrics['supported_macro_f1'] if classifier_metrics else None,
            known_test_rows=len(frame) if classifier_metrics else metrics['label_counts'].get('Benign',0),
            unseen_anomaly_recall=None,benign_anomaly_false_positive_rate=None,hybrid_binary=metrics))
    selected.save(deploy_path)
    state['stage']='evaluated';state['result_sha256']=file_sha256(run/'final-evaluation.json');write_json(run/'state.json',state)
    print(json.dumps(result,indent=2),flush=True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage',choices=['fit','evaluate'])
    parser.add_argument('--previous-run',type=Path)
    parser.add_argument('--raw-2017',type=Path)
    parser.add_argument('--final-manifest',type=Path)
    parser.add_argument('--final-raw-dir',type=Path)
    parser.add_argument('--output-dir',type=Path,required=True)
    parser.add_argument('--deploy-path',type=Path,default=Path('models/sentinel-v4.joblib'))
    args=parser.parse_args()
    if args.stage=='fit':
        if not all([args.previous_run,args.raw_2017,args.final_manifest]):parser.error('fit requires previous run, 2017 sources, and final source manifest')
        fit_robust(args.previous_run,args.raw_2017,args.final_manifest,args.output_dir)
    else:
        if not args.final_raw_dir:parser.error('evaluate requires final raw directory')
        evaluate_robust(args.output_dir,args.final_raw_dir,args.deploy_path)


if __name__=='__main__':main()
