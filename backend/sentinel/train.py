import argparse
import json
from pathlib import Path
import pandas as pd
from .dataset import normalize, synthetic
from .engine import Engine
from .prepare import file_sha256

def main():
    parser=argparse.ArgumentParser(description='Train SentinelAI and record honest evaluation metadata.')
    parser.add_argument('--train-csv',type=Path)
    parser.add_argument('--test-csv',type=Path)
    parser.add_argument('--holdout-label')
    parser.add_argument('--dataset-manifest',type=Path,help='Preparation manifest; verifies train/test file hashes before training.')
    parser.add_argument('--source-name',help='Declared dataset name; requires --train-csv and does not verify authenticity.')
    parser.add_argument('--source-url',help='Dataset listing URL, saved as provenance without fetching it.')
    parser.add_argument('--output',type=Path,default=Path('models/sentinel.joblib'))
    args=parser.parse_args()
    if args.test_csv and not args.train_csv: parser.error('--test-csv requires --train-csv')
    if (args.source_name or args.source_url) and not args.train_csv: parser.error('Dataset source metadata requires --train-csv')
    manifest=None
    if args.dataset_manifest:
        if not args.train_csv or not args.test_csv: parser.error('--dataset-manifest requires both train/test CSV files')
        manifest=json.loads(args.dataset_manifest.read_text(encoding='utf-8'))
        if manifest.get('format_version',0)<2:
            parser.error('Preparation v1 can use test labels to alter training selection. Prepare a new experiment with v2 or later before training.')
        for split,path in [('train',args.train_csv),('test',args.test_csv)]:
            if file_sha256(path)!=manifest['outputs'][split]['sha256']:
                parser.error(f'{split} CSV differs from its preparation manifest; prepare the experiment again.')
    train=normalize(pd.read_csv(args.train_csv),True) if args.train_csv else synthetic()
    test=normalize(pd.read_csv(args.test_csv),True) if args.test_csv else None
    provenance=args.source_name or ('user CSV (unverified capture provenance)' if args.train_csv else 'synthetic')
    engine=Engine.train(train,test,args.holdout_label,provenance)
    if args.source_name or args.source_url:
        engine.artifact['metadata']['dataset_source']=dict(name=args.source_name,url=args.source_url,
            verification='Declared source; local file hashes do not independently authenticate the dataset publisher.')
    if manifest:
        engine.artifact['metadata']['dataset_preparation']=manifest
        engine.artifact['metadata']['split']='Explicit capture files with audited cleaning, feature-vector deduplication, and verified prepared-file hashes; researcher must still verify capture independence.'
    engine.save(args.output)
    print(args.output.with_suffix('.json').read_text(encoding='utf-8'))

if __name__=='__main__': main()
