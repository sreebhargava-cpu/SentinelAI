import argparse
from pathlib import Path
import pandas as pd
from .dataset import normalize, synthetic
from .engine import Engine

def main():
    parser=argparse.ArgumentParser(description='Train SentinelAI and record honest evaluation metadata.')
    parser.add_argument('--train-csv',type=Path)
    parser.add_argument('--test-csv',type=Path)
    parser.add_argument('--holdout-label')
    parser.add_argument('--output',type=Path,default=Path('models/sentinel.joblib'))
    args=parser.parse_args()
    if args.test_csv and not args.train_csv: parser.error('--test-csv requires --train-csv')
    train=normalize(pd.read_csv(args.train_csv),True) if args.train_csv else synthetic()
    test=normalize(pd.read_csv(args.test_csv),True) if args.test_csv else None
    engine=Engine.train(train,test,args.holdout_label,'user CSV (unverified capture provenance)' if args.train_csv else 'synthetic')
    engine.save(args.output)
    print(args.output.with_suffix('.json').read_text(encoding='utf-8'))

if __name__=='__main__': main()
