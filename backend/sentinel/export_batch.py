"""Export a bounded, label-free enriched CSV for local dashboard inference."""
import argparse
from pathlib import Path
import pandas as pd
from .rich_features import RAW_FEATURES, canonical_rich
from .cic2018 import adapt_header


def export_batch(source,destination,rows=500):
    if not 1<=rows<=2000: raise ValueError('Choose between 1 and 2,000 rows.')
    destination=Path(destination)
    if destination.exists(): raise ValueError('Output exists; choose another filename.')
    raw=pd.read_csv(source,nrows=rows,encoding='cp1252')
    if 'Dst Port' in raw.columns.str.strip():raw=adapt_header(raw)
    clean,_,_=canonical_rich(raw,require_label=False)
    if len(clean)!=len(raw): raise ValueError('Invalid base measurements; export from a prepared capture CSV instead.')
    text=clean[RAW_FEATURES].to_csv(index=False)
    if len(text.encode('utf-8'))>2_000_000: raise ValueError('Batch exceeds the API limit; use fewer rows.')
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(text,encoding='utf-8')
    return len(clean)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--csv',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--rows',type=int,default=500)
    args=parser.parse_args()
    print(f'Exported {export_batch(args.csv,args.output,args.rows)} label-free enriched flows to {args.output}')


if __name__=='__main__':main()
