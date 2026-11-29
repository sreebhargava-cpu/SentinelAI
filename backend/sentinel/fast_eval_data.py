"""Bounded uniform sampling for held-out/development data; never resolves labels globally."""
from collections import Counter
import hashlib
import heapq
from pathlib import Path
import sqlite3
import numpy as np
import pandas as pd
from .cic2018 import adapt_header
from .prepare import file_sha256
from .research_data import signature
from .rich_features import RAW_FEATURES,canonical_rich


def prepare_evaluation(paths,role,destination,index_path,*,limit=80000,seed=42,schema='cic2017',update_index=False):
    if role=='train':raise ValueError('This sampler must not prepare training data.')
    destination=Path(destination)
    if destination.exists():raise ValueError('Prepared output exists.')
    db=sqlite3.connect(index_path)
    prior={row[0] for row in db.execute('SELECT signature FROM seen')}
    current=set();heap=[];files=[];overlap=duplicates=0;missing=Counter()
    try:
        for path in map(Path,paths):
            rows=valid=0;reasons=Counter()
            for raw in pd.read_csv(path,chunksize=30000,dtype=str,encoding='utf-8-sig' if schema=='cic2018' else 'cp1252'):
                rows+=len(raw)
                if schema=='cic2018':raw=adapt_header(raw)
                clean,rejected,rich_missing=canonical_rich(raw)
                valid+=len(clean);reasons.update(rejected);missing.update(rich_missing)
                inserts=[]
                for values,label in zip(clean[RAW_FEATURES].to_numpy(dtype=float),clean.label):
                    sig=signature(values)
                    if sig in prior:overlap+=1;continue
                    if sig in current:duplicates+=1;continue
                    current.add(sig)
                    if update_index:inserts.append((sig,role))
                    priority=int.from_bytes(hashlib.sha256(str(seed).encode()+sig).digest(),'big')
                    if len(heap)<limit:
                        heapq.heappush(heap,(-priority,sig,values.copy(),str(label),path.name))
                    elif priority < -heap[0][0]:
                        heapq.heapreplace(heap,(-priority,sig,values.copy(),str(label),path.name))
                if inserts:
                    with db:db.executemany('INSERT OR IGNORE INTO seen(signature,role) VALUES(?,?)',inserts)
                if rows%90000==0:print(f'{role}: scanned {rows:,} rows',flush=True)
            files.append(dict(file=path.name,sha256=file_sha256(path),rows=rows,valid_rows=valid,rejected_rows=rows-valid,rejection_reasons=dict(reasons)))
        if not heap:raise ValueError('No eligible rows remain.')
        selected=sorted(heap,key=lambda item:-item[0])
        frame=pd.DataFrame([values.tolist()+[label,source] for _,_,values,label,source in selected],columns=RAW_FEATURES+['label','capture_file'])
        destination.parent.mkdir(parents=True,exist_ok=True);frame.to_csv(destination,index=False)
        return dict(role=role,file=destination.name,sha256=file_sha256(destination),rows=len(frame),files=files,
            label_counts=frame.label.value_counts().to_dict(),overlap_removed=overlap,duplicates_removed=duplicates,
            eligible_unique_vectors=len(current),rich_missing_cells=dict(missing),schema=schema,
            sampling='Smallest seeded SHA-256 priorities among unique feature vectors; label-independent selection, no class balancing.',
            limitation='Model-feature equality is a decontamination proxy, not authenticated connection/session identity.')
    finally:db.close()
