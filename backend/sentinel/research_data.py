"""Four-role capture preparation. Training selection cannot inspect later-role labels."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3
import numpy as np
import pandas as pd
from .prepare import file_sha256
from .rich_features import RAW_FEATURES, canonical_rich


def signature(values):
    values=np.array(values,dtype='<f8',copy=True)
    values[values==0]=0
    values[np.isnan(values)]=np.nan
    return hashlib.sha256(values.tobytes()).digest()


def prepare_role(paths, role, destination, index_path, *, seed=42, limit=60000,
                 benign_cap=60000, attack_cap=30000, chunksize=30000):
    destination=Path(destination)
    if destination.exists(): raise ValueError(f'Refusing to overwrite prepared role: {destination.name}')
    destination.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(index_path)
    db.execute('CREATE TABLE IF NOT EXISTS seen (signature BLOB PRIMARY KEY, role TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS records (signature BLOB PRIMARY KEY,label TEXT,payload TEXT,priority TEXT,source TEXT,conflict INTEGER DEFAULT 0)')
    db.execute('DELETE FROM records'); db.commit()
    report=dict(role=role,files=[],base_rejected=0,overlap_removed=0,duplicates_removed=0,rich_missing_cells={},
                deduplication='SHA-256 of the 40-field enriched raw feature contract, excluding labels. Training label conflicts resolved within training only. Later roles never update training selections. Cross-role overlap removed without consulting labels.',
                caveat='Feature-vector equality is a proxy, not authenticated connection/session identity. File boundaries are the available capture-group proxy.')
    try:
        for path in map(Path,paths):
            rows=valid=0; label_counts=Counter(); rejected=Counter(); rich_missing=Counter()
            for raw in pd.read_csv(path,chunksize=chunksize,dtype=str,encoding='cp1252'):
                rows+=len(raw)
                clean,reasons,missing=canonical_rich(raw)
                valid+=len(clean); rejected.update(reasons); rich_missing.update(missing)
                for values,label in zip(clean[RAW_FEATURES].to_numpy(dtype=float),clean.label):
                    sig=signature(values)
                    existing=db.execute('SELECT role FROM seen WHERE signature=?',(sig,)).fetchone()
                    if existing and existing[0]!=role:
                        report['overlap_removed']+=1; continue
                    if role=='calibration' and label!='Benign':
                        raise ValueError('The designated benign calibration capture contains non-benign labels.')
                    label_counts[label]+=1
                    payload=json.dumps([None if not np.isfinite(v) else float(v) for v in values])
                    priority=hashlib.sha256(str(seed).encode()+sig).hexdigest()
                    cursor=db.execute('INSERT OR IGNORE INTO records(signature,label,payload,priority,source) VALUES(?,?,?,?,?)',
                                      (sig,str(label),payload,priority,path.name))
                    if not cursor.rowcount:
                        report['duplicates_removed']+=1
                        if role=='train': db.execute('UPDATE records SET conflict=1 WHERE signature=? AND label<>?',(sig,str(label)))
                    db.execute('INSERT OR IGNORE INTO seen(signature,role) VALUES(?,?)',(sig,role))
                db.commit()
                if rows % (chunksize*3)==0:
                    print(f'{role}: scanned {rows:,} rows from {path.name}',flush=True)
            report['files'].append(dict(file=path.name,sha256=file_sha256(path),rows=rows,valid_rows=valid,
                                        rejected_rows=rows-valid,rejection_reasons=dict(rejected)))
            report['base_rejected']+=rows-valid
            for name,count in rich_missing.items(): report['rich_missing_cells'][name]=report['rich_missing_cells'].get(name,0)+count
            print(f'{role}: {path.name}: {valid:,} valid rows',flush=True)
        report['training_conflict_vectors']=db.execute('SELECT COUNT(*) FROM records WHERE conflict=1').fetchone()[0]
        report['candidate_label_counts']=dict(db.execute('SELECT label,COUNT(*) FROM records WHERE conflict=0 GROUP BY label').fetchall())
        output=[]
        if role=='train':
            for label in sorted(report['candidate_label_counts']):
                cap=benign_cap if label=='Benign' else attack_cap
                output.extend(db.execute('SELECT payload,label,source FROM records WHERE conflict=0 AND label=? ORDER BY priority LIMIT ?',(label,cap)).fetchall())
        else:
            output=db.execute('SELECT payload,label,source FROM records WHERE conflict=0 ORDER BY priority LIMIT ?',(limit,)).fetchall()
        if not output: raise ValueError(f'No eligible {role} rows remain.')
        frame=pd.DataFrame([json.loads(payload)+[label,source] for payload,label,source in output],columns=RAW_FEATURES+['label','capture_file'])
        frame.to_csv(destination,index=False)
        report.update(rows=len(frame),label_counts=frame.label.value_counts().to_dict(),sha256=file_sha256(destination),
                      file=destination.name,sampling='Per-class caps on training only; uniform seeded feature-vector sample for all other roles.')
        return report
    finally:
        db.close()
