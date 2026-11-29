"""Prepare explicit capture splits without loading entire raw datasets into memory."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

import numpy as np
import pandas as pd

from .dataset import ALIASES
from .schema import FEATURES, Flow


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def clean_chunk(frame):
    """Keep the feature contract only; return a vectorized, auditable row filter."""
    frame = frame.copy()
    frame.columns = frame.columns.str.strip()
    result = pd.DataFrame(index=frame.index)
    for name in FEATURES + ['label']:
        candidates = [name] if name in frame else [old for old, (new, _) in ALIASES.items() if new == name and old in frame]
        if len(candidates) != 1:
            raise ValueError(f'Missing or ambiguous required column: {name}')
        source = frame[candidates[0]]
        if isinstance(source, pd.DataFrame):
            raise ValueError(f'Duplicate required column: {candidates[0]}')
        if name == 'label':
            result[name] = source.astype('string').str.strip()
            result.loc[result[name].str.upper().eq('BENIGN').fillna(False), name] = 'Benign'
        else:
            result[name] = pd.to_numeric(source, errors='coerce') * (ALIASES[candidates[0]][1] if candidates[0] in ALIASES else 1)
    values = result[FEATURES].to_numpy(dtype=float)
    finite = np.isfinite(values).all(axis=1)
    nonnegative = (values >= 0).all(axis=1)
    bounded = np.ones(len(result), dtype=bool)
    integral = np.ones(len(result), dtype=bool)
    contract = Flow.model_json_schema()['properties']
    for index, name in enumerate(FEATURES):
        bounded &= values[:, index] <= contract[name]['maximum']
        if contract[name]['type'] == 'integer':
            with np.errstate(invalid='ignore'):
                integral &= values[:, index] == np.floor(values[:, index])
    labeled = (result.label.notna() & result.label.ne('')).to_numpy(dtype=bool)
    valid = finite & nonnegative & bounded & integral & labeled
    reasons = dict(nonfinite_or_nonnumeric=int((~finite).sum()), negative=int((finite & ~nonnegative).sum()),
                   above_maximum=int((finite & ~bounded).sum()), fractional_count=int((finite & ~integral).sum()),
                   missing_label=int((~labeled).sum()))
    return result.loc[valid].copy(), reasons


def prepare(train_paths, test_paths, output_dir, *, chunksize=50000, seed=42,
            max_train_rows=None, max_test_rows=None, encoding='utf-8-sig'):
    train_paths = [Path(p).resolve() for p in train_paths]
    test_paths = [Path(p).resolve() for p in test_paths]
    if not train_paths or not test_paths:
        raise ValueError('Supply at least one training and one test capture file.')
    all_paths = train_paths + test_paths
    if len(set(all_paths)) != len(all_paths):
        raise ValueError('Each capture file must appear exactly once, in only one split.')
    if chunksize < 1 or any(n is not None and n < 1 for n in (max_train_rows, max_test_rows)):
        raise ValueError('Chunk sizes and row limits must be positive.')
    for path in all_paths:
        if not path.is_file():
            raise ValueError(f'Capture file does not exist: {path.name}')
    inputs = [(split, path, file_sha256(path)) for split, paths in [('train', train_paths), ('test', test_paths)] for path in paths]
    train_hashes = {digest for split, _, digest in inputs if split == 'train'}
    if any(digest in train_hashes for split, _, digest in inputs if split == 'test'):
        raise ValueError('Identical file content appears in both splits, even if file names differ.')
    output = Path(output_dir).resolve()
    if output.exists():
        raise ValueError('Output directory already exists; choose a new experiment directory.')
    output.mkdir(parents=True)
    database = output / '_preparation.sqlite3'
    connection = sqlite3.connect(database)
    report = dict(format_version=2, created_at=datetime.now(timezone.utc).isoformat(), seed=seed,
                  features=FEATURES, encoding=encoding, inputs=[], outputs={},
                  split_policy='Explicit input capture files; no random row split.',
                  deduplication='SHA-256 of ten normalized float64 features. Training conflicts use training labels only. Any test vector matching the training feature index is omitted, regardless of its label. Repeated test vectors retain the first occurrence without inspecting later labels.',
                  caveat='Matching model features do not prove the underlying full flows are duplicates. This conservative filter can remove legitimate repeated patterns. Capture independence must be checked by the researcher.')
    try:
        connection.execute('CREATE TABLE vectors (signature BLOB PRIMARY KEY, split TEXT, label TEXT, payload TEXT, source TEXT, priority TEXT, occurrences INTEGER DEFAULT 1, seen_train INTEGER, seen_test INTEGER, conflicted INTEGER DEFAULT 0)')
        insert = '''INSERT INTO vectors(signature,split,label,payload,source,priority,seen_train,seen_test)
                    VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(signature) DO UPDATE SET
                    occurrences=occurrences+1, seen_train=MAX(seen_train,excluded.seen_train),
                    seen_test=MAX(seen_test,excluded.seen_test),
                    conflicted=MAX(conflicted,CASE WHEN vectors.split='train' AND excluded.split='train'
                        AND vectors.label<>excluded.label THEN 1 ELSE 0 END)'''
        for split, path, digest in inputs:
            counts = Counter(input_rows=0,valid_rows=0,invalid_rows=0); reasons = Counter()
            for raw in pd.read_csv(path, chunksize=chunksize, dtype=str, encoding=encoding):
                clean, rejected = clean_chunk(raw)
                counts.update(input_rows=len(raw), valid_rows=len(clean), invalid_rows=len(raw)-len(clean))
                reasons.update(rejected)
                values = clean[FEATURES].to_numpy(dtype='<f8')
                values[values == 0] = 0  # Canonicalize negative zero before hashing.
                records = []
                for row, label in zip(values, clean.label):
                    signature = hashlib.sha256(row.tobytes()).digest()
                    priority = hashlib.sha256(str(seed).encode() + signature).hexdigest()
                    records.append((signature,split,str(label),json.dumps(row.tolist()),path.name,priority,int(split=='train'),int(split=='test')))
                with connection:
                    connection.executemany(insert, records)
            report['inputs'].append(dict(file=path.name,split=split,sha256=digest,**dict(counts),invalid_reasons=dict(reasons)))
            print(f'{path.name}: {counts["valid_rows"]:,} valid, {counts["invalid_rows"]:,} invalid', flush=True)
        total, unique, repeated, conflicting, overlap = connection.execute('''SELECT COALESCE(SUM(occurrences),0),COUNT(*),
                COALESCE(SUM(occurrences-1),0),COALESCE(SUM(conflicted),0),
                COALESCE(SUM(CASE WHEN seen_train=1 AND seen_test=1 THEN 1 ELSE 0 END),0) FROM vectors''').fetchone()
        report['deduplication_counts'] = dict(valid_input_rows=total,unique_feature_vectors=unique,repeated_occurrences=repeated,
                                              conflicting_label_vectors=conflicting,cross_split_feature_overlap=overlap)
        for split, limit in [('train',max_train_rows),('test',max_test_rows)]:
            labels = Counter(); destination = output / f'{split}.csv'
            candidate_labels = dict(connection.execute('SELECT label,COUNT(*) FROM vectors WHERE split=? AND conflicted=0 GROUP BY label',(split,)).fetchall())
            query = 'SELECT payload,label,source FROM vectors WHERE split=? AND conflicted=0 ORDER BY priority LIMIT ?'
            with destination.with_suffix('.csv.part').open('w',encoding='utf-8',newline='') as stream:
                writer = csv.writer(stream); writer.writerow(FEATURES + ['label','capture_file'])
                for payload, label, source in connection.execute(query,(split,limit if limit is not None else -1)):
                    values = json.loads(payload)
                    writer.writerow([int(v) if Flow.model_fields[name].annotation is int else v for name,v in zip(FEATURES,values)] + [label,source])
                    labels[label] += 1
            if not labels:
                raise ValueError(f'No usable {split} rows remain after filtering.')
            destination.with_suffix('.csv.part').replace(destination)
            report['outputs'][split] = dict(file=destination.name,sha256=file_sha256(destination),rows=sum(labels.values()),
                                           label_counts=dict(labels),candidate_label_counts=candidate_labels,row_limit=limit,
                                           sampling='Deterministic uniform feature-vector sample; no class balancing or test oversampling.')
        manifest = output / 'manifest.json'
        manifest.write_text(json.dumps(report,indent=2),encoding='utf-8')
        return report
    finally:
        connection.close()
        # This exact scratch file was created by this function; capture inputs are untouched.
        database.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--train',nargs='+',type=Path,required=True)
    parser.add_argument('--test',nargs='+',type=Path,required=True)
    parser.add_argument('--output-dir',type=Path,required=True)
    parser.add_argument('--chunksize',type=int,default=50000)
    parser.add_argument('--seed',type=int,default=42)
    parser.add_argument('--max-train-rows',type=int)
    parser.add_argument('--max-test-rows',type=int)
    parser.add_argument('--encoding',default='utf-8-sig')
    args = parser.parse_args()
    try:
        report = prepare(args.train,args.test,args.output_dir,chunksize=args.chunksize,seed=args.seed,
                         max_train_rows=args.max_train_rows,max_test_rows=args.max_test_rows,encoding=args.encoding)
    except (ValueError,UnicodeError) as error:
        parser.exit(2,f'Preparation failed: {error}\n')
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
