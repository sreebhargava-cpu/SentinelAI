from pathlib import Path
import numpy as np
import pandas as pd
from .schema import FEATURES, Flow

ALIASES = {
    'Flow Duration': ('duration_ms', .001), 'Total Fwd Packets': ('fwd_packets', 1),
    'Total Backward Packets': ('bwd_packets', 1), 'Total Length of Fwd Packets': ('fwd_bytes', 1),
    'Total Length of Bwd Packets': ('bwd_bytes', 1), 'Packet Length Mean': ('packet_length_mean', 1),
    'Flow IAT Mean': ('iat_mean_ms', .001), 'SYN Flag Count': ('syn_count', 1),
    'RST Flag Count': ('rst_count', 1), 'Destination Port': ('dst_port', 1), 'Label': ('label', 1),
}

def normalize(frame: pd.DataFrame, require_label=False) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = frame.columns.str.strip()
    if frame.columns.duplicated().any():
        raise ValueError('Duplicate columns after stripping whitespace.')
    for old, (new, scale) in ALIASES.items():
        if old in frame and new not in frame:
            frame[new] = frame[old] if new == 'label' else pd.to_numeric(frame[old], errors='raise') * scale
    missing = [c for c in FEATURES + (['label'] if require_label else []) if c not in frame]
    if missing:
        raise ValueError('Missing required columns: ' + ', '.join(missing))
    if frame.empty:
        raise ValueError('The dataset contains no rows.')
    for col in FEATURES:
        frame[col] = pd.to_numeric(frame[col], errors='raise')
    if not np.isfinite(frame[FEATURES].to_numpy(dtype=float)).all():
        raise ValueError('Features must be finite; remove NaN and Infinity rows explicitly.')
    for row in frame.to_dict('records'):
        Flow.model_validate({k: row[k] for k in FEATURES})
    if 'label' in frame:
        if frame['label'].isna().any():
            raise ValueError('Labels cannot be empty.')
        frame['label'] = frame['label'].astype(str).str.strip()
        frame.loc[frame['label'].str.upper().eq('BENIGN'), 'label'] = 'Benign'
        if frame['label'].eq('').any():
            raise ValueError('Labels cannot be empty.')
    return frame

def synthetic(n=2400, seed=42):
    """Intentionally separable toy traffic. Never a real-world benchmark."""
    rng = np.random.default_rng(seed)
    labels = rng.choice(['Benign', 'DoS', 'Port scan', 'Brute force', 'Botnet'], n, p=[.64,.12,.10,.08,.06])
    rows = []
    for label in labels:
        duration = rng.lognormal(5.7, 1.1)
        packets = max(1, int(rng.lognormal(3.0, .7)))
        back = max(0, int(packets * rng.uniform(.4, 1.2)))
        syn, rst, port = int(rng.integers(0, 3)), 0, int(rng.choice([80,443,53,8080]))
        size = rng.uniform(150,900)
        if label == 'DoS':
            packets *= 130; back = int(packets * .01); duration *= .04; syn = int(packets * .7); size = rng.uniform(40,90)
        elif label == 'Port scan':
            packets = int(rng.integers(1,5)); back = 0; syn=packets; rst=1; port=int(rng.integers(1,65536)); duration=rng.uniform(.1,4)
        elif label == 'Brute force':
            port=int(rng.choice([21,22,3389])); packets*=4; back=int(packets*.3); rst=int(rng.integers(2,10)); size=rng.uniform(60,150)
        elif label == 'Botnet':
            duration*=80; port=int(rng.choice([4444,6667,9001])); size=rng.uniform(50,100)
        rows.append(dict(duration_ms=round(duration,4),fwd_packets=packets,bwd_packets=back,
            fwd_bytes=int(packets*size),bwd_bytes=int(back*size*rng.uniform(.7,1.2)),packet_length_mean=round(size,2),
            iat_mean_ms=round(duration/max(1,packets+back),5),syn_count=syn,rst_count=rst,dst_port=port,
            label=label,src_ip=f'10.0.{rng.integers(1,5)}.{rng.integers(2,255)}',dst_ip=f'192.0.2.{rng.integers(2,30)}',protocol='TCP'))
    return pd.DataFrame(rows)
