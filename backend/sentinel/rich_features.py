"""Versioned flow measurements; no identifiers, filenames, timestamps, or labels as predictors."""
import numpy as np
import pandas as pd
from .schema import FEATURES
from .prepare import clean_chunk

# canonical: (CIC header, unit multiplier, minimum, maximum)
EXTRA_SPECS = {
    'fwd_length_min': ('Fwd Packet Length Min',1,0,1e7),
    'fwd_length_max': ('Fwd Packet Length Max',1,0,1e7),
    'fwd_length_mean': ('Fwd Packet Length Mean',1,0,1e7),
    'fwd_length_std': ('Fwd Packet Length Std',1,0,1e7),
    'bwd_length_min': ('Bwd Packet Length Min',1,0,1e7),
    'bwd_length_max': ('Bwd Packet Length Max',1,0,1e7),
    'bwd_length_mean': ('Bwd Packet Length Mean',1,0,1e7),
    'bwd_length_std': ('Bwd Packet Length Std',1,0,1e7),
    'packet_length_std': ('Packet Length Std',1,0,1e7),
    'iat_std_ms': ('Flow IAT Std',.001,0,1e12),
    'iat_min_ms': ('Flow IAT Min',.001,0,1e12),
    'iat_max_ms': ('Flow IAT Max',.001,0,1e12),
    'fwd_iat_mean_ms': ('Fwd IAT Mean',.001,0,1e12),
    'fwd_iat_std_ms': ('Fwd IAT Std',.001,0,1e12),
    'bwd_iat_mean_ms': ('Bwd IAT Mean',.001,0,1e12),
    'bwd_iat_std_ms': ('Bwd IAT Std',.001,0,1e12),
    'fin_count': ('FIN Flag Count',1,0,1e10),
    'psh_count': ('PSH Flag Count',1,0,1e10),
    'ack_count': ('ACK Flag Count',1,0,1e10),
    'urg_count': ('URG Flag Count',1,0,1e10),
    'fwd_header_bytes': ('Fwd Header Length',1,0,1e15),
    'bwd_header_bytes': ('Bwd Header Length',1,0,1e15),
    'init_window_fwd': ('Init_Win_bytes_forward',1,-1,65535),
    'init_window_bwd': ('Init_Win_bytes_backward',1,-1,65535),
    'active_mean_ms': ('Active Mean',.001,0,1e12),
    'active_std_ms': ('Active Std',.001,0,1e12),
    'idle_mean_ms': ('Idle Mean',.001,0,1e12),
    'idle_std_ms': ('Idle Std',.001,0,1e12),
    'active_fwd_packets': ('act_data_pkt_fwd',1,0,1e10),
    'min_segment_bytes': ('min_seg_size_forward',1,0,1e7),
}
RAW_FEATURES = FEATURES + list(EXTRA_SPECS)
DERIVED = ['packet_rate_per_ms','byte_rate_per_ms','fwd_packet_fraction','fwd_byte_fraction','bytes_per_packet','syn_fraction']
RICH_FEATURES = RAW_FEATURES + DERIVED
FEATURE_SETS = {'compact': FEATURES, 'rich': RICH_FEATURES,
                'rich_no_port': [f for f in RICH_FEATURES if f != 'dst_port']}


def canonical_rich(frame, require_label=True):
    """Reject invalid base measurements, mark invalid rich cells missing using fixed rules."""
    raw = frame.copy(); raw.columns = raw.columns.str.strip()
    if require_label:
        base, reasons = clean_chunk(raw)
    else:
        # The temporary label is used only by fixed row validation, never as a predictor.
        raw['label']='unlabeled'; base,reasons=clean_chunk(raw)
    missing_cells={}
    for name,(header,scale,minimum,maximum) in EXTRA_SPECS.items():
        source = name if name in raw else header
        if source not in raw: raise ValueError(f'Enriched model requires column: {name} (CIC: {header})')
        values=pd.to_numeric(raw.loc[base.index,source],errors='coerce')*(scale if source==header else 1)
        if isinstance(values,pd.DataFrame): raise ValueError(f'Ambiguous rich column: {source}')
        valid=np.isfinite(values) & values.between(minimum,maximum)
        if name.startswith('init_window_'): valid &= values.ne(-1)
        base[name]=values.where(valid,np.nan)
        missing_cells[name]=int(base[name].isna().sum())
    return base, reasons, missing_cells


FEATURE_TRANSFORM_VERSION = 2


def model_matrix(frame, feature_set, transform_version=1):
    """Unversioned historical artifacts retain the original smoothed ratios."""
    if transform_version not in (1, 2):
        raise ValueError(f"Unsupported feature transform version: {transform_version}")
    missing=[name for name in RAW_FEATURES if name not in frame]
    if feature_set!='compact' and missing: raise ValueError('Missing enriched flow measurements: '+', '.join(missing))
    result=frame.copy()
    total=result.fwd_packets+result.bwd_packets
    byte_total=result.fwd_bytes+result.bwd_bytes
    safe_total = total + 1 if transform_version == 1 else np.maximum(total, 1)
    safe_byte_total = byte_total + 1 if transform_version == 1 else np.maximum(byte_total, 1)
    result['packet_rate_per_ms']=total/result.duration_ms.clip(lower=.001)
    result['byte_rate_per_ms']=byte_total/result.duration_ms.clip(lower=.001)
    result['fwd_packet_fraction']=result.fwd_packets/safe_total
    result['fwd_byte_fraction']=result.fwd_bytes/safe_byte_total
    result['bytes_per_packet']=byte_total/safe_total
    result['syn_fraction']=result.syn_count/safe_total
    for name in ['init_window_fwd','init_window_bwd']:
        if name in result: result[name]=result[name].mask(result[name].eq(-1))
    return result[FEATURE_SETS[feature_set]].to_numpy(dtype=float)


def log_transform(values):
    # Fixed transformation; learned imputation happens inside each fitted pipeline.
    return np.sign(values)*np.log1p(np.abs(values))
