"""Explicit nominal CICFlowMeter-V3 header adapter. No target statistics are fitted."""
from pathlib import Path
import pandas as pd
from .rich_features import EXTRA_SPECS, canonical_rich, RAW_FEATURES

# Match documented measurement names and units, never the label distribution.
HEADERS={
    'Dst Port':'Destination Port','Tot Fwd Pkts':'Total Fwd Packets','Tot Bwd Pkts':'Total Backward Packets',
    'TotLen Fwd Pkts':'Total Length of Fwd Packets','TotLen Bwd Pkts':'Total Length of Bwd Packets',
    'Pkt Len Mean':'Packet Length Mean','SYN Flag Cnt':'SYN Flag Count','RST Flag Cnt':'RST Flag Count',
    'Fwd Pkt Len Min':'Fwd Packet Length Min','Fwd Pkt Len Max':'Fwd Packet Length Max',
    'Fwd Pkt Len Mean':'Fwd Packet Length Mean','Fwd Pkt Len Std':'Fwd Packet Length Std',
    'Bwd Pkt Len Min':'Bwd Packet Length Min','Bwd Pkt Len Max':'Bwd Packet Length Max',
    'Bwd Pkt Len Mean':'Bwd Packet Length Mean','Bwd Pkt Len Std':'Bwd Packet Length Std',
    'Pkt Len Std':'Packet Length Std','FIN Flag Cnt':'FIN Flag Count','PSH Flag Cnt':'PSH Flag Count',
    'ACK Flag Cnt':'ACK Flag Count','URG Flag Cnt':'URG Flag Count',
    'Fwd Header Len':'Fwd Header Length','Bwd Header Len':'Bwd Header Length',
    'Init Fwd Win Byts':'Init_Win_bytes_forward','Init Bwd Win Byts':'Init_Win_bytes_backward',
    'Fwd Act Data Pkts':'act_data_pkt_fwd','Fwd Seg Size Min':'min_seg_size_forward',
}


def adapt_header(frame):
    frame=frame.copy();frame.columns=frame.columns.str.strip()
    return frame.rename(columns={key:value for key,value in HEADERS.items() if key in frame})


def convert_after_freeze(source,destination,chunksize=30000):
    """Materialize canonical measurements only after the final-evaluation gate opens."""
    destination=Path(destination)
    if destination.exists():raise ValueError('Refusing to overwrite adapted final data.')
    count=valid=0
    for raw in pd.read_csv(source,chunksize=chunksize,dtype=str,encoding='utf-8-sig'):
        count+=len(raw)
        clean,_,_=canonical_rich(adapt_header(raw))
        valid+=len(clean)
        clean[RAW_FEATURES+['label']].to_csv(destination,mode='w' if count==len(raw) else 'a',index=False,header=count==len(raw))
    return dict(source_rows=count,valid_base_rows=valid,base_rejected=count-valid,
        adapter='Fixed CICFlowMeter-V3 header/unit mapping; no feature selection or target-data fitting.',
        limitation='Matching names/nominal units do not establish identical extractor semantics across dataset versions.')
