from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

FEATURES = ['duration_ms', 'fwd_packets', 'bwd_packets', 'fwd_bytes', 'bwd_bytes',
            'packet_length_mean', 'iat_mean_ms', 'syn_count', 'rst_count', 'dst_port']

class Flow(BaseModel):
    model_config = ConfigDict(extra='forbid', allow_inf_nan=False)
    duration_ms: float = Field(ge=0, le=1e12)
    fwd_packets: int = Field(ge=0, le=10**10)
    bwd_packets: int = Field(ge=0, le=10**10)
    fwd_bytes: int = Field(ge=0, le=10**15)
    bwd_bytes: int = Field(ge=0, le=10**15)
    packet_length_mean: float = Field(ge=0, le=1e7)
    iat_mean_ms: float = Field(ge=0, le=1e12)
    syn_count: int = Field(ge=0, le=10**10)
    rst_count: int = Field(ge=0, le=10**10)
    dst_port: int = Field(ge=0, le=65535)
    src_ip: str = Field(default='unknown', max_length=100)
    dst_ip: str = Field(default='unknown', max_length=100)
    protocol: Literal['TCP', 'UDP', 'ICMP', 'OTHER'] = 'OTHER'

class Batch(BaseModel):
    flows: list[Flow] = Field(min_length=1, max_length=2000)

class Review(BaseModel):
    status: Literal['open', 'investigating', 'resolved']
    label: str | None = Field(default=None, max_length=80)

class Replay(BaseModel):
    count: int = Field(default=24, ge=1, le=200)
