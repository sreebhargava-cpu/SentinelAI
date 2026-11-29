from contextlib import asynccontextmanager
from pathlib import Path
import io
import os
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, create_model
from .schema import Batch, Review, Replay, FEATURES
from .dataset import normalize, synthetic
from .engine import Engine
from .store import Store
from .rich_features import EXTRA_SPECS, canonical_rich
from .schema import Flow
from .cic2018 import adapt_header

EnrichedFlow=create_model('EnrichedFlow',__base__=Flow,**{
    name:(float|None,Field(default=None,ge=spec[2],le=spec[3])) for name,spec in EXTRA_SPECS.items()})

class IngestionBatch(BaseModel):
    flows:list[EnrichedFlow]=Field(min_length=1,max_length=2000)

ROOT=Path(__file__).resolve().parents[2]

def create_app(model_path=None,db_path=None):
    explicit_model=model_path is not None or bool(os.getenv('SENTINEL_MODEL'))
    model=Path(model_path or os.getenv('SENTINEL_MODEL',ROOT/'models/sentinel.joblib'))
    db=Path(db_path or os.getenv('SENTINEL_DB',ROOT/'data/events.sqlite3'))

    @asynccontextmanager
    async def lifespan(app):
        if not model.exists():
            if explicit_model:
                raise RuntimeError('Configured model artifact is missing; train or supply it before starting the API.')
            Engine.train(synthetic()).save(model)
        app.state.engine=Engine.load(model)
        app.state.store=Store(db)
        yield

    app=FastAPI(title='SentinelAI',version='0.1.0',lifespan=lifespan)

    @app.get('/api/health')
    def health():
        return {'status':'ok','mode':'ml-api','provenance':app.state.engine.artifact['metadata']['provenance']}

    @app.get('/api/models')
    def models():
        return app.state.engine.artifact['metadata']

    @app.get('/api/contract')
    def contract():
        meta=app.state.engine.artifact['metadata']
        return {'required_features':meta.get('raw_features_required',FEATURES),
                'requires_enriched':meta.get('requires_enriched',False),
                'synthetic_replay_supported':not meta.get('requires_enriched',False)}

    @app.get('/api/events')
    def events():
        return app.state.store.list()

    @app.post('/api/predict')
    def predict(batch:IngestionBatch):
        required=app.state.engine.artifact['metadata'].get('raw_features_required',FEATURES)
        enriched=app.state.engine.artifact['metadata'].get('requires_enriched',False)
        if enriched:
            for flow in batch.flows:
                missing=[name for name in required if name not in flow.model_fields_set]
                if missing: raise HTTPException(422,'This model requires enriched measurements: '+', '.join(missing))
        flows=[]
        for flow in batch.flows:
            values=flow.model_dump()
            if not enriched: values={key:value for key,value in values.items() if key not in EXTRA_SPECS}
            flows.append(values)
        try:
            return app.state.store.add(app.state.engine.predict(flows))
        except ValueError as error:
            raise HTTPException(422,str(error)) from error

    @app.post('/api/replay')
    def replay(body:Replay):
        if app.state.engine.artifact['metadata'].get('requires_enriched'):
            raise HTTPException(422,'Synthetic replay does not provide enriched measurements. Import capture CSV flows for this model.')
        flows=synthetic(body.count,int(np.random.default_rng().integers(0,2**31))).drop(columns='label').to_dict('records')
        result=app.state.engine.predict(flows)
        for row in result: row['source']='synthetic-replay'
        return app.state.store.add(result)

    @app.post('/api/import')
    async def import_csv(request:Request):
        chunks=[]; size=0
        async for chunk in request.stream():
            size+=len(chunk)
            if size>2_000_000: raise HTTPException(413,'CSV exceeds 2 MB; split into smaller batches.')
            chunks.append(chunk)
        try:
            raw=pd.read_csv(io.BytesIO(b''.join(chunks)))
            enriched=app.state.engine.artifact['metadata'].get('requires_enriched',False)
            if enriched:
                input_frame=adapt_header(raw) if 'Dst Port' in raw.columns.str.strip() else raw
                frame,_,_=canonical_rich(input_frame,require_label=False)
                if len(frame)!=len(raw): raise ValueError('Invalid base measurements in CSV; no rows were imported.')
                for name in ['src_ip','dst_ip','protocol']:
                    if name in raw:frame[name]=raw.loc[frame.index,name]
                if 'protocol' not in frame and 'Protocol' in raw:
                    frame['protocol']=pd.to_numeric(raw.loc[frame.index,'Protocol'],errors='coerce').map({6:'TCP',17:'UDP',1:'ICMP'}).fillna('OTHER')
            else:
                frame=normalize(raw)
            if len(frame)>2000: raise ValueError('Import supports at most 2,000 rows per batch.')
            keys=(FEATURES+list(EXTRA_SPECS) if enriched else FEATURES)+['src_ip','dst_ip','protocol']
            records=[{k:(row[k] if pd.notna(row[k]) else None) for k in keys if k in row} for row in frame.to_dict('records')]
            batch=IngestionBatch(flows=records)
        except (ValueError,UnicodeError, pd.errors.ParserError) as exc:
            raise HTTPException(422,str(exc)) from exc
        return predict(batch)

    @app.patch('/api/events/{event_id}')
    def review(event_id:int,body:Review):
        if not app.state.store.review(event_id,body.status,body.label): raise HTTPException(404,'Event not found')
        return {'ok':True}

    @app.get('/api/feedback')
    def feedback():
        return [row for row in app.state.store.list(100000) if row.get('label')]

    # Keep missing API routes JSON; never serve the frontend as a successful API response.
    @app.api_route('/api/{path:path}',methods=['GET','POST','PUT','PATCH','DELETE'])
    def missing(path:str):
        raise HTTPException(404,'Unknown API endpoint')

    if (ROOT/'dist').exists(): app.mount('/',StaticFiles(directory=ROOT/'dist',html=True),name='dashboard')
    return app

app=create_app()
