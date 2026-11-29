from contextlib import asynccontextmanager
from pathlib import Path
import io
import os
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from .schema import Batch, Review, Replay, FEATURES
from .dataset import normalize, synthetic
from .engine import Engine
from .store import Store

ROOT=Path(__file__).resolve().parents[2]

def create_app(model_path=None,db_path=None):
    model=Path(model_path or os.getenv('SENTINEL_MODEL',ROOT/'models/sentinel.joblib'))
    db=Path(db_path or os.getenv('SENTINEL_DB',ROOT/'data/events.sqlite3'))

    @asynccontextmanager
    async def lifespan(app):
        if not model.exists():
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

    @app.get('/api/events')
    def events():
        return app.state.store.list()

    @app.post('/api/predict')
    def predict(batch:Batch):
        return app.state.store.add(app.state.engine.predict([f.model_dump() for f in batch.flows]))

    @app.post('/api/replay')
    def replay(body:Replay):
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
            frame=normalize(pd.read_csv(io.BytesIO(b''.join(chunks))))
            if len(frame)>2000: raise ValueError('Import supports at most 2,000 rows per batch.')
            records=[{k:row[k] for k in FEATURES+['src_ip','dst_ip','protocol'] if k in row and pd.notna(row[k])} for row in frame.to_dict('records')]
            batch=Batch(flows=records)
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
