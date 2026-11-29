import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

class Store:
    def __init__(self,path):
        self.path=str(path); Path(path).parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, label TEXT)')

    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path,timeout=20)
        try:
            with db:
                yield db
        finally:
            db.close()

    def add(self,events):
        now=datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            for event in events:
                cur=db.execute('INSERT INTO events(timestamp,body,status,label) VALUES(?,?,?,?)',(now,json.dumps(event),'open',None))
                event.update(id=cur.lastrowid,timestamp=now)
        return events

    def list(self,limit=500):
        with self.connect() as db:
            rows=db.execute('SELECT id,timestamp,body,status,label FROM events ORDER BY id DESC LIMIT ?',(limit,)).fetchall()
        return [dict(json.loads(body),id=i,timestamp=t,status=s,label=label) for i,t,body,s,label in rows]

    def review(self,event_id,status,label):
        with self.connect() as db:
            return db.execute('UPDATE events SET status=?,label=? WHERE id=?',(status,label,event_id)).rowcount>0
