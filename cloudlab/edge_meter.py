"""Capture edge byte counter pages and issue a provisional carrier charge."""
import hashlib
import json
from .store import transaction,record


def capture_page(db,page_id,rows):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS edge_pages(id TEXT PRIMARY KEY,digest TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS edge_rows(page_id TEXT,line_no INTEGER,endpoint TEXT,tenant TEXT,service TEXT,at INTEGER,bytes INTEGER,PRIMARY KEY(page_id,line_no))')
        if not isinstance(rows,list) or any(not isinstance(r,dict) or set(r)!={'endpoint','tenant','service','at','bytes'} or min(r['at'],r['bytes'])<0 for r in rows):
            return {'decision':'invalid_page'}
        digest=hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        old=db.execute('SELECT digest FROM edge_pages WHERE id=?',(page_id,)).fetchone()
        if old:return {'decision':'reused' if old['digest']==digest else 'conflict'}
        db.execute('INSERT INTO edge_pages VALUES (?,?)',(page_id,digest))
        db.executemany('INSERT INTO edge_rows VALUES (?,?,?,?,?,?,?)',[(page_id,i,r['endpoint'],r['tenant'],r['service'],r['at'],r['bytes']) for i,r in enumerate(rows,1)])
        record(db,'edge_meter',page_id,'capture',1,{'rows':rows,'digest':digest})
        return {'decision':'captured','rows':len(rows)}


def provisional_carrier_charge(db,charge_id,endpoint,rate):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS carrier_charges(id TEXT PRIMARY KEY,endpoint TEXT,amount INTEGER)')
        old=db.execute('SELECT amount FROM carrier_charges WHERE id=?',(charge_id,)).fetchone()
        if old:return {'decision':'reused','amount':old['amount']}
        if not db.execute('SELECT id FROM endpoints WHERE id=?',(endpoint,)).fetchone() or rate<0:
            return {'decision':'unavailable'}
        amount=db.execute('SELECT COALESCE(SUM(bytes),0)*? FROM edge_rows WHERE endpoint=?',(rate,endpoint)).fetchone()[0]
        db.execute('INSERT INTO carrier_charges VALUES (?,?,?)',(charge_id,endpoint,amount))
        record(db,'edge_meter',charge_id,'charge',1,{'endpoint':endpoint,'amount':amount})
        return {'decision':'issued','amount':amount}
