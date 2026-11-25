"""Capture offline edge request counters."""
import hashlib
import json


def import_page(db, page_id, rows, received_at):
    db.execute('CREATE TABLE IF NOT EXISTS traffic_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS traffic_rows (page_id TEXT,line_no INTEGER,source TEXT,tenant TEXT,client TEXT,tick INTEGER,count INTEGER,PRIMARY KEY(page_id,line_no))')
    keys = {'source', 'tenant', 'client', 'tick', 'count'}
    if not isinstance(rows, list) or any(not isinstance(r, dict) or set(r) != keys or not isinstance(r['tick'], int) or not isinstance(r['count'], int) or r['count'] < 0 for r in rows):
        raise ValueError('invalid_traffic_page')
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    old = db.execute('SELECT digest FROM traffic_pages WHERE id=?', (page_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('traffic_page_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO traffic_pages VALUES (?,?,?)', (page_id, digest, received_at))
        for i, r in enumerate(rows, 1):
            db.execute('INSERT INTO traffic_rows VALUES (?,?,?,?,?,?,?)', (page_id, i, r['source'], r['tenant'], r['client'], r['tick'], r['count']))
    return 'captured'
