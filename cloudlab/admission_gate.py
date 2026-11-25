"""Provisional request admission from shared source counters."""


def decide(db, request_id, source, tenant, client, at, limit=100):
    db.execute('CREATE TABLE IF NOT EXISTS request_admissions (request_id TEXT,source TEXT,tenant TEXT,client TEXT,at INTEGER,decision TEXT)')
    try:
        row = db.execute('SELECT COALESCE(SUM(count),0) FROM traffic_rows WHERE source=? AND tick=?', (source, at)).fetchone()
    except __import__('sqlite3').OperationalError:
        row = None
    decision = 'allow' if row and row[0] <= limit else 'block'
    with db:
        db.execute('INSERT INTO request_admissions VALUES (?,?,?,?,?,?)', (request_id, source, tenant, client, at, decision))
    return decision
