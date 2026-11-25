"""Provisional customer policy report from one branch witness."""


def publish(db, branch, service, at):
    db.execute('CREATE TABLE IF NOT EXISTS history_exports (branch TEXT,service TEXT,at INTEGER,decision TEXT)')
    try:
        row = db.execute('SELECT root FROM witness_rows WHERE branch=? AND service=? ORDER BY seq DESC LIMIT 1', (branch, service)).fetchone()
    except __import__('sqlite3').OperationalError:
        row = None
    decision = 'published' if row else 'hold'
    with db:
        db.execute('INSERT INTO history_exports VALUES (?,?,?,?)', (branch, service, at, decision))
    return decision
