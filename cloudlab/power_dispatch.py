"""Draft available source power from the latest readings."""
from .store import transaction,record


def provisional_plan(db,plan_id,at):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS power_plans(id TEXT PRIMARY KEY,at INTEGER,watts INTEGER)')
        old=db.execute('SELECT watts FROM power_plans WHERE id=?',(plan_id,)).fetchone()
        if old:return {'decision':'reused','watts':old['watts']}
        rows=db.execute('SELECT source,MAX(at) FROM power_readings WHERE at<=? GROUP BY source',(at,)).fetchall()
        watts=sum(db.execute('SELECT watts FROM power_readings WHERE source=? AND at=? ORDER BY id DESC LIMIT 1',(r[0],r[1])).fetchone()[0] for r in rows)
        db.execute('INSERT INTO power_plans VALUES (?,?,?)',(plan_id,at,watts))
        record(db,'power_dispatch',plan_id,'provisional',1,{'at':at,'watts':watts})
        return {'decision':'planned','watts':watts}
