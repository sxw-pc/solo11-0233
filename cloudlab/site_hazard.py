"""Record a site alarm and produce a provisional evacuation roster."""
from .store import transaction,record


def alarm(db,alarm_id,zone,at):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS site_alarms(id TEXT PRIMARY KEY,zone TEXT,at INTEGER)')
        old=db.execute('SELECT id FROM site_alarms WHERE id=?',(alarm_id,)).fetchone()
        if old:return {'decision':'reused'}
        db.execute('INSERT INTO site_alarms VALUES (?,?,?)',(alarm_id,zone,at))
        record(db,'site_hazard',alarm_id,'alarm',1,{'zone':zone,'at':at})
        return {'decision':'recorded'}


def provisional_roster(db,alarm_id):
    row=db.execute('SELECT at FROM site_alarms WHERE id=?',(alarm_id,)).fetchone()
    if not row:return {'decision':'unavailable'}
    workers=[]
    for p in db.execute('SELECT worker FROM site_permits WHERE until_at>=? ORDER BY worker',(row['at'],)):
        last=db.execute('SELECT direction FROM site_swipes WHERE worker=? AND at<=? ORDER BY at DESC LIMIT 1',(p['worker'],row['at'])).fetchone()
        if last and last['direction']=='in':workers.append(p['worker'])
    return {'decision':'provisional','workers':workers}
