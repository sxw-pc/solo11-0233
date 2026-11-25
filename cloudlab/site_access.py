"""Record site permits and directional access reader events."""
from .store import transaction,record


def permit(db,permit_id,worker,until):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS site_permits(id TEXT PRIMARY KEY,worker TEXT,until_at INTEGER)')
        old=db.execute('SELECT worker,until_at FROM site_permits WHERE id=?',(permit_id,)).fetchone()
        if old:return {'decision':'reused' if tuple(old)==(worker,until) else 'conflict'}
        if not worker or until<0:return {'decision':'invalid'}
        db.execute('INSERT INTO site_permits VALUES (?,?,?)',(permit_id,worker,until))
        record(db,'site_access',permit_id,'permit',1,{'worker':worker,'until':until})
        return {'decision':'permitted'}


def swipe(db,event_id,worker,at,direction):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS site_swipes(id TEXT PRIMARY KEY,worker TEXT,at INTEGER,direction TEXT)')
        old=db.execute('SELECT id FROM site_swipes WHERE id=?',(event_id,)).fetchone()
        if old:return {'decision':'reused'}
        if direction not in ('in','out') or at<0:return {'decision':'invalid'}
        db.execute('INSERT INTO site_swipes VALUES (?,?,?,?)',(event_id,worker,at,direction))
        record(db,'site_access',event_id,'swipe',1,{'worker':worker,'at':at,'direction':direction})
        return {'decision':'recorded'}
