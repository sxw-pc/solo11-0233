"""Capture an edge site's electrical source telemetry."""
from .store import transaction,record


def capture(db,event_id,source,at,watts,breaker):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS power_readings(id TEXT PRIMARY KEY,source TEXT,at INTEGER,watts INTEGER,breaker TEXT)')
        old=db.execute('SELECT source,at,watts,breaker FROM power_readings WHERE id=?',(event_id,)).fetchone()
        if old:return {'decision':'reused' if tuple(old)==(source,at,watts,breaker) else 'conflict'}
        if at<0 or watts<0:return {'decision':'invalid'}
        db.execute('INSERT INTO power_readings VALUES (?,?,?,?,?)',(event_id,source,at,watts,breaker))
        record(db,'power_meter',event_id,'capture',1,{'source':source,'at':at,'watts':watts,'breaker':breaker})
        return {'decision':'captured'}
