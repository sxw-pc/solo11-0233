"""Capture a researcher's edge routing vulnerability report."""
from .store import transaction,record


def submit(db,report_id,researcher,fingerprint,severity):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS security_reports(id TEXT PRIMARY KEY,researcher TEXT,fingerprint TEXT,severity INTEGER)')
        old=db.execute('SELECT researcher,fingerprint,severity FROM security_reports WHERE id=?',(report_id,)).fetchone()
        if old:return {'decision':'reused' if tuple(old)==(researcher,fingerprint,severity) else 'conflict'}
        if not researcher or not fingerprint or severity<0:return {'decision':'invalid'}
        db.execute('INSERT INTO security_reports VALUES (?,?,?,?)',(report_id,researcher,fingerprint,severity))
        record(db,'security_report',report_id,'submit',1,{'researcher':researcher,'fingerprint':fingerprint,'severity':severity})
        return {'decision':'submitted'}
