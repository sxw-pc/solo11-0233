"""Draft a provisional reward from a vulnerability report."""
from .store import transaction,record


def provisional_offer(db,offer_id,report_id,unit):
    with transaction(db):
        db.execute('CREATE TABLE IF NOT EXISTS reward_offers(id TEXT PRIMARY KEY,report_id TEXT,amount INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS security_reports(id TEXT PRIMARY KEY,researcher TEXT,fingerprint TEXT,severity INTEGER)')
        old=db.execute('SELECT amount FROM reward_offers WHERE id=?',(offer_id,)).fetchone()
        if old:return {'decision':'reused','amount':old['amount']}
        report=db.execute('SELECT severity FROM security_reports WHERE id=?',(report_id,)).fetchone()
        if not report or unit<0:return {'decision':'unavailable'}
        amount=report['severity']*unit
        db.execute('INSERT INTO reward_offers VALUES (?,?,?)',(offer_id,report_id,amount))
        record(db,'reward',offer_id,'provisional',1,{'report':report_id,'amount':amount})
        return {'decision':'offered','amount':amount}
