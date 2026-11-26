import json
from .store import transaction,record,audit_run
from . import recommission as rc

@audit_run('drain')
def run(db,x):
    with transaction(db):
        if x['op']=='begin':
            existing=db.execute('SELECT * FROM sessions WHERE id=?',(x['id'],)).fetchone()
            if existing:return {'decision':'reused' if existing['endpoint']==x['endpoint'] else 'blocked','state':existing['state'],'reason':'session_conflict' if existing['endpoint']!=x['endpoint'] else None}
            members=x.get('members',[])
            if len(members)!=x['remaining'] or len(set(members))!=len(members):return {'decision':'blocked','reason':'session_members_mismatch'}
            endpoint=db.execute('SELECT * FROM endpoints WHERE id=?',(x['endpoint'],)).fetchone()
            if not endpoint:return {'decision':'blocked','reason':'unknown_endpoint'}
            if endpoint['state']!='eligible' or endpoint['lease_until']<x['now']:
                return {'decision':'blocked','reason':'source_not_eligible'}
            if not rc.endpoint_admittable(db,endpoint,x['now']):
                return {'decision':'blocked','reason':'recommission_decision_required'}
            alt=db.execute("SELECT COALESCE(SUM(e.capacity-COALESCE((SELECT SUM(a.units) FROM affinity a WHERE a.endpoint=e.id),0)-COALESCE((SELECT COUNT(*) FROM session_members m WHERE m.target_endpoint=e.id AND m.state='moved'),0)),0) FROM endpoints e WHERE e.service=? AND e.id!=? AND e.state='eligible' AND e.lease_until>=?",(endpoint['service'],x['endpoint'],x['now'])).fetchone()[0]
            if alt<x['remaining']:return {'decision':'blocked','reason':'no_alternate_capacity'}
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',(x['id'],endpoint['service'],x['endpoint'],x['remaining'],0,'draining'))
            db.executemany('INSERT INTO session_members VALUES(?,?,?,?,?)',[(member,x['id'],'pending',None,None) for member in members])
            db.execute("UPDATE endpoints SET state='draining' WHERE id=?",(x['endpoint'],))
            record(db,'drain',x['id'],'begin',1,x)
            return {'decision':'draining','alternate':alt}
        if x['op']=='lease':
            old=db.execute('SELECT * FROM failovers WHERE service=?',(x['service'],)).fetchone()
            if old and (x['generation']<=old['generation'] or old['state']=='active'):
                return {'decision':'blocked','reason':'lease_conflict'}
            db.execute('INSERT INTO failovers VALUES(?,?,?,?) ON CONFLICT(service) DO UPDATE SET holder=excluded.holder,generation=excluded.generation,state=excluded.state',(x['service'],x['holder'],x['generation'],'active'))
            record(db,'drain',x['service'],'lease',x['generation'],x)
            return {'decision':'leased'}
        if x['op']=='release_lease':
            old=db.execute('SELECT * FROM failovers WHERE service=?',(x['service'],)).fetchone()
            if not old or old['holder']!=x['holder'] or old['generation']!=x['generation']:
                return {'decision':'blocked','reason':'not_lease_holder'}
            db.execute("UPDATE failovers SET state='released' WHERE service=?",(x['service'],))
            record(db,'drain',x['service'],'release_lease',x['generation'],x)
            return {'decision':'released'}
        if x['op']=='move':
            return perform_move(db,x)
        raise ValueError(x['op'])

def perform_move(db,x):
    """Plain (non-audited) move core shared with recommission failover.

    Caller owns the transaction and the surrounding audit decision.  Replays
    and duplicate move ids keep the existing idempotency contract.
    """
    session=db.execute('SELECT * FROM sessions WHERE id=?',(x['id'],)).fetchone()
    if not session:return {'decision':'blocked','reason':'unknown_session'}
    old=db.execute('SELECT * FROM moves WHERE id=?',(x['move_id'],)).fetchone()
    if old:return {'decision':'reused' if old['session_id']==x['id'] and old['amount']==x['amount'] and old['target_endpoint']==x['target'] else 'blocked','remaining':old['remaining_after'],'reason':'move_conflict' if old['amount']!=x['amount'] or old['target_endpoint']!=x['target'] else None}
    if x['amount']<=0:return {'decision':'blocked','reason':'invalid_move_amount'}
    lease=db.execute("SELECT * FROM failovers WHERE service=? AND state='active'",(session['service'],)).fetchone()
    if not lease or lease['holder']!=x['holder'] or lease['generation']!=x['generation']:
        return {'decision':'blocked','reason':'missing_failover_lease'}
    target=db.execute("SELECT * FROM endpoints WHERE id=? AND service=? AND state='eligible' AND lease_until>=?",(x['target'],session['service'],x['now'])).fetchone()
    if not target or target['id']==session['endpoint']:return {'decision':'blocked','reason':'invalid_target'}
    if not rc.endpoint_admittable(db,target,x['now']):
        return {'decision':'blocked','reason':'recommission_decision_required'}
    selected=[row['id'] for row in db.execute("SELECT id FROM session_members WHERE session_id=? AND state='pending' ORDER BY id LIMIT ?",(x['id'],x['amount']))]
    amount=len(selected)
    if amount==0:return {'decision':'blocked','reason':'no_pending_members'}
    occupied=db.execute('SELECT COALESCE(SUM(units),0) FROM affinity WHERE endpoint=?',(target['id'],)).fetchone()[0]
    moved=db.execute("SELECT COUNT(*) FROM session_members WHERE target_endpoint=? AND state='moved'",(target['id'],)).fetchone()[0]
    if target['capacity']-occupied-moved<amount:return {'decision':'blocked','reason':'target_capacity'}
    db.executemany("UPDATE session_members SET state='moved',moved_by=?,target_endpoint=? WHERE id=?",[(x['move_id'],target['id'],member) for member in selected])
    remaining=db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='pending'",(x['id'],)).fetchone()[0]
    db.execute('UPDATE sessions SET remaining=?,moved=moved+?,state=? WHERE id=?',(remaining,amount,'complete' if remaining==0 else 'draining',x['id']))
    db.execute('INSERT INTO moves VALUES(?,?,?,?,?)',(x['move_id'],x['id'],target['id'],x['amount'],remaining))
    record(db,'drain',x['id'],'move',session['moved']+amount,x)
    return {'decision':'complete' if remaining==0 else 'draining','remaining':remaining,'target':target['id'],'moved_members':selected}
