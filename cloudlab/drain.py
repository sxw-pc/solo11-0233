from .store import transaction,record,audit_run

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
            alt=db.execute("SELECT COALESCE(SUM(capacity),0) FROM endpoints WHERE service=? AND id!=? AND state='eligible' AND lease_until>=?",(endpoint['service'],x['endpoint'],x['now'])).fetchone()[0]
            if alt<x['remaining']:return {'decision':'blocked','reason':'no_alternate_capacity'}
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?)',(x['id'],endpoint['service'],x['endpoint'],x['remaining'],0,'draining'))
            db.executemany('INSERT INTO session_members VALUES(?,?,?,?)',[(member,x['id'],'pending',None) for member in members])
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
            session=db.execute('SELECT * FROM sessions WHERE id=?',(x['id'],)).fetchone()
            if not session:return {'decision':'blocked','reason':'unknown_session'}
            old=db.execute('SELECT * FROM moves WHERE id=?',(x['move_id'],)).fetchone()
            if old:return {'decision':'reused' if old['session_id']==x['id'] and old['amount']==x['amount'] else 'blocked','remaining':old['remaining_after'],'reason':'move_conflict' if old['amount']!=x['amount'] else None}
            if x['amount']<=0:return {'decision':'blocked','reason':'invalid_move_amount'}
            selected=[row['id'] for row in db.execute("SELECT id FROM session_members WHERE session_id=? AND state='pending' ORDER BY id LIMIT ?",(x['id'],x['amount']))]
            amount=len(selected)
            if amount==0:return {'decision':'blocked','reason':'no_pending_members'}
            db.executemany("UPDATE session_members SET state='moved',moved_by=? WHERE id=?",[(x['move_id'],member) for member in selected])
            remaining=db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='pending'",(x['id'],)).fetchone()[0]
            db.execute('UPDATE sessions SET remaining=?,moved=moved+?,state=? WHERE id=?',(remaining,amount,'complete' if remaining==0 else 'draining',x['id']))
            db.execute('INSERT INTO moves VALUES(?,?,?,?)',(x['move_id'],x['id'],x['amount'],remaining))
            record(db,'drain',x['id'],'move',session['moved']+amount,x)
            return {'decision':'complete' if remaining==0 else 'draining','remaining':remaining,'moved_members':selected}
        raise ValueError(x['op'])
