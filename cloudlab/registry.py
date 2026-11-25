from .store import transaction,record,audit_run

@audit_run('registry')
def run(db,x):
    with transaction(db):
        if x['op']=='register':
            if not isinstance(x['capacity'],int) or isinstance(x['capacity'],bool) or x['capacity']<=0:
                return {'decision':'blocked','reason':'invalid_capacity'}
            old=db.execute('SELECT * FROM endpoints WHERE id=?',(x['id'],)).fetchone()
            if old and (old['service']!=x['service'] or old['region']!=x['region']):return {'decision':'blocked','reason':'endpoint_identity_conflict'}
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_generation'}
            # A new generation retains health and drain state. Registration is
            # not evidence that a quarantined endpoint recovered.
            state=old['state'] if old else 'registered'
            db.execute('INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET service=excluded.service,region=excluded.region,capacity=excluded.capacity,generation=excluded.generation,lease_until=excluded.lease_until,cert_region=excluded.cert_region,state=excluded.state',
                       (x['id'],x['service'],x['region'],x['capacity'],x['generation'],0,'',state))
            record(db,'registry',x['id'],'register',x['generation'],x)
            return {'decision':state}
        row=db.execute('SELECT * FROM endpoints WHERE id=?',(x['id'],)).fetchone()
        if not row:return {'decision':'blocked','reason':'unknown_endpoint'}
        if x['op']=='attest':
            if row['state']=='draining':return {'decision':'blocked','reason':'drain_in_progress'}
            last=db.execute('SELECT MAX(revision) FROM attestations WHERE endpoint=?',(x['id'],)).fetchone()[0]
            if last is not None and x['revision']<=last:return {'decision':'blocked','reason':'stale_attestation'}
            trusted=int(x['cert_region']==row['region'])
            db.execute('INSERT INTO attestations VALUES(?,?,?,?)',(x['id'],x['revision'],x['cert_region'],trusted))
            recent=[r[0] for r in db.execute('SELECT ok FROM observations WHERE endpoint=? ORDER BY at DESC LIMIT 2',(x['id'],))]
            if not trusted:
                state='quarantined'
            elif row['state']=='quarantined' and recent and recent!=[1,1]:
                state='quarantined'
            else:
                state='eligible'
            db.execute('UPDATE endpoints SET cert_region=?,state=? WHERE id=?',(x['cert_region'],state,x['id']))
            record(db,'registry',x['id'],'attest',x['revision'],x)
            return {'decision':state}
        if x['op']=='renew':
            last=db.execute('SELECT MAX(revision) FROM endpoint_leases WHERE endpoint=?',(x['id'],)).fetchone()[0]
            if last is not None and x['revision']<=last:return {'decision':'blocked','reason':'stale_lease_revision'}
            db.execute('INSERT INTO endpoint_leases VALUES(?,?,?)',(x['id'],x['revision'],x['until']))
            db.execute('UPDATE endpoints SET lease_until=? WHERE id=?',(x['until'],x['id']))
            record(db,'registry',x['id'],'renew',x['revision'],x)
            return {'decision':'leased','until':x['until']}
        if x['op']=='probe':
            last=db.execute('SELECT MAX(at) FROM observations WHERE endpoint=?',(x['id'],)).fetchone()[0]
            if last is not None and x['at']<=last:return {'decision':'blocked','reason':'out_of_order'}
            db.execute('INSERT INTO observations(endpoint,at,ok) VALUES(?,?,?)',(x['id'],x['at'],int(x['ok'])))
            recent=[r[0] for r in db.execute('SELECT ok FROM observations WHERE endpoint=? ORDER BY at DESC LIMIT 2',(x['id'],))]
            state='quarantined' if len(recent)==2 and recent==[0,0] else 'eligible' if len(recent)==2 and recent==[1,1] and row['cert_region']==row['region'] else row['state']
            if row['state']=='draining':state='draining'
            db.execute('UPDATE endpoints SET state=? WHERE id=?',(state,x['id']))
            record(db,'registry',x['id'],'probe',row['generation'],x)
            return {'decision':state}
        if x['op']=='eligible':
            return {'decision':'eligible' if row['state']=='eligible' and row['lease_until']>=x['now'] else 'blocked','reason':'lease_or_health'}
        raise ValueError(x['op'])
