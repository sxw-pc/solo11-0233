from .store import transaction,record,audit_run

@audit_run('registry')
def run(db,x):
    with transaction(db):
        if x['op']=='register':
            old=db.execute('SELECT generation FROM endpoints WHERE id=?',(x['id'],)).fetchone()
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_generation'}
            state='eligible' if x['region']==x['cert_region'] else 'quarantined'
            db.execute('INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET service=excluded.service,region=excluded.region,capacity=excluded.capacity,generation=excluded.generation,lease_until=excluded.lease_until,cert_region=excluded.cert_region,state=excluded.state',
                       (x['id'],x['service'],x['region'],x['capacity'],x['generation'],x['lease_until'],x['cert_region'],state))
            record(db,'registry',x['id'],'register',x['generation'],x)
            return {'decision':state}
        row=db.execute('SELECT * FROM endpoints WHERE id=?',(x['id'],)).fetchone()
        if not row:return {'decision':'blocked','reason':'unknown_endpoint'}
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
