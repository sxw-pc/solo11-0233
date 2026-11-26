from .store import transaction,record,audit_run
from . import recommission as rc

@audit_run('registry')
def run(db,x):
    with transaction(db):
        if x['op']=='register':
            if not isinstance(x['capacity'],int) or isinstance(x['capacity'],bool) or x['capacity']<=0:
                return {'decision':'blocked','reason':'invalid_capacity'}
            old=db.execute('SELECT * FROM endpoints WHERE id=?',(x['id'],)).fetchone()
            if old and old['service']!=x['service']:return {'decision':'blocked','reason':'endpoint_identity_conflict'}
            region_change=old and old['region']!=x['region']
            confirmed_move=rc.first(x,'allow_region_change','region_change_confirmed',
                                    'confirm_region_change','dc_migration',default=False)
            if region_change and not (confirmed_move and rc._truthy(confirmed_move)
                                      and rc.first(x,'device_id','device') is not None
                                      and x['generation']>old['generation']):
                return {'decision':'blocked','reason':'endpoint_identity_conflict'}
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_generation'}
            # A new generation retains health and drain state. Registration is
            # not evidence that a quarantined endpoint recovered.
            state=old['state'] if old else 'registered'
            db.execute('INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET service=excluded.service,region=excluded.region,capacity=excluded.capacity,generation=excluded.generation,lease_until=excluded.lease_until,cert_region=excluded.cert_region,state=excluded.state',
                       (x['id'],x['service'],x['region'],x['capacity'],x['generation'],0,'',state))
            if region_change:
                rc.record_relocation(db,x['id'],x['generation'],old['region'],x['region'],
                                     rc._as_int(rc.first(x,'at','now',default=x['generation'])))
            if rc.first(x,'device_id','device','process_id','process','cert_version','cert_revision') is not None:
                rc.bind_identity(db,x,x['id'],x['generation'])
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
            # A cert revision may also carry an explicit cert version /
            # validity window that binds attested probe pages to this cert.
            if rc.first(x,'cert_version','cert_revision','not_before','effective_at') is not None \
                    or rc.identity_bound(db,x['id'],row['generation']):
                cert_payload=dict(x)
                cert_payload.setdefault('cert_version', rc.first(x,'cert_version','cert_revision',
                                                                 default='rev%s'%x['revision']))
                rc.bind_identity(db,cert_payload,x['id'],row['generation'])
            strict=rc.strict_epoch(db,row,x)
            recent=[r[0] for r in db.execute('SELECT ok FROM observations WHERE endpoint=? ORDER BY at DESC LIMIT 2',(x['id'],))]
            if not trusted:
                state='quarantined'
            elif strict and row['state']=='quarantined':
                # Device regime: a new certificate cannot borrow old
                # generation successes; only a valid restore clears this.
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
            if rc.strict_epoch(db,row,x):
                result=rc.accept_probe(db,x,row)
                record(db,'registry',x['id'],'probe',row['generation'],
                       {'seq':rc.first(x,'seq','sequence'),'accepted':result.get('accepted'),
                        'reason':result.get('reason')})
                return result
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
            healthy=row['state']=='eligible' and row['lease_until']>=x['now']
            if healthy and rc.latest_case(db,x['id']) is not None \
                    and rc.active_restore(db,row,x['now']) is None:
                return {'decision':'blocked','reason':'recommission_decision_required'}
            return {'decision':'eligible' if healthy else 'blocked','reason':'lease_or_health'}
        raise ValueError(x['op'])
