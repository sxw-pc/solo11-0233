import json
from .store import transaction,record,audit_run

@audit_run('route')
def run(db,x):
    with transaction(db):
        if x['op']=='decide':
            policy=db.execute("SELECT * FROM policies WHERE service=? AND state='active'",(x['service'],)).fetchone()
            if not policy:return {'decision':'blocked','reason':'no_active_policy'}
            weights=json.loads(policy['weights'])
            eligible={r:db.execute("SELECT COALESCE(SUM(capacity),0) FROM endpoints WHERE service=? AND region=? AND state='eligible' AND lease_until>=?",(x['service'],r,x['now'])).fetchone()[0] for r in weights}
            old=db.execute('SELECT region FROM affinity WHERE service=? AND tenant=?',(x['service'],x['tenant'])).fetchone()
            bucket=sum(x['tenant'].encode())%100
            weighted=[]
            for region,weight in sorted(weights.items()): weighted.extend([region]*weight)
            preferred=old['region'] if old else weighted[bucket]
            if eligible.get(preferred,0)<x.get('units',1):
                candidates=[r for r in sorted(weights) if eligible[r]>=x.get('units',1)]
                if not candidates:return {'decision':'blocked','reason':'no_healthy_capacity'}
                preferred=candidates[0]
            db.execute('INSERT INTO affinity VALUES(?,?,?,?) ON CONFLICT(service,tenant) DO UPDATE SET region=excluded.region,policy=excluded.policy',(x['service'],x['tenant'],preferred,policy['id']))
            record(db,'route',x['tenant'],'decide',policy['generation'],{'region':preferred,'policy':policy['id']})
            return {'decision':'routed','region':preferred,'policy':policy['id']}
        if x['op']=='draft':
            old=db.execute('SELECT generation FROM policies WHERE id=?',(x['id'],)).fetchone()
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_policy'}
            db.execute('INSERT INTO policies VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,weights=excluded.weights,state=excluded.state',
                       (x['id'],x['service'],x['generation'],json.dumps(x['weights'],sort_keys=True),'draft'))
            record(db,'route',x['id'],'draft',x['generation'],x)
            return {'decision':'draft'}
        policy=db.execute('SELECT * FROM policies WHERE id=?',(x['id'],)).fetchone()
        if not policy:return {'decision':'blocked','reason':'unknown_policy'}
        weights=json.loads(policy['weights']); now=x['now']
        if sum(weights.values())!=100:return {'decision':'blocked','reason':'weight_sum'}
        totals={r:db.execute("SELECT COALESCE(SUM(capacity),0) FROM endpoints WHERE service=? AND region=? AND state='eligible' AND lease_until>=?",(policy['service'],r,now)).fetchone()[0] for r in weights}
        short=[r for r,w in weights.items() if totals[r]<w]
        for region,weight in weights.items():
            db.execute('INSERT INTO decisions(policy,region,available,required,result) VALUES(?,?,?,?,?)',(x['id'],region,totals[region],weight,'blocked' if region in short else 'ready'))
        if short:return {'decision':'blocked','reason':'insufficient_capacity','regions':short}
        db.execute("UPDATE policies SET state='superseded' WHERE service=? AND state='active'",(policy['service'],))
        db.execute("UPDATE policies SET state='active' WHERE id=?",(x['id'],))
        record(db,'route',x['id'],'activate',policy['generation'],{'totals':totals})
        return {'decision':'active','capacity':totals}
