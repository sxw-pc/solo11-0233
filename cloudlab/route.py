import json
from .store import transaction,record,audit_run,canonical,route_binding_material,route_chain_root

@audit_run('route')
def run(db,x):
    with transaction(db):
        if x['op']=='decide':
            policy=db.execute("SELECT * FROM policies WHERE service=? AND state='active'",(x['service'],)).fetchone()
            if not policy:return {'decision':'blocked','reason':'no_active_policy'}
            weights=json.loads(policy['weights'])
            units=x.get('units',1)
            if units<=0:return {'decision':'blocked','reason':'invalid_units'}
            old=db.execute('SELECT * FROM affinity WHERE service=? AND tenant=?',(x['service'],x['tenant'])).fetchone()
            if old and old['units']!=units:return {'decision':'blocked','reason':'affinity_units_conflict'}
            if old and db.execute("SELECT 1 FROM endpoints WHERE id=? AND service=? AND region=? AND state='eligible' AND lease_until>=?",(old['endpoint'],x['service'],old['region'],x['now'])).fetchone():
                return {'decision':'reused','region':old['region'],'endpoint':old['endpoint'],'policy':old['policy']}
            bucket=sum(x['tenant'].encode())%100
            weighted=[]
            for region,weight in sorted(weights.items()): weighted.extend([region]*weight)
            preferred=old['region'] if old else weighted[bucket]
            chosen=None
            for region in [preferred]+[r for r in sorted(weights) if r!=preferred]:
                for endpoint in db.execute("SELECT * FROM endpoints WHERE service=? AND region=? AND state='eligible' AND lease_until>=? ORDER BY id",(x['service'],region,x['now'])):
                    affinity_units=db.execute('SELECT COALESCE(SUM(units),0) FROM affinity WHERE endpoint=? AND NOT (service=? AND tenant=?)',(endpoint['id'],x['service'],x['tenant'])).fetchone()[0]
                    moved=db.execute("SELECT COUNT(*) FROM session_members WHERE target_endpoint=? AND state='moved'",(endpoint['id'],)).fetchone()[0]
                    if endpoint['capacity']-affinity_units-moved>=units:
                        chosen=endpoint;break
                if chosen:break
            if not chosen:return {'decision':'blocked','reason':'no_healthy_capacity'}
            db.execute('INSERT INTO affinity VALUES(?,?,?,?,?,?) ON CONFLICT(service,tenant) DO UPDATE SET region=excluded.region,endpoint=excluded.endpoint,units=excluded.units,policy=excluded.policy',(x['service'],x['tenant'],chosen['region'],chosen['id'],units,policy['id']))
            record(db,'route',x['tenant'],'decide',policy['generation'],{'region':chosen['region'],'endpoint':chosen['id'],'units':units,'policy':policy['id']})
            return {'decision':'routed','region':chosen['region'],'endpoint':chosen['id'],'policy':policy['id']}
        if x['op']=='draft':
            weights=x.get('weights')
            if not isinstance(weights,dict) or not weights or any(not isinstance(v,int) or isinstance(v,bool) or v<0 or v>100 for v in weights.values()):
                return {'decision':'blocked','reason':'invalid_weights'}
            old=db.execute('SELECT generation,state FROM policies WHERE id=?',(x['id'],)).fetchone()
            if old and old['state']=='active':return {'decision':'blocked','reason':'active_policy_immutable'}
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_policy'}
            db.execute('INSERT INTO policies VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,weights=excluded.weights,state=excluded.state',
                       (x['id'],x['service'],x['generation'],json.dumps(x['weights'],sort_keys=True),'draft'))
            record(db,'route',x['id'],'draft',x['generation'],x)
            return {'decision':'draft'}
        policy=db.execute('SELECT * FROM policies WHERE id=?',(x['id'],)).fetchone()
        if not policy:return {'decision':'blocked','reason':'unknown_policy'}
        weights=json.loads(policy['weights']); now=x['now']
        if sum(weights.values())!=100:return {'decision':'blocked','reason':'weight_sum'}
        totals={r:db.execute("SELECT COALESCE(SUM(e.capacity-COALESCE((SELECT SUM(a.units) FROM affinity a WHERE a.endpoint=e.id),0)-COALESCE((SELECT COUNT(*) FROM session_members m WHERE m.target_endpoint=e.id AND m.state='moved'),0)),0) FROM endpoints e WHERE e.service=? AND e.region=? AND e.state='eligible' AND e.lease_until>=?",(policy['service'],r,now)).fetchone()[0] for r in weights}
        short=[r for r,w in weights.items() if totals[r]<w]
        if x['op']=='plan':
            old=db.execute('SELECT * FROM route_plans WHERE id=?',(x['plan_id'],)).fetchone()
            if old:return {'decision':'reused' if old['policy']==x['id'] else 'blocked','reason':'plan_conflict' if old['policy']!=x['id'] else None}
            state='ready' if not short else 'blocked'
            db.execute('INSERT INTO route_plans VALUES(?,?,?,?)',(x['plan_id'],x['id'],json.dumps(totals,sort_keys=True),state))
            record(db,'route',x['plan_id'],'plan',policy['generation'],{'input':x,'totals':totals,'short':short})
            return {'decision':state,'regions':short,'capacity':totals}
        if x['op']!='activate':raise ValueError(x['op'])
        if policy['state']!='draft':return {'decision':'blocked','reason':'policy_not_draft'}
        current=db.execute("SELECT id,generation FROM policies WHERE service=? AND state='active'",(policy['service'],)).fetchone()
        if current and policy['generation']<=current['generation']:
            return {'decision':'blocked','reason':'policy_generation_regression'}
        plan=db.execute("SELECT * FROM route_plans WHERE id=? AND policy=? AND state='ready'",(x.get('plan_id'),x['id'])).fetchone()
        if not plan:return {'decision':'blocked','reason':'missing_capacity_plan'}
        if json.loads(plan['capacity_snapshot'])!=totals:return {'decision':'blocked','reason':'plan_stale'}
        for region,weight in weights.items():
            db.execute('INSERT INTO decisions(policy,region,available,required,result) VALUES(?,?,?,?,?)',(x['id'],region,totals[region],weight,'blocked' if region in short else 'ready'))
        if short:return {'decision':'blocked','reason':'insufficient_capacity','regions':short}
        db.execute("UPDATE policies SET state='superseded' WHERE service=? AND state='active'",(policy['service'],))
        db.execute("UPDATE policies SET state='active' WHERE id=?",(x['id'],))
        # Bind the activation to service, policy generation, rule-content
        # digest, capacity plan, originating console and the previously
        # acknowledged root. Reusing a generation while offline still chains
        # locally; two consoles can therefore each mint an unbroken chain of
        # mutually exclusive activations, which is exactly the fork the case
        # work in history_export must surface rather than resolve silently.
        origin=x.get('origin','local-console')
        activated_at=x.get('at',now)
        material=route_binding_material(policy['service'],x['id'],policy['generation'],weights,totals)
        prev=db.execute('SELECT root FROM route_evidence WHERE service=? ORDER BY rowid DESC LIMIT 1',(policy['service'],)).fetchone()
        prev_root=prev['root'] if prev else None
        root=route_chain_root(prev_root,origin,activated_at,material)
        db.execute('INSERT INTO route_evidence(root,prev_root,service,policy,generation,rule_digest,weights,plan_digest,origin,activated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                   (root,prev_root,policy['service'],x['id'],policy['generation'],material['rule_digest'],canonical(weights),material['plan_digest'],origin,activated_at))
        record(db,'route',x['id'],'activate',policy['generation'],{'totals':totals,'root':root,'prev_root':prev_root,'origin':origin,'activated_at':activated_at,'rule_digest':material['rule_digest'],'plan_digest':material['plan_digest']})
        return {'decision':'active','capacity':totals,'root':root,'prev_root':prev_root,'rule_digest':material['rule_digest']}
