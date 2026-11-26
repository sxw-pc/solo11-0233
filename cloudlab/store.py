import json
import sqlite3
from contextlib import contextmanager

def connect(filename):
    db=sqlite3.connect(filename, isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=3000')
    db.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, subsystem TEXT NOT NULL, object_id TEXT NOT NULL, event TEXT NOT NULL, version INTEGER NOT NULL, detail TEXT NOT NULL)')
    db.executescript("CREATE TABLE IF NOT EXISTS endpoints(id TEXT PRIMARY KEY, service TEXT, region TEXT, capacity INTEGER, generation INTEGER, lease_until INTEGER, cert_region TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY, endpoint TEXT, at INTEGER, ok INTEGER);\n    CREATE TABLE IF NOT EXISTS attestations(endpoint TEXT, revision INTEGER, cert_region TEXT, trusted INTEGER, PRIMARY KEY(endpoint,revision));\n    CREATE TABLE IF NOT EXISTS endpoint_leases(endpoint TEXT, revision INTEGER, until_at INTEGER, PRIMARY KEY(endpoint,revision));\nCREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, service TEXT, generation INTEGER, weights TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, policy TEXT, region TEXT, available INTEGER, required INTEGER, result TEXT);\n    CREATE TABLE IF NOT EXISTS route_plans(id TEXT PRIMARY KEY, policy TEXT, capacity_snapshot TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS affinity(service TEXT, tenant TEXT, region TEXT, endpoint TEXT, units INTEGER, policy TEXT, PRIMARY KEY(service,tenant));\nCREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, service TEXT, endpoint TEXT, remaining INTEGER, moved INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS failovers(service TEXT PRIMARY KEY, holder TEXT, generation INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS moves(id TEXT PRIMARY KEY, session_id TEXT, target_endpoint TEXT, amount INTEGER, remaining_after INTEGER);\n    CREATE TABLE IF NOT EXISTS session_members(id TEXT PRIMARY KEY, session_id TEXT, state TEXT, moved_by TEXT, target_endpoint TEXT);")
    return db

@contextmanager
def transaction(db):
    nested=db.in_transaction
    db.execute('SAVEPOINT nested_action' if nested else 'BEGIN IMMEDIATE')
    try:
        yield
        db.execute('RELEASE SAVEPOINT nested_action' if nested else 'COMMIT')
    except:
        if nested:
            db.execute('ROLLBACK TO SAVEPOINT nested_action')
            db.execute('RELEASE SAVEPOINT nested_action')
        else: db.execute('ROLLBACK')
        raise

def record(db, subsystem, object_id, event, version, detail):
    db.execute('INSERT INTO evidence(subsystem,object_id,event,version,detail) VALUES(?,?,?,?,?)',
               (subsystem,object_id,event,version,json.dumps(detail,ensure_ascii=False,sort_keys=True)))

def report(db):
    return [dict(row) for row in db.execute('SELECT * FROM evidence ORDER BY id')]

def audit_run(subsystem):
    def decorate(fn):
        def wrapped(db, payload):
            with transaction(db):
                result=fn(db,payload)
                object_id=str(payload.get('id') or payload.get('pool') or payload.get('service') or 'unknown')
                record(db,subsystem,object_id,'decision',int(payload.get('generation',0)),
                       {'input':payload,'result':result})
            return result
        return wrapped
    return decorate

def replay(filename, modules):
    source=connect(filename)
    # Replay the whole evidence stream in order.  'decision' rows drive the
    # versioned subsystems; power_meter/power_dispatch leave their own event
    # kinds ('capture'/'provisional') which are re-enacted too so standalone
    # sampling writes are rebuilt as well as those nested inside a decision.
    entries=[dict(row) for row in source.execute(
        'SELECT id,subsystem,object_id,event,version,detail FROM evidence ORDER BY id')]
    target=connect(':memory:')
    divergences=[]
    step=0
    for entry in entries:
        event=entry['event']; subsystem=entry['subsystem']
        fact=json.loads(entry['detail'])
        if event=='decision':
            step+=1
            actual=modules[subsystem].run(target,fact['input'])
            if actual!=fact['result']:
                divergences.append({'step':step,'subsystem':subsystem,'expected':fact['result'],'actual':actual})
        elif subsystem=='power_meter' and event=='capture':
            meter=modules.get('power_meter')
            if meter is None:
                from . import power_meter as meter
            meter.capture(target,entry['object_id'],fact['source'],fact['at'],
                          fact['watts'],fact.get('breaker',''))
        elif subsystem=='power_dispatch' and event=='provisional':
            dispatch_mod=modules.get('power_dispatch')
            if dispatch_mod is None:
                from . import power_dispatch as dispatch_mod
            dispatch_mod.provisional_plan(target,entry['object_id'],fact['at'])
    tables=[r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('evidence','sqlite_sequence') ORDER BY name")]
    for table in tables:
        if not target.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            divergences.append({'table':table,'reason':'missing_in_replay'});continue
        before=[tuple(r) for r in source.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        after=[tuple(r) for r in target.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        if before!=after:divergences.append({'table':table,'reason':'state_mismatch','before':before,'after':after})
    source.close();target.close()
    return {'decision_count':step,'verified':not divergences,'divergences':divergences}
