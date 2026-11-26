import json
import sqlite3
from contextlib import contextmanager

def connect(filename):
    db=sqlite3.connect(filename, isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=3000')
    db.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, subsystem TEXT NOT NULL, object_id TEXT NOT NULL, event TEXT NOT NULL, version INTEGER NOT NULL, detail TEXT NOT NULL)')
    db.executescript("CREATE TABLE IF NOT EXISTS endpoints(id TEXT PRIMARY KEY, service TEXT, region TEXT, capacity INTEGER, generation INTEGER, lease_until INTEGER, cert_region TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY, endpoint TEXT, at INTEGER, ok INTEGER, generation INTEGER, device_id TEXT, process_id TEXT, cert_version TEXT, source TEXT, seq INTEGER, proof TEXT, accepted INTEGER NOT NULL DEFAULT 1, reject_reason TEXT, proof_key TEXT);\n    CREATE TABLE IF NOT EXISTS attestations(endpoint TEXT, revision INTEGER, cert_region TEXT, trusted INTEGER, PRIMARY KEY(endpoint,revision));\n    CREATE TABLE IF NOT EXISTS endpoint_leases(endpoint TEXT, revision INTEGER, until_at INTEGER, PRIMARY KEY(endpoint,revision));\nCREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, service TEXT, generation INTEGER, weights TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, policy TEXT, region TEXT, available INTEGER, required INTEGER, result TEXT);\n    CREATE TABLE IF NOT EXISTS route_plans(id TEXT PRIMARY KEY, policy TEXT, capacity_snapshot TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS affinity(service TEXT, tenant TEXT, region TEXT, endpoint TEXT, units INTEGER, policy TEXT, PRIMARY KEY(service,tenant));\nCREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, service TEXT, endpoint TEXT, remaining INTEGER, moved INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS failovers(service TEXT PRIMARY KEY, holder TEXT, generation INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS moves(id TEXT PRIMARY KEY, session_id TEXT, target_endpoint TEXT, amount INTEGER, remaining_after INTEGER);\n    CREATE TABLE IF NOT EXISTS session_members(id TEXT PRIMARY KEY, session_id TEXT, state TEXT, moved_by TEXT, target_endpoint TEXT);\n    CREATE TABLE IF NOT EXISTS device_identities(endpoint TEXT NOT NULL, generation INTEGER NOT NULL, device_id TEXT, process_id TEXT, cert_version TEXT, cert_region TEXT, region TEXT, effective_at INTEGER, not_before INTEGER, not_after INTEGER, proof_secret TEXT, signature_valid INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(endpoint, generation));\n    CREATE TABLE IF NOT EXISTS endpoint_certs(endpoint TEXT NOT NULL, cert_version TEXT NOT NULL, revision INTEGER, region TEXT, not_before INTEGER, not_after INTEGER, signature_valid INTEGER NOT NULL DEFAULT 1, revoked INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER, PRIMARY KEY(endpoint, cert_version));\n    CREATE TABLE IF NOT EXISTS recovery_cases(id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, service TEXT, tenant TEXT, session_id TEXT, generation INTEGER, device_id TEXT, region TEXT, reason TEXT, status TEXT, opened_at INTEGER, deadline INTEGER, floor_seq INTEGER NOT NULL DEFAULT 0, required_successes INTEGER NOT NULL DEFAULT 2, detail TEXT);\n    CREATE TABLE IF NOT EXISTS recovery_decisions(id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, endpoint TEXT, generation INTEGER, device_id TEXT, decision TEXT, region TEXT, at INTEGER, tenant TEXT, detail TEXT);\n    CREATE TABLE IF NOT EXISTS connection_checks(id INTEGER PRIMARY KEY AUTOINCREMENT, check_key TEXT UNIQUE, case_id TEXT, endpoint TEXT, tenant TEXT, generation INTEGER, device_id TEXT, at INTEGER, ok INTEGER, actual_endpoint TEXT, members TEXT, detail TEXT);\n    CREATE TABLE IF NOT EXISTS affinity_repoints(id INTEGER PRIMARY KEY AUTOINCREMENT, repoint_key TEXT UNIQUE, case_id TEXT, service TEXT, tenant TEXT, from_endpoint TEXT, to_endpoint TEXT, units INTEGER, at INTEGER, reason TEXT);\n    CREATE TABLE IF NOT EXISTS region_relocations(id INTEGER PRIMARY KEY AUTOINCREMENT, endpoint TEXT, generation INTEGER, old_region TEXT, new_region TEXT, at INTEGER);\n    CREATE TABLE IF NOT EXISTS member_returns(id TEXT PRIMARY KEY, session_id TEXT, endpoint TEXT, amount INTEGER, at INTEGER, detail TEXT);")
    _migrate_columns(db)
    return db

_OBSERVATION_COLUMNS = {
    'generation': 'INTEGER',
    'device_id': 'TEXT',
    'process_id': 'TEXT',
    'cert_version': 'TEXT',
    'source': 'TEXT',
    'seq': 'INTEGER',
    'proof': 'TEXT',
    'accepted': 'INTEGER NOT NULL DEFAULT 1',
    'reject_reason': 'TEXT',
    'proof_key': 'TEXT',
}

def _migrate_columns(db):
    """Add proof-binding columns to databases created by older revisions."""
    existing = {row[1] for row in db.execute('PRAGMA table_info(observations)')}
    for name, decl in _OBSERVATION_COLUMNS.items():
        if name not in existing:
            db.execute('ALTER TABLE observations ADD COLUMN %s %s' % (name, decl))
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS uq_obs_proof_key ON observations(proof_key) WHERE proof_key IS NOT NULL')
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS uq_obs_epoch_seq ON observations(endpoint, generation, seq) WHERE seq IS NOT NULL')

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
                record(db,subsystem,object_id,'decision',int(payload.get('generation') or 0),
                       {'input':payload,'result':result})
            return result
        return wrapped
    return decorate

def replay(filename, modules):
    source=connect(filename)
    decisions=[dict(row) for row in source.execute("SELECT subsystem,detail FROM evidence WHERE event='decision' ORDER BY id")]
    target=connect(':memory:')
    divergences=[]
    for index,entry in enumerate(decisions,1):
        fact=json.loads(entry['detail'])
        actual=modules[entry['subsystem']].run(target,fact['input'])
        if actual!=fact['result']:
            divergences.append({'step':index,'subsystem':entry['subsystem'],'expected':fact['result'],'actual':actual})
    tables=[r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('evidence','sqlite_sequence') ORDER BY name")]
    for table in tables:
        if not target.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            divergences.append({'table':table,'reason':'missing_in_replay'});continue
        before=[tuple(r) for r in source.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        after=[tuple(r) for r in target.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        if before!=after:divergences.append({'table':table,'reason':'state_mismatch','before':before,'after':after})
    source.close();target.close()
    return {'decision_count':len(decisions),'verified':not divergences,'divergences':divergences}
