import hashlib
import json
import sqlite3
from contextlib import contextmanager

# Tables that are not produced by replaying business decisions. They hold
# offline witness pages, customer-facing case work and edge-device receipts,
# so an in-DB replay must not treat their absence as a decision divergence.
EXTERNAL_TABLES = (
    'witness_pages',
    'witness_rows',
    'witness_signatures',
    'history_exports',
    'branch_publications',
    'edge_receipts',
    'customer_reports',
    'report_remediations',
)


def connect(filename):
    db=sqlite3.connect(filename, isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=3000')
    db.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, subsystem TEXT NOT NULL, object_id TEXT NOT NULL, event TEXT NOT NULL, version INTEGER NOT NULL, detail TEXT NOT NULL)')
    db.executescript("CREATE TABLE IF NOT EXISTS endpoints(id TEXT PRIMARY KEY, service TEXT, region TEXT, capacity INTEGER, generation INTEGER, lease_until INTEGER, cert_region TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY, endpoint TEXT, at INTEGER, ok INTEGER);\n    CREATE TABLE IF NOT EXISTS attestations(endpoint TEXT, revision INTEGER, cert_region TEXT, trusted INTEGER, PRIMARY KEY(endpoint,revision));\n    CREATE TABLE IF NOT EXISTS endpoint_leases(endpoint TEXT, revision INTEGER, until_at INTEGER, PRIMARY KEY(endpoint,revision));\nCREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, service TEXT, generation INTEGER, weights TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, policy TEXT, region TEXT, available INTEGER, required INTEGER, result TEXT);\n    CREATE TABLE IF NOT EXISTS route_plans(id TEXT PRIMARY KEY, policy TEXT, capacity_snapshot TEXT, state TEXT);\n    CREATE TABLE IF NOT EXISTS affinity(service TEXT, tenant TEXT, region TEXT, endpoint TEXT, units INTEGER, policy TEXT, PRIMARY KEY(service,tenant));\nCREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, service TEXT, endpoint TEXT, remaining INTEGER, moved INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS failovers(service TEXT PRIMARY KEY, holder TEXT, generation INTEGER, state TEXT);\n    CREATE TABLE IF NOT EXISTS moves(id TEXT PRIMARY KEY, session_id TEXT, target_endpoint TEXT, amount INTEGER, remaining_after INTEGER);\n    CREATE TABLE IF NOT EXISTS session_members(id TEXT PRIMARY KEY, session_id TEXT, state TEXT, moved_by TEXT, target_endpoint TEXT);")
    # Routing-rule evidence: one row per activation, bound to the service,
    # policy generation, rule digest, originating console and the previously
    # acknowledged root, chained by hash so an append cannot be rewritten.
    db.executescript(
        "CREATE TABLE IF NOT EXISTS route_evidence("
        "root TEXT PRIMARY KEY, prev_root TEXT, service TEXT NOT NULL, policy TEXT NOT NULL, "
        "generation INTEGER NOT NULL, rule_digest TEXT NOT NULL, weights TEXT NOT NULL, "
        "plan_digest TEXT NOT NULL, origin TEXT NOT NULL, activated_at INTEGER NOT NULL, "
        "branch TEXT, ingested_at INTEGER);\n"
        # Independent edge-device evidence of where a customer request left.
        "CREATE TABLE IF NOT EXISTS edge_receipts("
        "id TEXT PRIMARY KEY, kind TEXT NOT NULL, service TEXT, tenant TEXT, region TEXT, "
        "endpoint TEXT, at INTEGER, origin TEXT NOT NULL, digest TEXT NOT NULL);\n"
        # Local customer reports published by an isolated branch console.
        "CREATE TABLE IF NOT EXISTS branch_publications("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, branch TEXT NOT NULL, service TEXT NOT NULL, "
        "at INTEGER NOT NULL, decision TEXT NOT NULL, roots TEXT NOT NULL);\n"
        # Append-only customer-facing case reports. Revocation adds a row;
        # reports the customer already saw are never deleted or rewritten.
        "CREATE TABLE IF NOT EXISTS customer_reports("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, service TEXT NOT NULL, at INTEGER NOT NULL, "
        "kind TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, supersedes_report INTEGER);\n"
        "CREATE TABLE IF NOT EXISTS report_remediations("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER NOT NULL, at INTEGER NOT NULL, "
        "kind TEXT NOT NULL, detail TEXT NOT NULL);")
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


def canonical(value):
    """Stable serialization shared by rule digests, chains and signatures."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def route_binding_material(service, policy, generation, weights, plan_snapshot):
    """The content a routing-evidence root must bind: service, generation,
    rule content (weights) digest and the capacity plan the activation used."""
    return {
        'service': service,
        'policy': policy,
        'generation': generation,
        'rule_digest': digest(weights),
        'plan_digest': digest(plan_snapshot),
    }


def route_chain_root(prev_root, origin, activated_at, material):
    """Hash-chain a new activation over the previously acknowledged root."""
    return digest({'prev_root': prev_root, 'origin': origin,
                   'activated_at': activated_at, 'material': material})


def verify_route_chain(db):
    """Recompute every route-evidence root link. Two mutually exclusive
    activations can each have an intact chain; chain integrity never makes
    opposite weights for the same service/generation consistent."""
    rows = db.execute('SELECT * FROM route_evidence ORDER BY rowid').fetchall()
    broken = []
    seen = set()
    for row in rows:
        material = {
            'service': row['service'],
            'policy': row['policy'],
            'generation': row['generation'],
            'rule_digest': row['rule_digest'],
            'plan_digest': row['plan_digest'],
        }
        expected = route_chain_root(row['prev_root'], row['origin'],
                                    row['activated_at'], material)
        if expected != row['root']:
            broken.append({'root': row['root'], 'reason': 'root_mismatch'})
        if row['prev_root'] is not None and row['prev_root'] not in seen:
            broken.append({'root': row['root'], 'reason': 'unknown_prev_root'})
        seen.add(row['root'])
    return {'verified': not broken, 'links': len(rows), 'broken': broken}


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
        if table in EXTERNAL_TABLES:
            continue
        if not target.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            divergences.append({'table':table,'reason':'missing_in_replay'});continue
        before=[tuple(r) for r in source.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        after=[tuple(r) for r in target.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        if before!=after:divergences.append({'table':table,'reason':'state_mismatch','before':before,'after':after})
    source.close();target.close()
    return {'decision_count':len(decisions),'verified':not divergences,'divergences':divergences}
