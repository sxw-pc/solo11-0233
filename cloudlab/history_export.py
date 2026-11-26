"""Customer policy-history reports built from fork evidence, not from the
self-consistency of any single branch database.

A branch that holds one witness row may still *publish* locally, but a
customer case is only resolved when independent edge-device evidence proves
where the actual request left. Otherwise the period stays an explicit
dispute: later arrivals, duplicate witnesses and revocations are appended to
the ledger and never erase what the customer was previously told.
"""
import sqlite3

from .store import canonical, digest


def _ensure_tables(db):
    db.execute('CREATE TABLE IF NOT EXISTS history_exports (branch TEXT,service TEXT,at INTEGER,decision TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS branch_publications('
               'id INTEGER PRIMARY KEY AUTOINCREMENT, branch TEXT NOT NULL, service TEXT NOT NULL, '
               'at INTEGER NOT NULL, decision TEXT NOT NULL, roots TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS edge_receipts('
               'id TEXT PRIMARY KEY, kind TEXT NOT NULL, service TEXT, tenant TEXT, region TEXT, '
               'endpoint TEXT, at INTEGER, origin TEXT NOT NULL, digest TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS customer_reports('
               'id INTEGER PRIMARY KEY AUTOINCREMENT, service TEXT NOT NULL, at INTEGER NOT NULL, '
               'kind TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, supersedes_report INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS report_remediations('
               'id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER NOT NULL, at INTEGER NOT NULL, '
               'kind TEXT NOT NULL, detail TEXT NOT NULL)')


def publish(db, branch, service, at):
    """Legacy branch-side publication: one witness row is enough locally.

    Being 'published' here is only a branch claim; it does not establish the
    branch's rule as the undisputed routing history of the service."""
    _ensure_tables(db)
    try:
        row = db.execute('SELECT root FROM witness_rows WHERE branch=? AND service=? ORDER BY seq DESC LIMIT 1',
                         (branch, service)).fetchone()
    except sqlite3.OperationalError:
        row = None
    decision = 'published' if row else 'hold'
    roots = canonical([row['root']]) if row else '[]'
    with db:
        db.execute('INSERT INTO history_exports VALUES (?,?,?,?)', (branch, service, at, decision))
        db.execute('INSERT INTO branch_publications(branch,service,at,decision,roots) VALUES (?,?,?,?,?)',
                   (branch, service, at, decision, roots))
    return decision


def ingest_branch(db, branch, branch_db, service, received_at):
    """Bring one isolated console's routing evidence into the case database.

    Copies the activation chain and any local customer publications. Both
    forks are retained: ingestion never overwrites or removes the other one."""
    _ensure_tables(db)
    ingested = []
    with db:
        for row in branch_db.execute(
                'SELECT * FROM route_evidence WHERE service=? ORDER BY rowid', (service,)):
            db.execute('INSERT OR IGNORE INTO route_evidence('
                       'root,prev_root,service,policy,generation,rule_digest,weights,plan_digest,'
                       'origin,activated_at,branch,ingested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                       (row['root'], row['prev_root'], row['service'], row['policy'],
                        row['generation'], row['rule_digest'], row['weights'], row['plan_digest'],
                        row['origin'], row['activated_at'], branch, received_at))
            ingested.append(row['root'])
        for row in branch_db.execute(
                'SELECT branch,service,at,decision,roots FROM branch_publications WHERE service=? ORDER BY id',
                (service,)):
            exists = db.execute('SELECT 1 FROM branch_publications WHERE branch=? AND service=? AND at=? AND decision=? AND roots=?',
                                (row['branch'], row['service'], row['at'], row['decision'], row['roots'])).fetchone()
            if not exists:
                db.execute('INSERT INTO branch_publications(branch,service,at,decision,roots) VALUES (?,?,?,?,?)',
                           (row['branch'], row['service'], row['at'], row['decision'], row['roots']))
    return {'branch': branch, 'roots': ingested, 'received_at': received_at}


def assess_fork(db, service, witness_keys=None):
    """Assess the competing activations actually held for one service.

    The same service/generation carrying more than one distinct rule digest
    is a fork. Verified witness signatures corroborate the roots they cover,
    but signatures on one side do not vote the other side's conflict away."""
    witness_keys = witness_keys or {}
    signed_roots = set()
    try:
        from .witness_capture import verified_roots
        signed_roots = verified_roots(db, service, witness_keys)
    except sqlite3.OperationalError:
        signed_roots = set()
    rows = db.execute('SELECT * FROM route_evidence WHERE service=? ORDER BY activated_at,rowid',
                      (service,)).fetchall()
    activations = [dict(root=r['root'], prev_root=r['prev_root'], policy=r['policy'],
                        generation=r['generation'], rule_digest=r['rule_digest'],
                        weights=r['weights'], plan_digest=r['plan_digest'],
                        origin=r['origin'], activated_at=r['activated_at'],
                        branch=r['branch'], ingested_at=r['ingested_at'],
                        witnessed=r['root'] in signed_roots) for r in rows]
    by_generation = {}
    for item in activations:
        by_generation.setdefault(item['generation'], set()).add(item['rule_digest'])
    forks = [{'service': service, 'generation': gen, 'rule_digests': sorted(digests)}
             for gen, digests in sorted(by_generation.items()) if len(digests) > 1]
    roots = {item['root'] for item in activations}
    return {
        'service': service,
        'forked': bool(forks),
        'forks': forks,
        'activations': activations,
        'verified_witness_roots': sorted(roots & signed_roots),
        'unwitnessed_roots': sorted(roots - signed_roots),
        # A signature never resolves the conflict: it stays disputed while
        # both distinct rule digests remain in evidence.
        'resolvable_from_witnesses': False,
    }


def register_edge_receipt(db, receipt_id, kind, service, tenant, region, endpoint,
                          at, origin, payload):
    """File independent edge-device evidence: a sealed switch send/billing
    receipt. Its digest binds the raw receipt so later tampering is visible.
    Console self-reports ('activated') are not edge receipts."""
    _ensure_tables(db)
    if kind not in ('edge_send', 'billing'):
        raise ValueError('invalid_receipt_kind')
    receipt_digest = digest(payload)
    old = db.execute('SELECT digest FROM edge_receipts WHERE id=?', (receipt_id,)).fetchone()
    if old:
        if old[0] != receipt_digest:
            raise ValueError('edge_receipt_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO edge_receipts VALUES (?,?,?,?,?,?,?,?,?)',
                   (receipt_id, kind, service, tenant, region, endpoint, at, origin, receipt_digest))
    return 'registered'


def _append_report(db, service, at, kind, status, detail, supersedes=None):
    cur = db.execute('INSERT INTO customer_reports(service,at,kind,status,detail,supersedes_report) VALUES (?,?,?,?,?,?)',
                     (service, at, kind, status, canonical(detail), supersedes))
    return cur.lastrowid


def deliver_dispute_report(db, service, at, witness_keys=None):
    """Deliverable when no independent egress proof exists: both roots side
    by side with the evidence gap. Neither region may be claimed, and the
    customer must hold regional/contract compliance filing."""
    _ensure_tables(db)
    assessment = assess_fork(db, service, witness_keys)
    if not assessment['forked']:
        return {'status': 'refused', 'reason': 'no_fork_to_report'}
    detail = {
        'service': service,
        'assessment': assessment,
        'claimable_region': None,
        'compliance_filing': 'suspended',
        'note': 'conflicting activations of the same generation are both on '
                'record; no independent edge evidence proves the real egress',
    }
    with db:
        report_id = _append_report(db, service, at, 'dispute', 'delivered', detail)
    return {'status': 'delivered', 'report_id': report_id, 'kind': 'dispute',
            'forks': assessment['forks'], 'claimable_region': None,
            'compliance_filing': 'suspended'}


def deliver_certified_report(db, service, tenant, at, receipt_id, window_start,
                             window_end, witness_keys=None):
    """Deliverable only when a sealed edge send/billing receipt proves the
    request actually left a region during the disputed minutes. The opposite
    activation is documented as an offline fork; it is not deleted."""
    _ensure_tables(db)
    assessment = assess_fork(db, service, witness_keys)
    receipt = db.execute('SELECT * FROM edge_receipts WHERE id=?', (receipt_id,)).fetchone()
    if not receipt:
        reason = 'missing_edge_receipt'
    elif receipt['service'] != service or receipt['tenant'] != tenant:
        reason = 'receipt_identity_mismatch'
    elif receipt['kind'] not in ('edge_send', 'billing'):
        reason = 'receipt_not_independent'
    elif not (window_start <= receipt['at'] <= window_end):
        reason = 'receipt_outside_dispute_window'
    else:
        reason = None
    if reason:
        with db:
            _append_report(db, service, at, 'certified', 'refused',
                           {'reason': reason, 'receipt_id': receipt_id,
                            'assessment': assessment})
        return {'status': 'refused', 'reason': reason}
    detail = {
        'service': service,
        'tenant': tenant,
        'proven_region': receipt['region'],
        'proven_endpoint': receipt['endpoint'],
        'proven_interval': [window_start, window_end],
        'receipt_id': receipt_id,
        'receipt_digest': receipt['digest'],
        'offline_fork': assessment['forks'],
        'scope': 'only the request interval covered by the edge receipt is '
                 'proven; all other intervals remain disputed',
    }
    with db:
        report_id = _append_report(db, service, at, 'certified', 'delivered', detail)
    return {'status': 'delivered', 'report_id': report_id, 'kind': 'certified',
            'proven_region': receipt['region'], 'proven_endpoint': receipt['endpoint'],
            'offline_fork': assessment['forks']}


def record_remediation(db, report_id, at, kind, detail):
    """Remediation and corrective actions are filed separately, after the
    fact, so the original customer report stays intact."""
    _ensure_tables(db)
    if not db.execute('SELECT 1 FROM customer_reports WHERE id=?', (report_id,)).fetchone():
        raise ValueError('unknown_report')
    with db:
        db.execute('INSERT INTO report_remediations(report_id,at,kind,detail) VALUES (?,?,?,?)',
                   (report_id, at, kind, canonical(detail)))
    return 'recorded'


def revoke_report(db, report_id, at, reason):
    """A late revocation appends a new report row referencing the old one.
    The claim the customer already saw remains readable in history."""
    _ensure_tables(db)
    old = db.execute('SELECT * FROM customer_reports WHERE id=?', (report_id,)).fetchone()
    if not old:
        raise ValueError('unknown_report')
    detail = {'revoked_report': report_id, 'reason': reason,
              'previous_kind': old['kind'], 'previous_detail': old['detail']}
    with db:
        new_id = _append_report(db, old['service'], at, old['kind'], 'revoked',
                                detail, supersedes=report_id)
    return {'status': 'revoked', 'report_id': new_id, 'revoked_report': report_id}


def report_history(db, service):
    """Full append-only customer-facing history, in the order it was filed."""
    _ensure_tables(db)
    rows = db.execute('SELECT * FROM customer_reports WHERE service=? ORDER BY id', (service,))
    return [dict(row) for row in rows]
