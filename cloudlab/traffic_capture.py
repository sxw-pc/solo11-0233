"""Capture offline edge request counters and provable client identity evidence.

The NAT egress address is *not* a client identity.  This module keeps four
kinds of evidence in separate tables:

* ``traffic_pages``/``traffic_rows`` - per-page counter summaries, digested and
  idempotent so splitting one burst across pages cannot change the totals;
* ``registered_devices`` - hospital devices bound to a hardware identifier;
* ``api_tokens`` - ordinary bearer tokens, which may be copied and stolen;
* ``threat_generations``/``token_theft_reports`` - append-only threat intel.

Late theft reports and late threat pages create new generations and feed
remediation; they never rewrite or delete rows that were already admitted.
"""
import hashlib
import json


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()


def import_page(db, page_id, rows, received_at):
    db.execute('CREATE TABLE IF NOT EXISTS traffic_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS traffic_rows (page_id TEXT,line_no INTEGER,source TEXT,tenant TEXT,client TEXT,tick INTEGER,count INTEGER,PRIMARY KEY(page_id,line_no))')
    keys = {'source', 'tenant', 'client', 'tick', 'count'}
    if not isinstance(rows, list) or any(not isinstance(r, dict) or set(r) != keys or not isinstance(r['tick'], int) or not isinstance(r['count'], int) or r['count'] < 0 for r in rows):
        raise ValueError('invalid_traffic_page')
    digest = _digest(rows)
    old = db.execute('SELECT digest FROM traffic_pages WHERE id=?', (page_id,)).fetchone()
    if old:
        if old[0] != digest:
            raise ValueError('traffic_page_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO traffic_pages VALUES (?,?,?)', (page_id, digest, received_at))
        for i, r in enumerate(rows, 1):
            db.execute('INSERT INTO traffic_rows VALUES (?,?,?,?,?,?,?)', (page_id, i, r['source'], r['tenant'], r['client'], r['tick'], r['count']))
    return 'captured'


def init_identity_tables(db):
    """Create every capture-side table; safe to call on every operation."""
    db.execute('CREATE TABLE IF NOT EXISTS traffic_pages (id TEXT PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS traffic_rows (page_id TEXT,line_no INTEGER,source TEXT,tenant TEXT,client TEXT,tick INTEGER,count INTEGER,PRIMARY KEY(page_id,line_no))')
    db.execute('CREATE TABLE IF NOT EXISTS registered_devices (tenant TEXT NOT NULL,client TEXT NOT NULL,hardware_id TEXT PRIMARY KEY,state TEXT NOT NULL,registered_at INTEGER NOT NULL,UNIQUE(tenant,client))')
    db.execute('CREATE TABLE IF NOT EXISTS api_tokens (token_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,client TEXT NOT NULL,state TEXT NOT NULL,issued_at INTEGER NOT NULL,stolen_at INTEGER,threat_generation INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS threat_generations (generation INTEGER PRIMARY KEY,digest TEXT NOT NULL,received_at INTEGER NOT NULL,detail TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS token_theft_reports (id INTEGER PRIMARY KEY,token_id TEXT NOT NULL,reported_at INTEGER NOT NULL,threat_generation INTEGER NOT NULL,detail TEXT NOT NULL)')


def register_device(db, tenant, client, hardware_id, registered_at):
    """Register the hardware possessed by a real client device."""
    init_identity_tables(db)
    row = db.execute('SELECT tenant,client,hardware_id FROM registered_devices WHERE hardware_id=? OR (tenant=? AND client=?)',
                     (hardware_id, tenant, client)).fetchone()
    if row:
        if tuple(row) != (tenant, client, hardware_id):
            raise ValueError('device_identity_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO registered_devices(tenant,client,hardware_id,state,registered_at) VALUES (?,?,?,?,?)',
                   (tenant, client, hardware_id, 'active', registered_at))
    return 'registered'


def issue_api_token(db, tenant, client, token_id, issued_at):
    """Issue an ordinary bearer token.  Possession alone is not device identity."""
    init_identity_tables(db)
    if not db.execute('SELECT 1 FROM registered_devices WHERE tenant=? AND client=?', (tenant, client)).fetchone():
        raise ValueError('unknown_registered_client')
    row = db.execute('SELECT tenant,client FROM api_tokens WHERE token_id=?', (token_id,)).fetchone()
    if row:
        if tuple(row) != (tenant, client):
            raise ValueError('token_identity_conflict')
        return 'replayed'
    with db:
        db.execute('INSERT INTO api_tokens(token_id,tenant,client,state,issued_at) VALUES (?,?,?,?,?)',
                   (token_id, tenant, client, 'active', issued_at))
    return 'issued'


def publish_threat_generation(db, generation, indicators, received_at):
    """Publish an immutable, monotonically increasing threat intel generation."""
    init_identity_tables(db)
    if not isinstance(generation, int) or generation < 1 or not isinstance(indicators, dict):
        raise ValueError('invalid_threat_generation')
    digest = _digest(indicators)
    row = db.execute('SELECT digest FROM threat_generations WHERE generation=?', (generation,)).fetchone()
    if row:
        if row[0] != digest:
            raise ValueError('threat_generation_conflict')
        return 'replayed'
    latest = db.execute('SELECT MAX(generation) FROM threat_generations').fetchone()[0]
    if latest is not None and generation <= latest:
        raise ValueError('threat_generation_regression')
    with db:
        db.execute('INSERT INTO threat_generations VALUES (?,?,?,?)',
                   (generation, digest, received_at, json.dumps(indicators, sort_keys=True)))
    return 'published'


def current_threat_generation(db, at):
    """Threat generation actually in force at decision time ``at``.

    A page received later is never adopted retroactively.
    """
    init_identity_tables(db)
    row = db.execute('SELECT generation,digest FROM threat_generations WHERE received_at<=? ORDER BY generation DESC LIMIT 1',
                     (at,)).fetchone()
    return {'generation': row[0], 'digest': row[1]} if row else {'generation': 0, 'digest': None}


def report_token_theft(db, token_id, reported_at, generation, detail=None):
    """Append a theft report.  Only future admissions change; history is kept."""
    init_identity_tables(db)
    if not db.execute('SELECT 1 FROM api_tokens WHERE token_id=?', (token_id,)).fetchone():
        raise ValueError('unknown_token')
    with db:
        db.execute('INSERT INTO token_theft_reports(token_id,reported_at,threat_generation,detail) VALUES (?,?,?,?)',
                   (token_id, reported_at, generation, json.dumps(detail or {}, sort_keys=True)))
        # A token becomes stolen from the report tick; earlier decisions stand.
        db.execute('UPDATE api_tokens SET state=?,stolen_at=COALESCE(stolen_at,?),threat_generation=? WHERE token_id=? AND state=?',
                   ('stolen', reported_at, generation, token_id, 'active'))
    return 'reported'
