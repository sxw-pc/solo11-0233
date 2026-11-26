"""Identity-based request admission behind a shared NAT egress.

The legacy :func:`decide` keeps the original source-total behaviour so existing
evidence stays reproducible.  The identity pipeline around :func:`admit` binds
every decision to:

* tenant and the concrete registered client (hardware identity, not the NAT
  source address);
* the request content digest and a one-time client sequence number;
* the threat-intel generation actually in force at decision time;
* the evidence that justifies the allow (hardware-possession challenge quorum
  across the shared filter-proxy window, or a completed upstream scrub
  receipt).

Bearer tokens, hardware-possession attestations, scrub receipts and the
business result the client actually receives live in separate tables.
"""
import hashlib
import json
import sqlite3

from .traffic_capture import (
    current_threat_generation,
    init_identity_tables,
    report_token_theft,
)


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()


def decide(db, request_id, source, tenant, client, at, limit=100):
    """Legacy provisional gate: source+minute totals only.  Kept for replay."""
    db.execute('CREATE TABLE IF NOT EXISTS request_admissions (request_id TEXT,source TEXT,tenant TEXT,client TEXT,at INTEGER,decision TEXT)')
    try:
        row = db.execute('SELECT COALESCE(SUM(count),0) FROM traffic_rows WHERE source=? AND tick=?', (source, at)).fetchone()
    except sqlite3.OperationalError:
        row = None
    decision = 'allow' if row and row[0] <= limit else 'block'
    with db:
        db.execute('INSERT INTO request_admissions VALUES (?,?,?,?,?,?)', (request_id, source, tenant, client, at, decision))
    return decision


def init_admission_tables(db):
    init_identity_tables(db)
    db.executescript(
        'CREATE TABLE IF NOT EXISTS filter_proxies (proxy_id TEXT PRIMARY KEY,registered_at INTEGER NOT NULL);\n'
        'CREATE TABLE IF NOT EXISTS hardware_challenges (challenge_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,client TEXT NOT NULL,hardware_id TEXT NOT NULL,tick INTEGER NOT NULL,sequence INTEGER NOT NULL,content_digest TEXT NOT NULL,nonce TEXT NOT NULL,state TEXT NOT NULL,opened_by TEXT NOT NULL);\n'
        'CREATE TABLE IF NOT EXISTS proxy_challenge_attestations (challenge_id TEXT NOT NULL,proxy_id TEXT NOT NULL,hardware_id TEXT NOT NULL,proof TEXT NOT NULL,state TEXT NOT NULL,verified_at INTEGER NOT NULL,PRIMARY KEY(challenge_id,proxy_id));\n'
        'CREATE TABLE IF NOT EXISTS window_ledger (id INTEGER PRIMARY KEY,tenant TEXT NOT NULL,client TEXT NOT NULL,tick INTEGER NOT NULL,sequence INTEGER NOT NULL,request_id TEXT NOT NULL,proxy_id TEXT NOT NULL,evidence_ref TEXT NOT NULL,units INTEGER NOT NULL,UNIQUE(tenant,client,sequence));\n'
        'CREATE TABLE IF NOT EXISTS client_reservations (tenant TEXT NOT NULL,client TEXT NOT NULL,tick INTEGER NOT NULL,capacity INTEGER NOT NULL,PRIMARY KEY(tenant,client,tick));\n'
        'CREATE TABLE IF NOT EXISTS scrub_receipts (batch_id TEXT PRIMARY KEY,source TEXT NOT NULL,tick INTEGER NOT NULL,tenant TEXT NOT NULL,client TEXT NOT NULL,state TEXT NOT NULL,verdict TEXT,cleaned_count INTEGER,blocked_count INTEGER,receipt_digest TEXT,received_at INTEGER);\n'
        'CREATE TABLE IF NOT EXISTS scrub_quota (tenant TEXT PRIMARY KEY,remaining INTEGER NOT NULL);\n'
        'CREATE TABLE IF NOT EXISTS admission_decisions (request_id TEXT PRIMARY KEY,source TEXT,tenant TEXT,client TEXT,tick INTEGER,sequence INTEGER,content_digest TEXT,threat_generation INTEGER,decision TEXT,reason TEXT,evidence_ref TEXT,decided_by TEXT,evidence TEXT NOT NULL);\n'
        'CREATE TABLE IF NOT EXISTS delivery_outcomes (request_id TEXT PRIMARY KEY,result TEXT NOT NULL,recorded_at INTEGER NOT NULL,detail TEXT);\n'
        'CREATE TABLE IF NOT EXISTS admission_remediation (id INTEGER PRIMARY KEY,request_id TEXT NOT NULL,token_id TEXT NOT NULL,threat_generation INTEGER NOT NULL,action TEXT NOT NULL,created_at INTEGER NOT NULL);\n'
    )


def register_proxy(db, proxy_id, registered_at):
    """Register one of the shared filter proxies (the window has two)."""
    init_admission_tables(db)
    if db.execute('SELECT 1 FROM filter_proxies WHERE proxy_id=?', (proxy_id,)).fetchone():
        return 'replayed'
    with db:
        db.execute('INSERT INTO filter_proxies VALUES (?,?)', (proxy_id, registered_at))
    return 'registered'


def set_reservation(db, tenant, client, tick, capacity):
    """Guaranteed minimum reservation for one client in one minute."""
    init_admission_tables(db)
    if not isinstance(capacity, int) or capacity < 0:
        raise ValueError('invalid_reservation')
    with db:
        db.execute('INSERT INTO client_reservations VALUES (?,?,?,?) ON CONFLICT(tenant,client,tick) DO UPDATE SET capacity=excluded.capacity',
                   (tenant, client, tick, capacity))
    return 'reserved'


def set_scrub_quota(db, tenant, total):
    init_admission_tables(db)
    if not isinstance(total, int) or total < 0:
        raise ValueError('invalid_scrub_quota')
    with db:
        db.execute('INSERT INTO scrub_quota VALUES (?,?) ON CONFLICT(tenant) DO UPDATE SET remaining=excluded.remaining',
                   (tenant, total))
    return 'quota_set'


def challenge_id_for(tenant, client, tick, sequence, content_digest):
    return 'ch_' + _digest([tenant, client, tick, sequence, content_digest])[:24]


def challenge_nonce(challenge_id):
    """One-time nonce for a request-bound challenge.  Deterministic on replay."""
    return hashlib.sha256(('nonce:' + challenge_id).encode()).hexdigest()


def hardware_proof(challenge_id, hardware_id):
    """Proof only a device holding the registered hardware can produce."""
    return hashlib.sha256((challenge_nonce(challenge_id) + '|' + hardware_id).encode()).hexdigest()


def open_challenge(db, request_id, tenant, client, tick, sequence, content_digest, proxy_id):
    """Open (or re-attach to) the single shared challenge for one request."""
    init_admission_tables(db)
    device = db.execute('SELECT hardware_id,state FROM registered_devices WHERE tenant=? AND client=?',
                        (tenant, client)).fetchone()
    if not device:
        raise ValueError('unknown_registered_client')
    hardware_id, state = device
    if state != 'active':
        return {'decision': 'block', 'reason': 'device_quarantined'}
    challenge_id = challenge_id_for(tenant, client, tick, sequence, content_digest)
    row = db.execute('SELECT * FROM hardware_challenges WHERE challenge_id=?', (challenge_id,)).fetchone()
    if row:
        # Same request content re-opens the same challenge; altered content cannot.
        if tuple(row[1:7]) != (tenant, client, hardware_id, tick, sequence, content_digest):
            raise ValueError('challenge_identity_conflict')
        return {'challenge_id': challenge_id, 'nonce': row[6], 'state': 'replayed'}
    with db:
        db.execute('INSERT INTO hardware_challenges VALUES (?,?,?,?,?,?,?,?,?,?)',
                   (challenge_id, tenant, client, hardware_id, tick, sequence, content_digest,
                    challenge_nonce(challenge_id), 'open', proxy_id))
    return {'challenge_id': challenge_id, 'nonce': challenge_nonce(challenge_id), 'state': 'open'}


def attest_challenge(db, challenge_id, proxy_id, hardware_id, proof, verified_at):
    """Record one proxy's independent hardware-possession verification."""
    init_admission_tables(db)
    if not db.execute('SELECT 1 FROM filter_proxies WHERE proxy_id=?', (proxy_id,)).fetchone():
        raise ValueError('unknown_filter_proxy')
    challenge = db.execute('SELECT hardware_id,state FROM hardware_challenges WHERE challenge_id=?',
                           (challenge_id,)).fetchone()
    if not challenge:
        raise ValueError('unknown_challenge')
    existing = db.execute('SELECT state FROM proxy_challenge_attestations WHERE challenge_id=? AND proxy_id=?',
                          (challenge_id, proxy_id)).fetchone()
    if existing:
        return {'state': 'replayed', 'verified': existing[0] == 'verified'}
    expected_hardware = challenge[0]
    valid = hardware_id == expected_hardware and proof == hardware_proof(challenge_id, expected_hardware)
    state = 'verified' if valid else 'rejected'
    with db:
        db.execute('INSERT INTO proxy_challenge_attestations VALUES (?,?,?,?,?,?)',
                   (challenge_id, proxy_id, hardware_id, proof, state, verified_at))
        if valid:
            db.execute("UPDATE hardware_challenges SET state='attested' WHERE challenge_id=?", (challenge_id,))
    return {'state': state, 'verified': valid}


def record_scrub_accepted(db, batch_id, source, tick, tenant, client, expected_count, received_at):
    """Upstream station accepted the batch.  Acceptance is not a filter result."""
    init_admission_tables(db)
    if db.execute('SELECT 1 FROM scrub_receipts WHERE batch_id=?', (batch_id,)).fetchone():
        return 'replayed'
    with db:
        db.execute('INSERT INTO scrub_receipts(batch_id,source,tick,tenant,client,state,received_at) VALUES (?,?,?,?,?,?,?)',
                   (batch_id, source, tick, tenant, client, 'accepted', received_at))
    return 'accepted'


def record_scrub_result(db, batch_id, verdict, cleaned_count, blocked_count, received_at):
    """Complete a scrub receipt with the actual filter verdict and spend quota."""
    init_admission_tables(db)
    if verdict not in ('clean', 'attack') or not isinstance(cleaned_count, int) or not isinstance(blocked_count, int):
        raise ValueError('invalid_scrub_result')
    row = db.execute('SELECT state,tenant,verdict,receipt_digest FROM scrub_receipts WHERE batch_id=?',
                     (batch_id,)).fetchone()
    if not row:
        raise ValueError('unknown_scrub_batch')
    digest = _digest([batch_id, verdict, cleaned_count, blocked_count])
    if row[0] == 'completed':
        if row[3] != digest:
            raise ValueError('scrub_receipt_conflict')
        return 'replayed'
    tenant = row[1]
    units = cleaned_count + blocked_count
    quota = db.execute('SELECT remaining FROM scrub_quota WHERE tenant=?', (tenant,)).fetchone()
    if not quota or quota[0] < units:
        raise ValueError('scrub_quota_exhausted')
    with db:
        db.execute('UPDATE scrub_quota SET remaining=remaining-? WHERE tenant=?', (units, tenant))
        db.execute('UPDATE scrub_receipts SET state=?,verdict=?,cleaned_count=?,blocked_count=?,receipt_digest=?,received_at=? WHERE batch_id=?',
                   ('completed', verdict, cleaned_count, blocked_count, digest, received_at, batch_id))
    return 'completed'


def _reservation_capacity(db, tenant, client, tick, limit):
    row = db.execute('SELECT capacity FROM client_reservations WHERE tenant=? AND client=? AND tick=?',
                     (tenant, client, tick)).fetchone()
    return row[0] if row else limit


def _consume_window(db, tenant, client, tick, sequence, request_id, proxy_id, evidence_ref):
    # One-time sequence check first: a replay is a replay even when the
    # reservation is already full, and it must not spend anything.
    duplicate = db.execute('SELECT 1 FROM window_ledger WHERE tenant=? AND client=? AND sequence=?',
                           (tenant, client, sequence)).fetchone()
    if duplicate:
        return 'sequence_replay'
    used = db.execute('SELECT COALESCE(SUM(units),0) FROM window_ledger WHERE tenant=? AND client=? AND tick=?',
                      (tenant, client, tick)).fetchone()[0]
    capacity = _reservation_capacity(db, tenant, client, tick, 100)
    if used + 1 > capacity:
        return 'reservation_exhausted'
    try:
        db.execute('INSERT INTO window_ledger(tenant,client,tick,sequence,request_id,proxy_id,evidence_ref,units) VALUES (?,?,?,?,?,?,?,?)',
                   (tenant, client, tick, sequence, request_id, proxy_id, evidence_ref, 1))
    except sqlite3.IntegrityError:
        return 'sequence_replay'
    return None


def _persist(db, request_id, source, tenant, client, tick, sequence, content_digest, threat,
             decision, reason, evidence_ref, proxy_id, evidence):
    db.execute('INSERT INTO admission_decisions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
               (request_id, source, tenant, client, tick, sequence, content_digest,
                threat['generation'], decision, reason, evidence_ref, proxy_id,
                json.dumps(evidence, sort_keys=True)))


def admit(db, request, limit=100):
    """Decide one actual request from provable identity and current attack state.

    ``request`` keys: request_id, source, tenant, client, tick, sequence,
    request (payload), token_id, mode (token|challenge|scrub), proxy_id,
    and mode-specific challenge_id/proof or scrub_batch_id.
    """
    init_admission_tables(db)
    required = {'request_id', 'source', 'tenant', 'client', 'tick', 'sequence', 'request', 'token_id', 'mode', 'proxy_id'}
    if not isinstance(request, dict) or not required <= set(request):
        raise ValueError('invalid_admission_request')
    if not isinstance(request['sequence'], int) or request['sequence'] < 0:
        raise ValueError('invalid_sequence')
    rid = request['request_id']
    prior = db.execute('SELECT decision,reason,evidence_ref,threat_generation,evidence FROM admission_decisions WHERE request_id=?',
                       (rid,)).fetchone()
    if prior:
        return {'decision': prior[0], 'reason': prior[1], 'evidence_ref': prior[2],
                'threat_generation': prior[3], 'replayed': True,
                'evidence': json.loads(prior[4])}

    tenant, client, tick = request['tenant'], request['client'], request['tick']
    content_digest = _digest(request['request'])
    threat = current_threat_generation(db, tick)

    def block(reason, evidence_ref=None, extra=None):
        evidence = {'source': request['source'], 'tenant': tenant, 'client': client,
                    'tick': tick, 'sequence': request['sequence'], 'content_digest': content_digest,
                    'threat_generation': threat['generation'], 'threat_digest': threat['digest'],
                    'mode': request['mode'], 'token_id': request['token_id']}
        if extra:
            evidence.update(extra)
        with db:
            _persist(db, rid, request['source'], tenant, client, tick, request['sequence'],
                     content_digest, threat, 'block', reason, evidence_ref, request['proxy_id'], evidence)
        return {'decision': 'block', 'reason': reason, 'evidence_ref': evidence_ref,
                'threat_generation': threat['generation']}

    # --- Token binding: a copied token alone never proves the device. --------
    token = db.execute('SELECT tenant,client,state,stolen_at FROM api_tokens WHERE token_id=?',
                       (request['token_id'],)).fetchone()
    if not token:
        return block('unknown_token')
    if token[0] != tenant or token[1] != client:
        return block('token_identity_mismatch')
    if token[2] == 'stolen' and token[3] is not None and token[3] <= tick:
        return block('stolen_token')

    # --- Attack state at this egress for this minute (all pages summed). -----
    source_total = db.execute('SELECT COALESCE(SUM(count),0) FROM traffic_rows WHERE source=? AND tick=?',
                              (request['source'], tick)).fetchone()[0]
    under_attack = source_total > limit

    mode = request['mode']
    with db:
        if mode == 'token':
            if under_attack:
                return block('shared_source_under_attack',
                             extra={'source_total': source_total, 'limit': limit})
            err = _consume_window(db, tenant, client, tick, request['sequence'], rid,
                                  request['proxy_id'], 'token:' + request['token_id'])
            if err:
                return block(err)
            evidence_ref = 'token:' + request['token_id']
            evidence = {'source_total': source_total, 'token_id': request['token_id'],
                        'threat_generation': threat['generation'], 'threat_digest': threat['digest'],
                        'content_digest': content_digest, 'sequence': request['sequence'],
                        'tenant': tenant, 'client': client}
            _persist(db, rid, request['source'], tenant, client, tick, request['sequence'],
                     content_digest, threat, 'allow', 'token_within_rate', evidence_ref,
                     request['proxy_id'], evidence)
            return {'decision': 'allow', 'reason': 'token_within_rate', 'evidence_ref': evidence_ref,
                    'threat_generation': threat['generation']}

        if mode == 'challenge':
            challenge_id = request.get('challenge_id')
            challenge = db.execute('SELECT tenant,client,tick,sequence,content_digest,state FROM hardware_challenges WHERE challenge_id=?',
                                   (challenge_id,)).fetchone() if challenge_id else None
            if not challenge or tuple(challenge[:5]) != (tenant, client, tick, request['sequence'], content_digest):
                return block('challenge_not_bound_to_request', challenge_id)
            proxy_count = db.execute('SELECT COUNT(*) FROM filter_proxies').fetchone()[0]
            if proxy_count == 0:
                raise ValueError('no_filter_proxy_registered')
            verified = db.execute("SELECT COUNT(DISTINCT proxy_id) FROM proxy_challenge_attestations WHERE challenge_id=? AND state='verified'",
                                  (challenge_id,)).fetchone()[0]
            if verified < proxy_count:
                # Half a quorum is not an admission; nothing is consumed yet.
                return {'decision': 'pending', 'reason': 'challenge_quorum_pending',
                        'evidence_ref': challenge_id, 'verified_proxies': verified,
                        'required_proxies': proxy_count, 'threat_generation': threat['generation']}
            err = _consume_window(db, tenant, client, tick, request['sequence'], rid,
                                  request['proxy_id'], challenge_id)
            if err:
                return block(err, challenge_id)
            evidence = {'challenge_id': challenge_id, 'verified_proxies': verified,
                        'threat_generation': threat['generation'], 'threat_digest': threat['digest'],
                        'content_digest': content_digest, 'sequence': request['sequence'],
                        'source_total': source_total, 'token_id': request['token_id'],
                        'tenant': tenant, 'client': client}
            _persist(db, rid, request['source'], tenant, client, tick, request['sequence'],
                     content_digest, threat, 'allow', 'hardware_challenge_quorum', challenge_id,
                     request['proxy_id'], evidence)
            return {'decision': 'allow', 'reason': 'hardware_challenge_quorum',
                    'evidence_ref': challenge_id, 'threat_generation': threat['generation']}

        if mode == 'scrub':
            batch_id = request.get('scrub_batch_id')
            receipt = db.execute('SELECT source,tick,tenant,client,state,verdict FROM scrub_receipts WHERE batch_id=?',
                                 (batch_id,)).fetchone() if batch_id else None
            if not receipt or tuple(receipt[:4]) != (request['source'], tick, tenant, client):
                return block('scrub_receipt_not_bound_to_request', batch_id)
            if receipt[4] == 'accepted':
                return {'decision': 'pending', 'reason': 'scrub_result_pending',
                        'evidence_ref': batch_id, 'threat_generation': threat['generation']}
            if receipt[5] == 'attack':
                return block('scrub_verdict_attack', batch_id)
            err = _consume_window(db, tenant, client, tick, request['sequence'], rid,
                                  request['proxy_id'], batch_id)
            if err:
                return block(err, batch_id)
            evidence = {'scrub_batch_id': batch_id, 'verdict': receipt[5],
                        'threat_generation': threat['generation'], 'threat_digest': threat['digest'],
                        'content_digest': content_digest, 'sequence': request['sequence'],
                        'token_id': request['token_id'], 'tenant': tenant, 'client': client}
            _persist(db, rid, request['source'], tenant, client, tick, request['sequence'],
                     content_digest, threat, 'allow', 'upstream_scrub_clean', batch_id,
                     request['proxy_id'], evidence)
            return {'decision': 'allow', 'reason': 'upstream_scrub_clean', 'evidence_ref': batch_id,
                    'threat_generation': threat['generation']}

        raise ValueError('unknown_admission_mode')


def record_delivery(db, request_id, result, recorded_at, detail=None):
    """Persist the business outcome separately from the admission evidence."""
    init_admission_tables(db)
    decision = db.execute('SELECT decision FROM admission_decisions WHERE request_id=?',
                          (request_id,)).fetchone()
    if not decision:
        raise ValueError('unknown_admission')
    if decision[0] != 'allow':
        raise ValueError('delivery_requires_allow')
    if db.execute('SELECT 1 FROM delivery_outcomes WHERE request_id=?', (request_id,)).fetchone():
        return 'replayed'
    with db:
        db.execute('INSERT INTO delivery_outcomes VALUES (?,?,?,?)',
                   (request_id, result, recorded_at, json.dumps(detail or {}, sort_keys=True)))
    return 'delivered'


def handle_token_theft(db, token_id, reported_at, generation, detail=None):
    """Late theft report: quarantine future use and remediate past allows.

    Historical admissions are never deleted or rewritten; remediation rows are
    appended alongside them.
    """
    init_admission_tables(db)
    report_token_theft(db, token_id, reported_at, generation, detail)
    affected = [r[0] for r in db.execute(
        "SELECT request_id FROM admission_decisions WHERE decision='allow' AND json_extract(evidence,'$.token_id')=? ORDER BY request_id",
        (token_id,))]
    with db:
        for rid in affected:
            db.execute('INSERT INTO admission_remediation(request_id,token_id,threat_generation,action,created_at) VALUES (?,?,?,?,?)',
                       (rid, token_id, generation, 'post_delivery_containment', reported_at))
    return {'token_state': 'stolen', 'remediated_requests': affected}


def explain_decision(db, request_id):
    """Return the full evidence bundle an allow/block must be explainable by."""
    init_admission_tables(db)
    row = db.execute('SELECT * FROM admission_decisions WHERE request_id=?', (request_id,)).fetchone()
    if not row:
        return None
    cols = [c[1] for c in db.execute('PRAGMA table_info(admission_decisions)')]
    out = dict(zip(cols, row))
    out['evidence'] = json.loads(out['evidence'])
    out['delivery'] = db.execute('SELECT result,recorded_at FROM delivery_outcomes WHERE request_id=?',
                                 (request_id,)).fetchone()
    return out
