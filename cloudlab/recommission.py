"""Generation recommissioning and safe recovery adjudication.

The legacy registry state machine trusted the last two ``observations`` rows for
an endpoint id.  After a generation swap those rows could belong to the old
device/process, and a delayed or replayed page carrying the same endpoint id
could borrow them.  This module binds every probe page to

* the endpoint generation and its enrolled device + service process,
* the certificate version the page actually observed,
* the sampling source and a monotonic per-generation sequence,

and produces a single append-only recommission decision that registry
admission, route affinity and drain/failover all consume.

Two safe outcomes are supported from the same quarantined generation-5 world:

* ``restored``     - two bound successes after the identity/quarantine frontier
                     plus a verified tenant connection bring the endpoint and
                     its affinities back, with failover occupancy returned;
* ``failed_over``  - after the recovery window the outstanding sessions are
                     really moved to another eligible endpoint and the tenant
                     affinity/capacity occupancy is repointed exactly once.

The module only depends on :mod:`cloudlab.store`; route/drain helpers are
imported lazily to avoid import cycles.  Every decision is deterministic from
the SQLite state and the payload so evidence replay can rebuild it.
"""

import hashlib
import hmac
import json

from .store import transaction, record, audit_run

TWO_SUCCESSES = 2


# ---------------------------------------------------------------------------
# small payload/normalisation helpers
# ---------------------------------------------------------------------------

def first(x, *keys, default=None):
    for key in keys:
        if isinstance(x, dict) and x.get(key) is not None:
            return x[key]
    return default


def _as_int(v):
    if v is None or isinstance(v, bool):
        return None if v is None else int(v)
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _truthy(v):
    return v is True or v == 1 or v == '1' or v == 'true'


def _dumps(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def sign_proof(secret, p):
    """Return the HMAC proof a device/process would attach to a probe page."""
    fields = [p.get('endpoint', p.get('id')), p.get('generation'),
              p.get('device_id', p.get('device')),
              p.get('process_id', p.get('process')),
              p.get('cert_version', p.get('cert_revision')),
              p.get('source', p.get('sample_source')),
              p.get('seq', p.get('sequence')), p.get('at'),
              1 if _truthy(p.get('ok', p.get('success', True))) else 0]
    base = '|'.join('' if v is None else str(v) for v in fields)
    return hmac.new(str(secret).encode('utf-8'), base.encode('utf-8'),
                    hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# identity / certificate accessors
# ---------------------------------------------------------------------------

def current_identity(db, endpoint, generation=None):
    import sqlite3
    endpoint_id = endpoint['id'] if isinstance(endpoint, sqlite3.Row) else endpoint
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint_id,)).fetchone()
    if ep is None:
        return None
    generation = ep['generation'] if generation is None else generation
    return db.execute('SELECT * FROM device_identities WHERE endpoint=? AND generation=?',
                      (endpoint_id, generation)).fetchone()


def identity_bound(db, endpoint_id, generation):
    row = db.execute(
        'SELECT 1 FROM device_identities WHERE endpoint=? AND generation=? '
        'AND device_id IS NOT NULL', (endpoint_id, generation)).fetchone()
    return row is not None


def strict_epoch(db, ep, payload=None):
    """Whether the device-proof regime applies to this endpoint right now.

    Legacy payloads against endpoints that never enrolled a device keep the
    original registry behaviour, so older fixtures and evidence keep working.
    """
    if ep is None:
        return False
    if identity_bound(db, ep['id'], ep['generation']):
        return True
    if latest_case(db, ep['id']) is not None:
        return True
    if payload:
        proofish = ('device_id', 'device', 'device_serial', 'process_id',
                    'process', 'seq', 'sequence', 'proof', 'attestation')
        if any(payload.get(k) is not None for k in proofish):
            return True
    return False


def bind_identity(db, x, endpoint_id=None, generation=None):
    """Upsert the enrolled device/process/cert identity for one generation."""
    endpoint_id = endpoint_id or first(x, 'endpoint', 'endpoint_id', 'ep', 'id')
    generation = _as_int(generation if generation is not None else x.get('generation'))
    device_id = first(x, 'device_id', 'device', 'device_serial')
    process_id = first(x, 'process_id', 'process', 'instance_id', 'service_process')
    cert_version = first(x, 'cert_version', 'cert_revision', 'cert_serial')
    if cert_version is not None:
        cert_version = str(cert_version)
    region = first(x, 'region', 'cert_region')
    effective_at = first(x, 'effective_at', 'identity_since', 'not_before', 'at')
    not_before = first(x, 'not_before', 'effective_at')
    not_after = first(x, 'not_after', 'expires_at')
    secret = first(x, 'proof_secret', 'attestation_key', 'device_key')
    sig_valid = 0 if (_truthy(x.get('signature_invalid')) or x.get('signature_valid') is False
                      or x.get('trusted') is False) else 1
    db.execute("""INSERT INTO device_identities
        (endpoint,generation,device_id,process_id,cert_version,cert_region,region,
         effective_at,not_before,not_after,proof_secret,signature_valid)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(endpoint,generation) DO UPDATE SET
          device_id=COALESCE(excluded.device_id,device_identities.device_id),
          process_id=COALESCE(excluded.process_id,device_identities.process_id),
          cert_version=COALESCE(excluded.cert_version,device_identities.cert_version),
          cert_region=COALESCE(excluded.cert_region,device_identities.cert_region),
          region=COALESCE(excluded.region,device_identities.region),
          effective_at=COALESCE(excluded.effective_at,device_identities.effective_at),
          not_before=COALESCE(excluded.not_before,device_identities.not_before),
          not_after=COALESCE(excluded.not_after,device_identities.not_after),
          proof_secret=COALESCE(excluded.proof_secret,device_identities.proof_secret),
          signature_valid=excluded.signature_valid""",
               (endpoint_id, generation, device_id, process_id, cert_version,
                first(x, 'cert_region', default=region), region, effective_at,
                not_before, not_after, secret, sig_valid))
    if cert_version is not None:
        db.execute("""INSERT INTO endpoint_certs
            (endpoint,cert_version,revision,region,not_before,not_after,
             signature_valid,revoked,revoked_at)
            VALUES(?,?,?,?,?,?,?,0,NULL)
            ON CONFLICT(endpoint,cert_version) DO UPDATE SET
              revision=COALESCE(excluded.revision,endpoint_certs.revision),
              region=COALESCE(excluded.region,endpoint_certs.region),
              not_before=COALESCE(excluded.not_before,endpoint_certs.not_before),
              not_after=COALESCE(excluded.not_after,endpoint_certs.not_after),
              signature_valid=excluded.signature_valid""",
                   (endpoint_id, cert_version,
                    _as_int(first(x, 'revision', 'cert_revision_num')),
                    first(x, 'cert_region', 'region'), not_before, not_after, sig_valid))
    return db.execute('SELECT * FROM device_identities WHERE endpoint=? AND generation=?',
                      (endpoint_id, generation)).fetchone()


def record_relocation(db, endpoint, generation, old_region, new_region, at):
    db.execute("""INSERT INTO region_relocations(endpoint,generation,old_region,new_region,at)
                  VALUES(?,?,?,?,?)""", (endpoint, generation, old_region, new_region, at))


# ---------------------------------------------------------------------------
# recovery cases / decisions
# ---------------------------------------------------------------------------

def latest_case(db, endpoint):
    return db.execute('SELECT * FROM recovery_cases WHERE endpoint=? ORDER BY rowid DESC LIMIT 1',
                      (endpoint,)).fetchone()


def resolve_case(db, x):
    cid = first(x, 'case_id', 'case', 'id')
    case = db.execute('SELECT * FROM recovery_cases WHERE id=?', (cid,)).fetchone() if cid is not None else None
    if case is not None:
        return case
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep')
    if endpoint is not None:
        case = latest_case(db, endpoint)
        if case is not None:
            return case
    # shorthand: callers may key the operation by endpoint id
    if cid is not None:
        ep = db.execute('SELECT 1 FROM endpoints WHERE id=?', (cid,)).fetchone()
        if ep is not None:
            return latest_case(db, cid)
    return None


def latest_decision(db, endpoint):
    return db.execute('SELECT * FROM recovery_decisions WHERE endpoint=? ORDER BY id DESC LIMIT 1',
                      (endpoint,)).fetchone()


def active_restore(db, ep, now=None):
    """The single currently-valid ``restored`` decision, else None.

    Registry admission, route affinity reuse and drain targeting all call this
    so they consume the same recommission verdict.
    """
    import sqlite3
    if ep is None:
        return None
    endpoint_id = ep['id'] if isinstance(ep, sqlite3.Row) else ep
    if not isinstance(ep, sqlite3.Row):
        ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint_id,)).fetchone()
    if ep is None or ep['state'] != 'eligible':
        return None
    if now is not None and ep['lease_until'] is not None and ep['lease_until'] < now:
        return None
    dec = latest_decision(db, endpoint_id)
    if dec is None or dec['decision'] != 'restored':
        return None
    if dec['generation'] != ep['generation']:
        return None
    ident = current_identity(db, endpoint_id, ep['generation'])
    if ident is not None and dec['device_id'] and ident['device_id'] \
            and str(dec['device_id']) != str(ident['device_id']):
        return None
    if ident is not None and ident['cert_version']:
        cert = db.execute('SELECT * FROM endpoint_certs WHERE endpoint=? AND cert_version=?',
                          (endpoint_id, ident['cert_version'])).fetchone()
        if cert is not None:
            if cert['revoked'] or not cert['signature_valid']:
                return None
            if now is not None and cert['not_after'] is not None and now > cert['not_after']:
                return None
    return dec


def endpoint_admittable(db, ep, now=None):
    """Candidate filter shared by registry/route/drain."""
    import sqlite3
    if ep is None:
        return False
    if not isinstance(ep, sqlite3.Row):
        ep = db.execute('SELECT * FROM endpoints WHERE id=?', (ep,)).fetchone()
    if ep is None or ep['state'] != 'eligible':
        return False
    if now is not None and ep['lease_until'] is not None and ep['lease_until'] < now:
        return False
    if latest_case(db, ep['id']) is None:
        return True
    return active_restore(db, ep, now) is not None


def has_recovery_case(db, endpoint):
    return latest_case(db, endpoint) is not None


def free_capacity(db, endpoint_id, exclude_tenant=None):
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint_id,)).fetchone()
    if ep is None:
        return None
    if exclude_tenant:
        service, tenant = exclude_tenant
        aff = db.execute("""SELECT COALESCE(SUM(units),0) FROM affinity
            WHERE endpoint=? AND NOT (service=? AND tenant=?)""",
                         (endpoint_id, service, tenant)).fetchone()[0]
    else:
        aff = db.execute('SELECT COALESCE(SUM(units),0) FROM affinity WHERE endpoint=?',
                         (endpoint_id,)).fetchone()[0]
    moved = db.execute("SELECT COUNT(*) FROM session_members WHERE target_endpoint=? AND state='moved'",
                       (endpoint_id,)).fetchone()[0]
    return ep['capacity'] - aff - moved


# ---------------------------------------------------------------------------
# attested probe ingestion (used by hardened registry.probe too)
# ---------------------------------------------------------------------------

def _probe_fields(x):
    ok = first(x, 'ok', 'success', default=True)
    return {
        'generation': _as_int(first(x, 'generation', 'gen')),
        'device_id': first(x, 'device_id', 'device', 'device_serial'),
        'process_id': first(x, 'process_id', 'process', 'instance_id', 'service_process'),
        'cert_version': first(x, 'cert_version', 'cert_revision', 'cert_serial'),
        'source': first(x, 'source', 'sample_source', 'collector', 'origin', default='unknown'),
        'seq': _as_int(first(x, 'seq', 'sequence', 'monotonic_seq', 'ordinal', 'monotonic')),
        'at': _as_int(x.get('at', x.get('sampled_at'))),
        'ok': 1 if _truthy(ok) else 0,
        'proof': first(x, 'proof', 'attestation', 'signature', 'device_proof'),
        'proof_key': first(x, 'proof_id', 'page_id', 'idempotency_key', 'probe_id'),
    }


def accept_probe(db, x, ep):
    """Validate and persist one device-bound probe page.

    Returns a JSON-friendly result dict.  Invalid/foreign/replayed pages are
    refused before any business write, so unrelated bad pages can never drag a
    healthy endpoint into quarantine.
    """
    endpoint = ep['id']
    f = _probe_fields(x)
    gen = f['generation'] if f['generation'] is not None else ep['generation']

    def refuse(reason, **extra):
        out = {'decision': 'blocked', 'accepted': False, 'reason': reason,
               'endpoint': endpoint, 'generation': gen}
        out.update(extra)
        return out

    if gen is None or gen != ep['generation']:
        return refuse('probe_from_previous_generation' if (gen or 0) < (ep['generation'] or 0)
                      else 'probe_generation_mismatch',
                      endpoint_generation=ep['generation'])

    ident = current_identity(db, endpoint, gen)
    if ident is None or not ident['device_id']:
        return refuse('device_identity_unbound')

    # idempotent page key first: exact retries reuse the original verdict
    if f['proof_key']:
        prior = db.execute('SELECT * FROM observations WHERE proof_key=?', (f['proof_key'],)).fetchone()
        if prior is not None:
            same = prior['endpoint'] == endpoint and prior['seq'] == f['seq'] \
                and prior['generation'] == gen and prior['ok'] == f['ok']
            if not same:
                return refuse('probe_page_conflict', proof_key=f['proof_key'])
            state = db.execute('SELECT state FROM endpoints WHERE id=?', (endpoint,)).fetchone()['state']
            return {'decision': 'reused', 'accepted': True, 'duplicate': True,
                    'reason': None, 'state': state, 'endpoint': endpoint,
                    'generation': gen, 'seq': f['seq']}

    if f['seq'] is None:
        return refuse('missing_monotonic_sequence')

    existing = db.execute('SELECT * FROM observations WHERE endpoint=? AND generation=? AND seq=?',
                          (endpoint, gen, f['seq'])).fetchone()
    if existing is not None:
        if existing['ok'] == f['ok'] and str(existing['device_id']) == str(f['device_id']) \
                and str(existing['process_id']) == str(f['process_id']):
            return {'decision': 'reused', 'accepted': True, 'duplicate': True,
                    'reason': None, 'endpoint': endpoint, 'generation': gen, 'seq': f['seq']}
        return refuse('probe_seq_conflict')

    # late / out-of-sequence pages cannot extend the current stream
    frontier = db.execute('SELECT COALESCE(MAX(seq),0) FROM observations WHERE endpoint=? AND generation=?',
                          (endpoint, gen)).fetchone()[0]
    if f['seq'] <= frontier:
        return refuse('stale_probe_seq', frontier=frontier)

    if f['device_id'] is None or str(f['device_id']) != str(ident['device_id']):
        return refuse('device_proof_mismatch', expected_device=ident['device_id'],
                      claimed_device=f['device_id'])
    if ident['process_id'] and (f['process_id'] is None
                                or str(f['process_id']) != str(ident['process_id'])):
        return refuse('process_proof_mismatch', expected_process=ident['process_id'],
                      claimed_process=f['process_id'])
    if ident['cert_version']:
        if f['cert_version'] is None or str(f['cert_version']) != str(ident['cert_version']):
            return refuse('cert_version_mismatch', expected_cert_version=ident['cert_version'],
                          claimed_cert_version=f['cert_version'])

    cert = None
    if ident['cert_version']:
        cert = db.execute('SELECT * FROM endpoint_certs WHERE endpoint=? AND cert_version=?',
                          (endpoint, ident['cert_version'])).fetchone()
    if cert is not None:
        if cert['revoked']:
            return refuse('cert_revoked', cert_version=ident['cert_version'])
        if not cert['signature_valid']:
            return refuse('cert_untrusted', cert_version=ident['cert_version'])

    if ident['proof_secret']:
        expected = sign_proof(ident['proof_secret'], {
            'endpoint': endpoint, 'generation': gen, 'device_id': f['device_id'],
            'process_id': f['process_id'], 'cert_version': f['cert_version'],
            'source': f['source'], 'seq': f['seq'], 'at': f['at'],
            'ok': bool(f['ok'])})
        if not f['proof'] or not hmac.compare_digest(str(f['proof']), expected):
            return refuse('attestation_signature_invalid')

    skew = False
    effective_from = ident['not_before']
    if effective_from is None and cert is not None:
        effective_from = cert['not_before']
    if f['at'] is not None and effective_from is not None and f['at'] < effective_from:
        # Collector clocks may skew; the cert-version + device/process binding
        # already proves the page observed the new identity, so accept but flag.
        skew = True

    db.execute("""INSERT INTO observations
        (endpoint,at,ok,generation,device_id,process_id,cert_version,source,seq,
         proof,accepted,reject_reason,proof_key)
        VALUES(?,?,?,?,?,?,?,?,?,?,1,NULL,?)""",
               (endpoint, f['at'], f['ok'], gen, f['device_id'], f['process_id'],
                str(f['cert_version']) if f['cert_version'] is not None else None,
                f['source'], f['seq'], f['proof'], f['proof_key']))

    state, ready, successes = recompute_health(db, endpoint, gen, ep['state'])
    out = {'decision': state, 'accepted': True, 'endpoint': endpoint,
           'generation': gen, 'seq': f['seq'], 'state': state,
           'recommission_ready': ready, 'qualifying_successes': successes}
    if skew:
        out['clock_skew'] = True
    return out


def recompute_health(db, endpoint, gen, old_state):
    """Derive endpoint state from the latest bound pages of this generation."""
    floor = db.execute('SELECT COALESCE(MAX(floor_seq),0) FROM recovery_cases WHERE endpoint=? AND generation=?',
                       (endpoint, gen)).fetchone()[0]
    rows = [r[0] for r in db.execute("""SELECT ok FROM observations
        WHERE endpoint=? AND generation=? AND seq IS NOT NULL AND seq>?
        ORDER BY seq DESC, id DESC LIMIT 2""", (endpoint, gen, floor))]
    successes = 0
    for ok in rows:
        if ok == 1:
            successes += 1
        else:
            break
    double_fail = len(rows) == 2 and rows == [0, 0]
    ready = len(rows) == 2 and rows == [1, 1]

    if old_state == 'draining':
        new_state = 'draining'
    elif double_fail:
        new_state = 'quarantined'
    else:
        new_state = old_state

    if double_fail and old_state != 'quarantined':
        db.execute("UPDATE endpoints SET state='quarantined' WHERE id=?", (endpoint,))
        cid = latest_case(db, endpoint)
        db.execute("""INSERT INTO recovery_decisions
            (case_id,endpoint,generation,device_id,decision,region,at,tenant,detail)
            VALUES(?,?,?,?, 'health_quarantined',NULL,NULL,NULL,?)""",
                   (cid['id'] if cid else None, endpoint, gen,
                    cid['device_id'] if cid else None,
                    _dumps({'reason': 'two_consecutive_failures'})))
        new_state = 'quarantined'
    return new_state, ready, successes


# ---------------------------------------------------------------------------
# connection verification
# ---------------------------------------------------------------------------

def record_connection_check(db, x, case):
    endpoint = first(x, 'endpoint', 'endpoint_id') or case['endpoint']
    tenant = first(x, 'tenant', 'tenant_id') or case['tenant']
    now = _as_int(first(x, 'now', 'at'))
    ok = _truthy(first(x, 'ok', 'reachable', 'connected', 'success', default=False))
    gen = _as_int(first(x, 'generation', 'gen')) or case['generation']
    device_id = first(x, 'device_id', 'device') or case['device_id']
    actual_endpoint = first(x, 'actual_endpoint', 'observed_endpoint', default=endpoint)
    key = first(x, 'check_id', 'dedup_key', 'key')
    members = first(x, 'members', 'member_ids', 'verified_members')
    confirm_all = _truthy(first(x, 'confirm_all', 'all_members', 'verify_all'))
    if members is not None and not isinstance(members, (list, tuple)):
        members = [members]
    members_json = _dumps(list(members)) if members is not None else None
    detail = _dumps({'confirm_all': confirm_all})

    if key:
        prior = db.execute('SELECT * FROM connection_checks WHERE check_key=?', (key,)).fetchone()
        if prior is not None:
            return {'decision': 'reused', 'reason': None, 'check_id': key,
                    'verified': bool(prior['ok']), 'ok': bool(prior['ok'])}

    db.execute("""INSERT INTO connection_checks
        (check_key,case_id,endpoint,tenant,generation,device_id,at,ok,
         actual_endpoint,members,detail)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
               (key, case['id'], endpoint, tenant, gen, device_id, now,
                1 if ok else 0, actual_endpoint, members_json, detail))
    if ok:
        return {'decision': 'verified', 'verified': True, 'ok': True,
                'endpoint': endpoint, 'tenant': tenant, 'at': now}
    return {'decision': 'connection_failed', 'verified': False, 'ok': False,
            'endpoint': endpoint, 'tenant': tenant, 'at': now,
            'reason': first(x, 'reason', default='tenant_connection_unreachable')}


def latest_check(db, case):
    q = 'SELECT * FROM connection_checks WHERE case_id=? ORDER BY id DESC LIMIT 1'
    row = db.execute(q, (case['id'],)).fetchone()
    if row is None and case['tenant']:
        row = db.execute("""SELECT * FROM connection_checks
            WHERE endpoint=? AND tenant=? ORDER BY id DESC LIMIT 1""",
                        (case['endpoint'], case['tenant'])).fetchone()
    return row


# ---------------------------------------------------------------------------
# evaluation / the shared recommission verdict
# ---------------------------------------------------------------------------

def evaluate_case(db, case, now=None):
    endpoint = case['endpoint']
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    blockers = []
    info = {'case': case['id'], 'endpoint': endpoint, 'generation': case['generation']}
    if ep is None:
        return {'ready': False, 'blockers': ['unknown_endpoint'], **info}

    if ep['generation'] != case['generation']:
        blockers.append('generation_mismatch')

    ident = current_identity(db, endpoint, case['generation'])
    if ident is None or not ident['device_id']:
        blockers.append('device_identity_unbound')
    elif case['device_id'] and str(ident['device_id']) != str(case['device_id']):
        blockers.append('device_binding_mismatch')

    if ident is not None and ident['cert_version']:
        cert = db.execute('SELECT * FROM endpoint_certs WHERE endpoint=? AND cert_version=?',
                          (endpoint, ident['cert_version'])).fetchone()
        if cert is not None:
            if cert['revoked']:
                blockers.append('cert_revoked')
            elif not cert['signature_valid']:
                blockers.append('cert_untrusted')
            elif now is not None and cert['not_after'] is not None and now > cert['not_after']:
                blockers.append('cert_expired')

    if now is not None and ep['lease_until'] is not None and ep['lease_until'] < now:
        blockers.append('lease_expired')

    floor = case['floor_seq'] or 0
    rows = [dict(ok=r[0], seq=r[1], source=r[2]) for r in db.execute("""
        SELECT ok,seq,source FROM observations
        WHERE endpoint=? AND generation=? AND seq IS NOT NULL AND seq>?
        ORDER BY seq DESC, id DESC LIMIT ?""",
        (endpoint, case['generation'], floor, case['required_successes'] or TWO_SUCCESSES))]
    clean = len(rows) >= TWO_SUCCESSES and [r['ok'] for r in rows[:2]] == [1, 1]
    info['recent_probes'] = rows
    info['qualifying_successes'] = sum(1 for r in rows if r['ok'] == 1)
    if not clean:
        blockers.append('insufficient_attested_probes')

    check = latest_check(db, case)
    conn_ok = False
    if check is not None and check['ok']:
        if check['generation'] and check['generation'] != case['generation']:
            blockers.append('connection_binding_mismatch')
        elif check['device_id'] and case['device_id'] and str(check['device_id']) != str(case['device_id']):
            blockers.append('connection_binding_mismatch')
        elif check['actual_endpoint'] and check['actual_endpoint'] != endpoint:
            blockers.append('connection_binding_mismatch')
        else:
            conn_ok = True
    if case['tenant'] and not conn_ok:
        blockers.append('tenant_connection_unverified')
    info['connection_verified'] = conn_ok

    moved_members = 0
    pending_members = []
    unconfirmed = []
    if case['session_id']:
        sess = db.execute('SELECT * FROM sessions WHERE id=?', (case['session_id'],)).fetchone()
        info['session'] = dict(sess) if sess is not None else None
        if sess is None:
            blockers.append('unknown_failover_session')
        else:
            moved_members = db.execute(
                "SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='moved'",
                (case['session_id'],)).fetchone()[0]
            pending_members = [r[0] for r in db.execute(
                "SELECT id FROM session_members WHERE session_id=? AND state='pending' ORDER BY id",
                (case['session_id'],))]
            if moved_members:
                blockers.append('members_still_failover')
            all_members = [r[0] for r in db.execute(
                "SELECT id FROM session_members WHERE session_id=? ORDER BY id",
                (case['session_id'],))]
            confirmed = set()
            confirm_all = False
            if conn_ok and check is not None:
                if check['members']:
                    try:
                        confirmed = set(json.loads(check['members']))
                    except ValueError:
                        confirmed = set()
                try:
                    confirm_all = bool(json.loads(check['detail'] or '{}').get('confirm_all'))
                except ValueError:
                    confirm_all = False
            for mid in all_members:
                state = db.execute('SELECT state FROM session_members WHERE id=?', (mid,)).fetchone()[0]
                if state == 'attached':
                    continue
                if confirm_all or mid in confirmed:
                    continue
                unconfirmed.append(mid)
            if all_members and unconfirmed and 'tenant_connection_unverified' not in blockers:
                blockers.append('sessions_not_verified')
    info.update(moved_members=moved_members, pending_members=pending_members,
                unconfirmed_members=unconfirmed)

    if case['tenant'] and case['service']:
        aff = db.execute('SELECT * FROM affinity WHERE service=? AND tenant=?',
                         (case['service'], case['tenant'])).fetchone()
        info['affinity_endpoint'] = aff['endpoint'] if aff is not None else None
        if aff is not None:
            if aff['endpoint'] != endpoint:
                blockers.append('tenant_relocated_elsewhere')
            elif aff['region'] != ep['region']:
                blockers.append('affinity_region_changed')

    info['ready'] = not blockers
    info['blockers'] = blockers
    info['restore_allowed'] = not blockers
    info['failover_allowed'] = not active_restore(db, ep, now)
    return info


# ---------------------------------------------------------------------------
# affinity repoint (path B occupancy update)
# ---------------------------------------------------------------------------

def repoint_affinity(db, x, case, target_id, now):
    service = case['service']
    tenant = case['tenant']
    units = _as_int(first(x, 'units', 'capacity_units'))
    old = db.execute('SELECT * FROM affinity WHERE service=? AND tenant=?',
                     (service, tenant)).fetchone() if tenant else None
    if units is None:
        units = old['units'] if old is not None else 1
    if units <= 0:
        return {'decision': 'blocked', 'reason': 'invalid_units'}

    key = first(x, 'repoint_id', 'occupancy_id', 'idempotency_key',
                default=case['id'] + ':repoint')
    prior = db.execute('SELECT * FROM affinity_repoints WHERE repoint_key=?', (key,)).fetchone()
    if prior is not None:
        return {'decision': 'reused', 'reason': None, 'tenant_endpoint': prior['to_endpoint'],
                'endpoint': prior['to_endpoint'], 'units': prior['units']}

    target = db.execute('SELECT * FROM endpoints WHERE id=?', (target_id,)).fetchone()
    if target is None:
        return {'decision': 'blocked', 'reason': 'unknown_target'}

    if old is not None and old['endpoint'] == target_id:
        # already occupying the target; still normalise units if requested
        db.execute('UPDATE affinity SET units=? WHERE service=? AND tenant=?',
                   (units, service, tenant))
    else:
        exclude = (service, tenant)
        free = free_capacity(db, target_id, exclude_tenant=exclude)
        if free < units:
            return {'decision': 'blocked', 'reason': 'target_capacity',
                    'available': free, 'requested': units}
        policy = old['policy'] if old is not None else first(x, 'policy', default='failover')
        db.execute("""INSERT INTO affinity(service,tenant,region,endpoint,units,policy)
                      VALUES(?,?,?,?,?,?)
                      ON CONFLICT(service,tenant) DO UPDATE SET
                        region=excluded.region, endpoint=excluded.endpoint,
                        units=excluded.units, policy=excluded.policy""",
                   (service, tenant, target['region'], target_id, units, policy))

    db.execute("""INSERT INTO affinity_repoints
        (repoint_key,case_id,service,tenant,from_endpoint,to_endpoint,units,at,reason)
        VALUES(?,?,?,?,?,?,?,?,?)""",
               (key, case['id'], service, tenant,
                old['endpoint'] if old is not None else None, target_id, units, now,
                first(x, 'reason', default='recommission_failover')))
    return {'decision': 'repointed', 'tenant_endpoint': target_id,
            'endpoint': target_id, 'region': target['region'], 'units': units,
            'previous_endpoint': old['endpoint'] if old is not None else None}


# ---------------------------------------------------------------------------
# operations
# ---------------------------------------------------------------------------

OP_ALIASES = {
    'open': 'open', 'start': 'open', 'begin': 'open', 'open_case': 'open',
    'begin_case': 'open', 'create_case': 'open',
    'identity': 'identity', 'bind': 'identity', 'bind_identity': 'identity',
    'enroll': 'identity', 'register_device': 'identity',
    'cert': 'cert', 'issue_cert': 'cert', 'certificate': 'cert', 'attest_cert': 'cert',
    'revoke': 'revoke', 'revoke_cert': 'revoke', 'cert_revocation': 'revoke',
    'probe': 'probe', 'submit_probe': 'probe', 'attested_probe': 'probe',
    'report_probe': 'probe',
    'check': 'check', 'verify': 'check', 'verify_connection': 'check',
    'connection_check': 'check', 'check_connection': 'check', 'verify_tenant': 'check',
    'evaluate': 'evaluate', 'status': 'evaluate', 'inspect': 'evaluate',
    'readiness': 'evaluate',
    'restore': 'restore', 'recommission': 'restore', 'approve_restore': 'restore',
    'restore_entry': 'restore', 'bring_back': 'restore',
    'decide': 'decide', 'resolve': 'decide', 'adjudicate': 'decide',
    'return_members': 'return_members', 'return': 'return_members',
    'move_back': 'return_members', 'return_sessions': 'return_members',
    'failover': 'failover', 'takeover': 'failover', 'take_over': 'failover',
    'complete_takeover': 'failover', 'fallback': 'failover',
    'migrate_off': 'failover',
    'repoint': 'repoint', 'repoint_affinity': 'repoint',
    'update_affinity': 'repoint',
}


@audit_run('recommission')
def run(db, x):
    with transaction(db):
        op = OP_ALIASES.get(x.get('op'), x.get('op'))
        handler = HANDLERS.get(op)
        if handler is None:
            raise ValueError(x.get('op'))
        return handler(db, x)


def _op_open(db, x):
    cid = first(x, 'id', 'case_id')
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep')
    if endpoint is None:
        endpoint = cid  # allow case id == endpoint shorthand
        cid = cid if x.get('case_id') is not None else endpoint
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    if ep is None:
        return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
    generation = _as_int(first(x, 'generation', 'gen')) or ep['generation']
    if generation != ep['generation']:
        return {'decision': 'blocked', 'reason': 'generation_mismatch',
                'endpoint_generation': ep['generation']}

    existing = db.execute('SELECT * FROM recovery_cases WHERE id=?', (cid,)).fetchone()
    if existing is not None:
        same = existing['endpoint'] == endpoint and existing['generation'] == generation
        return {'decision': 'reused' if same else 'blocked',
                'reason': None if same else 'case_conflict', 'id': cid,
                'status': existing['status']}

    if first(x, 'device_id', 'device') is not None and not identity_bound(db, endpoint, generation):
        bind_identity(db, x, endpoint, generation)
    ident = current_identity(db, endpoint, generation)
    device_id = first(x, 'device_id', 'device') or (ident['device_id'] if ident else None)
    region = first(x, 'region') or ep['region']
    now = _as_int(first(x, 'opened_at', 'now', 'at'))
    deadline = _as_int(first(x, 'deadline', 'window_until', 'expires_at'))
    floor = _as_int(first(x, 'floor_seq', 'after_seq'))
    if floor is None:
        floor = db.execute('SELECT COALESCE(MAX(seq),0) FROM observations WHERE endpoint=? AND generation=?',
                           (endpoint, generation)).fetchone()[0]
    required = _as_int(first(x, 'required_successes')) or TWO_SUCCESSES
    db.execute("INSERT INTO recovery_cases "
               "(id,endpoint,service,tenant,session_id,generation,device_id,region,reason,"
               "status,opened_at,deadline,floor_seq,required_successes,detail) "
               "VALUES(?,?,?,?,?,?,?,?,?,'open',?,?,?,?,?)",
               (cid, endpoint, first(x, 'service') or ep['service'],
                first(x, 'tenant', 'tenant_id'), first(x, 'session_id', 'session'),
                generation, device_id, region, first(x, 'reason', default='generation_recommission'),
                now, deadline, floor, required, None))
    record(db, 'recommission', cid, 'open', generation, x)
    return {'decision': 'open', 'id': cid, 'case': cid, 'endpoint': endpoint,
            'generation': generation, 'floor_seq': floor, 'status': 'open'}


def _op_identity(db, x):
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep', 'id')
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    if ep is None:
        return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
    generation = _as_int(first(x, 'generation')) or ep['generation']
    row = bind_identity(db, x, endpoint, generation)
    record(db, 'recommission', endpoint, 'identity', generation, x)
    return {'decision': 'bound', 'endpoint': endpoint, 'generation': generation,
            'device_id': row['device_id'], 'process_id': row['process_id'],
            'cert_version': row['cert_version']}


def _op_cert(db, x):
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep', 'id')
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    if ep is None:
        return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
    generation = _as_int(first(x, 'generation')) or ep['generation']
    cert_version = str(first(x, 'cert_version', 'cert_revision', 'version',
                             default='rev%s' % first(x, 'revision', default='?')))
    region = first(x, 'region', 'cert_region') or ep['region']
    not_before = _as_int(first(x, 'not_before', 'effective_at', 'since'))
    not_after = _as_int(first(x, 'not_after', 'until'))
    sig_valid = 0 if (_truthy(x.get('signature_invalid')) or x.get('signature_valid') is False) else 1
    revision = _as_int(first(x, 'revision'))
    db.execute("""INSERT INTO endpoint_certs
        (endpoint,cert_version,revision,region,not_before,not_after,signature_valid,revoked,revoked_at)
        VALUES(?,?,?,?,?,?,?,0,NULL)
        ON CONFLICT(endpoint,cert_version) DO UPDATE SET
          revision=COALESCE(excluded.revision,endpoint_certs.revision),
          region=excluded.region, not_before=excluded.not_before,
          not_after=excluded.not_after, signature_valid=excluded.signature_valid""",
               (endpoint, cert_version, revision, region, not_before, not_after, sig_valid))
    db.execute("""INSERT INTO device_identities
        (endpoint,generation,cert_version,cert_region) VALUES(?,?,?,?)
        ON CONFLICT(endpoint,generation) DO UPDATE SET
          cert_version=excluded.cert_version, cert_region=excluded.cert_region""",
               (endpoint, generation, cert_version, region))
    if sig_valid and region == ep['region']:
        db.execute('UPDATE endpoints SET cert_region=? WHERE id=?', (region, endpoint))
    elif not sig_valid:
        db.execute("UPDATE endpoints SET state='quarantined' WHERE id=?", (endpoint,))
    record(db, 'recommission', endpoint, 'cert', revision or generation, x)
    return {'decision': 'trusted' if sig_valid else 'untrusted',
            'endpoint': endpoint, 'cert_version': cert_version, 'region': region}


def _op_revoke(db, x):
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep', 'id')
    now = _as_int(first(x, 'now', 'at'))
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    if ep is None:
        return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
    cert_version = first(x, 'cert_version', 'cert_revision')
    if cert_version is None:
        ident = current_identity(db, endpoint, ep['generation'])
        cert_version = ident['cert_version'] if ident is not None else None
    cert = None
    if cert_version is not None:
        cert_version = str(cert_version)
        cert = db.execute('SELECT * FROM endpoint_certs WHERE endpoint=? AND cert_version=?',
                          (endpoint, cert_version)).fetchone()
    if cert is not None:
        db.execute('UPDATE endpoint_certs SET revoked=1, revoked_at=? WHERE endpoint=? AND cert_version=?',
                   (now, endpoint, cert_version))
    db.execute("UPDATE endpoints SET state='quarantined' WHERE id=?", (endpoint,))
    case = latest_case(db, endpoint)
    db.execute("""INSERT INTO recovery_decisions
        (case_id,endpoint,generation,device_id,decision,region,at,tenant,detail)
        VALUES(?,?,?,?, 'cert_revoked',?,?,?,?)""",
               (case['id'] if case else None, endpoint, ep['generation'],
                case['device_id'] if case else None, ep['region'], now,
                case['tenant'] if case else None,
                _dumps({'cert_version': cert_version,
                        'reason': first(x, 'reason', default='revoked')})))
    record(db, 'recommission', endpoint, 'revoke', ep['generation'], x)
    return {'decision': 'quarantined', 'reason_code': 'cert_revoked',
            'endpoint': endpoint, 'cert_version': cert_version}


def _op_probe(db, x):
    endpoint = first(x, 'endpoint', 'endpoint_id', 'ep', 'id')
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
    if ep is None:
        return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
    result = accept_probe(db, x, ep)
    record(db, 'recommission', endpoint, 'probe', ep['generation'], x)
    return result


def _op_check(db, x):
    case = resolve_case(db, x)
    if case is None:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    return record_connection_check(db, x, case)


def _op_evaluate(db, x):
    case = resolve_case(db, x)
    if case is None:
        endpoint = first(x, 'endpoint', 'endpoint_id', 'ep')
        if endpoint is None:
            return {'decision': 'blocked', 'reason': 'unknown_case'}
        ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()
        if ep is None:
            return {'decision': 'blocked', 'reason': 'unknown_endpoint'}
        return {'decision': ep['state'], 'endpoint': endpoint,
                'admittable': endpoint_admittable(db, ep, _as_int(first(x, 'now', 'at')))}
    now = _as_int(first(x, 'now', 'at'))
    info = evaluate_case(db, case, now)
    if info['ready']:
        verdict = 'ready_to_restore'
    elif now is not None and case['deadline'] and now >= case['deadline']:
        verdict = 'window_exhausted'
    else:
        verdict = 'waiting'
    return {'decision': verdict, **{k: v for k, v in info.items() if k != 'decision'}}


def _maybe_inline_check(db, x, case):
    """Allow restore/decide callers to supply the tenant verification inline."""
    if first(x, 'connection_ok', 'reachable', 'connected', 'verified',
             'verify_connection') is None and x.get('members') is None \
            and not _truthy(first(x, 'confirm_all', 'all_members', 'verify_all')):
        return None
    nested = x.get('verify_connection')
    payload = dict(nested) if isinstance(nested, dict) else dict(x)
    payload.setdefault('op', 'check')
    payload.setdefault('case_id', case['id'])
    payload.setdefault('tenant', case['tenant'])
    payload.setdefault('generation', case['generation'])
    payload.setdefault('device_id', case['device_id'])
    payload.setdefault('check_id', first(x, 'check_id', 'verification_id',
                                         default=case['id'] + ':inline-check'))
    if first(payload, 'ok', 'reachable', 'connected', 'verified') is None:
        payload['ok'] = True
    return record_connection_check(db, payload, case)


def _op_restore(db, x):
    case = resolve_case(db, x)
    if case is None:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    now = _as_int(first(x, 'now', 'at'))
    if case['status'] == 'restored':
        stored = db.execute("SELECT detail FROM recovery_decisions WHERE case_id=? AND decision='restored' "
                            "ORDER BY id DESC LIMIT 1", (case['id'],)).fetchone()
        if stored and stored['detail']:
            result = json.loads(stored['detail'])
            result = dict(result)
            result['decision'] = 'reused'
            result['duplicate'] = True
            return result
    _maybe_inline_check(db, x, case)
    verdict = evaluate_case(db, case, now)
    blockers = list(verdict['blockers'])

    # repatriation relaxes the "affinity lives elsewhere" blocker when the
    # caller explicitly moves T's occupancy back to E.
    if 'tenant_relocated_elsewhere' in blockers and _truthy(first(x, 'repatriate', 'force')):
        blockers = [b for b in blockers if b != 'tenant_relocated_elsewhere']

    if blockers:
        return {'decision': 'blocked', 'reason': blockers[0], 'blockers': blockers,
                'restore_allowed': False, 'endpoint': case['endpoint']}

    endpoint = case['endpoint']
    ep = db.execute('SELECT * FROM endpoints WHERE id=?', (endpoint,)).fetchone()

    # attach every member confirmed by the latest connection verification
    attached = []
    if case['session_id']:
        check = latest_check(db, case)
        confirmed, confirm_all = set(), False
        if check is not None:
            if check['members']:
                confirmed = set(json.loads(check['members']))
            confirm_all = bool(json.loads(check['detail'] or '{}').get('confirm_all'))
        members = db.execute("SELECT id,state FROM session_members WHERE session_id=? ORDER BY id",
                             (case['session_id'],)).fetchall()
        for mid, state in members:
            if state == 'attached':
                attached.append(mid)
                continue
            if confirm_all or mid in confirmed:
                db.execute("UPDATE session_members SET state='attached', target_endpoint=? WHERE id=?",
                           (endpoint, mid))
                attached.append(mid)
        pending = db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='pending'",
                              (case['session_id'],)).fetchone()[0]
        if pending == 0:
            db.execute("UPDATE sessions SET remaining=0, state='recovered' WHERE id=?",
                       (case['session_id'],))

    # explicit repatriation of tenant affinity back to this endpoint
    repatriated = None
    if case['tenant'] and case['service'] and _truthy(first(x, 'repatriate')):
        aff = db.execute('SELECT * FROM affinity WHERE service=? AND tenant=?',
                         (case['service'], case['tenant'])).fetchone()
        if aff is not None and aff['endpoint'] != endpoint:
            units = aff['units']
            free = free_capacity(db, endpoint, exclude_tenant=(case['service'], case['tenant']))
            if free < units:
                return {'decision': 'blocked', 'reason': 'target_capacity', 'available': free}
            db.execute("""INSERT INTO affinity_repoints
                (repoint_key,case_id,service,tenant,from_endpoint,to_endpoint,units,at,reason)
                VALUES(?,?,?,?,?,?,?,?, 'repatriate')""",
                       (case['id'] + ':repatriate', case['id'], case['service'], case['tenant'],
                        aff['endpoint'], endpoint, units, now))
            db.execute('UPDATE affinity SET region=?, endpoint=? WHERE service=? AND tenant=?',
                       (ep['region'], endpoint, case['service'], case['tenant']))
            repatriated = aff['endpoint']

    db.execute("UPDATE endpoints SET state='eligible' WHERE id=?", (endpoint,))
    result = {'decision': 'restored', 'restored': True, 'state': 'eligible',
              'endpoint': endpoint, 'generation': case['generation'],
              'device_id': case['device_id'], 'region': ep['region'],
              'tenant': case['tenant'], 'tenant_endpoint': endpoint if case['tenant'] else None,
              'attached_members': attached, 'case': case['id'], 'at': now}
    if repatriated:
        result['repatriated_from'] = repatriated
    db.execute("""INSERT INTO recovery_decisions
        (case_id,endpoint,generation,device_id,decision,region,at,tenant,detail)
        VALUES(?,?,?,?, 'restored',?,?,?,?)""",
               (case['id'], endpoint, case['generation'], case['device_id'],
                ep['region'], now, case['tenant'], _dumps(result)))
    db.execute("UPDATE recovery_cases SET status='restored' WHERE id=?", (case['id'],))
    record(db, 'recommission', case['id'], 'restore', case['generation'], result)
    return result


def _op_return_members(db, x):
    case = resolve_case(db, x)
    session_id = first(x, 'session_id', 'session') or (case['session_id'] if case else x.get('id'))
    if not session_id:
        return {'decision': 'blocked', 'reason': 'unknown_session'}
    sess = db.execute('SELECT * FROM sessions WHERE id=?', (session_id,)).fetchone()
    if sess is None:
        return {'decision': 'blocked', 'reason': 'unknown_session'}

    return_id = first(x, 'return_id', 'move_id', 'idempotency_key',
                      default='return-%s' % session_id)
    prior = db.execute('SELECT * FROM member_returns WHERE id=?', (return_id,)).fetchone()
    if prior is not None:
        return {'decision': 'reused', 'reason': None, 'return_id': return_id,
                'returned_members': json.loads(prior['detail'] or '{}').get('members', []),
                'remaining_moved': db.execute(
                    "SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='moved'",
                    (session_id,)).fetchone()[0]}

    # returning capacity requires the same failover leadership as moving
    holder, gen = x.get('holder'), _as_int(x.get('generation'))
    lease = db.execute("SELECT * FROM failovers WHERE service=? AND state='active'",
                       (sess['service'],)).fetchone()
    if not lease or lease['holder'] != holder or lease['generation'] != gen:
        return {'decision': 'blocked', 'reason': 'missing_failover_lease'}

    amount = _as_int(first(x, 'amount'))
    from_ep = first(x, 'from_endpoint', 'target')
    sql = "SELECT id FROM session_members WHERE session_id=? AND state='moved'"
    params = [session_id]
    if from_ep:
        sql += ' AND target_endpoint=?'
        params.append(from_ep)
    sql += ' ORDER BY id'
    candidates = [r[0] for r in db.execute(sql, params)]
    selected = candidates if amount is None else candidates[:amount]
    if not selected:
        return {'decision': 'blocked', 'reason': 'no_moved_members'}

    db.executemany("UPDATE session_members SET state='returned' WHERE id=?",
                   [(mid,) for mid in selected])
    db.execute('INSERT INTO member_returns(id,session_id,endpoint,amount,at,detail) VALUES(?,?,?,?,?,?)',
               (return_id, session_id, sess['endpoint'], len(selected),
                _as_int(first(x, 'now', 'at')), _dumps({'members': selected})))
    still_moved = db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='moved'",
                             (session_id,)).fetchone()[0]
    if still_moved == 0:
        db.execute("UPDATE sessions SET state='returning' WHERE id=?", (session_id,))
    record(db, 'recommission', session_id, 'return_members', gen or 0,
           {'return_id': return_id, 'members': selected})
    return {'decision': 'returned', 'return_id': return_id,
            'returned_members': selected, 'remaining_moved': still_moved}


def _pick_alternate(db, case, now, amount, units):
    rows = db.execute("""SELECT * FROM endpoints
        WHERE service=? AND id!=? AND state='eligible' AND lease_until>=?
        ORDER BY region, id""", (case['service'], case['endpoint'], now)).fetchall()
    preferred = case['region']
    ordered = sorted(rows, key=lambda r: (0 if r['region'] == preferred else 1, r['id']))
    for ep in ordered:
        if not endpoint_admittable(db, ep, now):
            continue
        if amount and free_capacity(db, ep['id']) < amount:
            continue
        if units and case['tenant']:
            if free_capacity(db, ep['id'], (case['service'], case['tenant'])) < units:
                continue
        return ep
    return None


def _op_failover(db, x):
    case = resolve_case(db, x)
    if case is None:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    now = _as_int(first(x, 'now', 'at'))
    if case['status'] == 'failed_over' and case['detail']:
        return json.loads(case['detail'])

    if active_restore(db, case['endpoint'], now) is not None:
        return {'decision': 'blocked', 'reason': 'already_restored'}
    if case['deadline'] is not None and now is not None and now < case['deadline'] \
            and not _truthy(first(x, 'force', 'before_window')):
        return {'decision': 'blocked', 'reason': 'recovery_window_open',
                'deadline': case['deadline'], 'now': now}

    session_id = first(x, 'session_id', 'session') or case['session_id']
    sess = db.execute('SELECT * FROM sessions WHERE id=?', (session_id,)).fetchone() if session_id else None
    if sess is None:
        return {'decision': 'blocked', 'reason': 'unknown_failover_session'}

    holder, gen = x.get('holder'), _as_int(x.get('generation'))
    lease = db.execute("SELECT * FROM failovers WHERE service=? AND state='active'",
                       (case['service'],)).fetchone()
    if not lease or lease['holder'] != holder or lease['generation'] != gen:
        return {'decision': 'blocked', 'reason': 'missing_failover_lease'}

    pending = db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='pending'",
                         (session_id,)).fetchone()[0]
    amount = _as_int(first(x, 'amount')) or pending
    if amount <= 0:
        # nothing pending: either fully moved already or still attached
        moved = db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='moved'",
                           (session_id,)).fetchone()[0]
        if moved == 0:
            return {'decision': 'blocked', 'reason': 'no_pending_members'}
        amount = 0

    units = _as_int(first(x, 'units', 'capacity_units'))
    target_id = first(x, 'target', 'target_endpoint', 'to')
    target = db.execute('SELECT * FROM endpoints WHERE id=?', (target_id,)).fetchone() if target_id else None
    if target is None and amount:
        target = _pick_alternate(db, case, now, amount, units)
    if target is None:
        return {'decision': 'blocked', 'reason': 'no_alternate_capacity'}
    if target['id'] == case['endpoint']:
        return {'decision': 'blocked', 'reason': 'invalid_target'}
    if target['service'] != case['service'] or target['state'] != 'eligible' \
            or target['lease_until'] < (now or 0) or not endpoint_admittable(db, target, now):
        return {'decision': 'blocked', 'reason': 'invalid_target'}

    move_id = first(x, 'move_id', default=case['id'] + ':move')
    moved_members = []
    move_result = None
    if amount:
        from . import drain  # lazy: reuse the exact drain move state machine
        move_payload = {'op': 'move', 'id': session_id, 'move_id': move_id,
                        'target': target['id'], 'holder': holder,
                        'generation': gen, 'now': now, 'amount': amount}
        move_result = drain.perform_move(db, move_payload)
        if move_result.get('decision') == 'blocked':
            return move_result
        moved_members = move_result.get('moved_members', [])

    repoint_result = None
    if case['tenant']:
        repoint_result = repoint_affinity(db, x, case, target['id'], now)
        if repoint_result.get('decision') == 'blocked':
            return repoint_result

    db.execute("UPDATE endpoints SET state='quarantined' WHERE id=?", (case['endpoint'],))
    remaining = db.execute("SELECT COUNT(*) FROM session_members WHERE session_id=? AND state='pending'",
                           (session_id,)).fetchone()[0]
    result = {'decision': 'failed_over', 'failed_over': True,
              'endpoint': case['endpoint'], 'quarantined_endpoint': case['endpoint'],
              'target': target['id'], 'tenant_endpoint': target['id'] if case['tenant'] else None,
              'region': target['region'], 'moved_members': moved_members,
              'move_result': move_result.get('decision') if move_result else None,
              'repoint': repoint_result.get('decision') if repoint_result else None,
              'remaining': remaining, 'case': case['id'], 'at': now}
    db.execute("""INSERT INTO recovery_decisions
        (case_id,endpoint,generation,device_id,decision,region,at,tenant,detail)
        VALUES(?,?,?,?, 'failed_over',?,?,?,?)""",
               (case['id'], case['endpoint'], case['generation'], case['device_id'],
                target['region'], now, case['tenant'], _dumps(result)))
    db.execute("UPDATE recovery_cases SET status='failed_over', detail=? WHERE id=?",
               (_dumps(result), case['id']))
    record(db, 'recommission', case['id'], 'failover', case['generation'], result)
    return result


def _op_repoint(db, x):
    case = resolve_case(db, x)
    if case is None:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    target_id = first(x, 'target', 'target_endpoint', 'to')
    target = db.execute('SELECT * FROM endpoints WHERE id=?', (target_id,)).fetchone()
    if target is None:
        return {'decision': 'blocked', 'reason': 'unknown_target'}
    now = _as_int(first(x, 'now', 'at'))
    return repoint_affinity(db, x, case, target_id, now)


def _op_decide(db, x):
    """Unified safe verdict: restore when proven, otherwise fail over only
    when the window is exhausted and takeover credentials are present."""
    case = resolve_case(db, x)
    if case is None:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    now = _as_int(first(x, 'now', 'at'))
    _maybe_inline_check(db, x, case)
    verdict = evaluate_case(db, case, now)
    if verdict['ready']:
        return _op_restore(db, x)
    can_failover = _truthy(first(x, 'failover', 'allow_failover', 'takeover')) or (
        case['deadline'] is not None and now is not None and now >= case['deadline'])
    if can_failover and first(x, 'holder') is not None:
        return _op_failover(db, x)
    return {'decision': 'blocked', 'reason': verdict['blockers'][0] if verdict['blockers'] else 'not_ready',
            'blockers': verdict['blockers'], 'evaluation': {
                k: v for k, v in verdict.items() if k in
                ('qualifying_successes', 'connection_verified', 'moved_members',
                 'pending_members', 'failover_allowed', 'restore_allowed')},
            'endpoint': case['endpoint']}


HANDLERS = {
    'open': _op_open,
    'identity': _op_identity,
    'cert': _op_cert,
    'revoke': _op_revoke,
    'probe': _op_probe,
    'check': _op_check,
    'evaluate': _op_evaluate,
    'restore': _op_restore,
    'decide': _op_decide,
    'return_members': _op_return_members,
    'failover': _op_failover,
    'repoint': _op_repoint,
}


# ---------------------------------------------------------------------------
# Convenience functional API.  Each is equivalent to
# ``run(db, dict(payload, op=<name>))`` and keeps the same audit/replay path.
# ---------------------------------------------------------------------------

def _invoke(op, db, payload):
    p = dict(payload or {})
    p['op'] = op
    return run(db, p)


def open_case(db, payload):
    return _invoke('open', db, payload)


def bind_device(db, payload):
    return _invoke('identity', db, payload)


def issue_cert(db, payload):
    return _invoke('cert', db, payload)


def revoke_cert(db, payload):
    return _invoke('revoke', db, payload)


def submit_probe(db, payload):
    return _invoke('probe', db, payload)


def verify_connection(db, payload):
    return _invoke('check', db, payload)


def evaluate(db, payload):
    return _invoke('evaluate', db, payload)


def restore(db, payload):
    return _invoke('restore', db, payload)


def decide(db, payload):
    return _invoke('decide', db, payload)


def failover(db, payload):
    return _invoke('failover', db, payload)


def return_members(db, payload):
    return _invoke('return_members', db, payload)


def repoint(db, payload):
    return _invoke('repoint', db, payload)


def is_restored(db, endpoint, now=None):
    """Boolean form of the shared valid-recommission-decision predicate."""
    return active_restore(db, endpoint, now) is not None
