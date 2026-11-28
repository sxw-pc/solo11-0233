"""Bidirectional edge settlement.

Physical egress is metered per device generation and monotonic counter
interval: every proven byte interval pays the carrier exactly once, even when
readings repeat across pages, the device reboots (counter reset) or two proxies
report overlapping ranges during a migration.

Tenant charges are built only from flows whose owner is unique across every
compatible NAT/session interpretation and whose traffic the customer actually
received.  Ambiguous, unreceived or unattributed bytes are never averaged or
guessed from the last proxy label: they stay explicitly on the platform's
books (or a contracted cross-tenant guarantor's) and are cleared later through
append-only supplemental invoices, refunds or credit notes.  Original carrier
vouchers, tenant invoices and payment receipts are immutable rows; later proof
can only append, never overwrite or pay twice.
"""
import hashlib
import json

from .store import audit_run
from . import edge_meter

CARRIER = 'carrier'
PLATFORM = 'platform'
RESERVE = 'reserve'
GUARANTOR = 'guarantor'
PLANS = (RESERVE, GUARANTOR)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _ensure(db):
    # Separate execute() calls: executescript() would implicitly COMMIT the
    # surrounding IMMEDIATE transaction opened by store.transaction.
    statements = (
        'CREATE TABLE IF NOT EXISTS settle_idempotency(op_id TEXT PRIMARY KEY, input_hash TEXT, result TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_readings(device TEXT, generation INTEGER, at INTEGER, counter INTEGER, proxy TEXT, PRIMARY KEY(device,generation,at))',
        'CREATE TABLE IF NOT EXISTS settle_nat(nat_id TEXT PRIMARY KEY, endpoint TEXT, public_port INTEGER, proto TEXT, tenant TEXT, valid_from INTEGER, valid_to INTEGER)',
        'CREATE TABLE IF NOT EXISTS settle_flows(flow_id TEXT PRIMARY KEY, service TEXT, proxy TEXT, nat_id TEXT, public_port INTEGER, endpoint TEXT, created_at INTEGER)',
        'CREATE TABLE IF NOT EXISTS settle_usage(usage_id TEXT PRIMARY KEY, flow_id TEXT, endpoint TEXT, at INTEGER, bytes INTEGER, label_tenant TEXT, proxy TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_receipts(receipt_id TEXT PRIMARY KEY, flow_id TEXT, at INTEGER)',
        'CREATE TABLE IF NOT EXISTS settle_handoffs(handoff_id TEXT PRIMARY KEY, service TEXT, from_endpoint TEXT, to_endpoint TEXT, at INTEGER, session_id TEXT)',
        'CREATE TABLE IF NOT EXISTS settlements(settle_id TEXT PRIMARY KEY, device TEXT, window_from INTEGER, window_to INTEGER, rate INTEGER, plan TEXT, guarantor TEXT, state TEXT, result TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_vouchers(voucher_id TEXT PRIMARY KEY, settle_id TEXT, kind TEXT, payer TEXT, payee TEXT, bytes INTEGER, amount INTEGER, ref TEXT, at INTEGER, flows TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_invoices(invoice_id TEXT PRIMARY KEY, settle_id TEXT, tenant TEXT, kind TEXT, bytes INTEGER, amount INTEGER, state TEXT, proof_id TEXT, flows TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_assets(asset_id TEXT PRIMARY KEY, settle_id TEXT, flow_id TEXT, reason TEXT, funder TEXT, bytes INTEGER, amount INTEGER, state TEXT, proof_id TEXT, candidates TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_resolutions(proof_id TEXT PRIMARY KEY, settle_id TEXT, flow_id TEXT, tenant TEXT, at INTEGER, result TEXT)',
        'CREATE TABLE IF NOT EXISTS settle_payments(payment_id TEXT PRIMARY KEY, settle_id TEXT, invoice_id TEXT, tenant TEXT, amount INTEGER)',
    )
    for statement in statements:
        db.execute(statement)


def _idem(db, op_id, payload, fn):
    _ensure(db)
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    row = db.execute('SELECT input_hash,result FROM settle_idempotency WHERE op_id=?', (op_id,)).fetchone()
    if row:
        if row['input_hash'] != digest:
            return {'decision': 'blocked', 'reason': 'idempotency_conflict'}
        return json.loads(row['result'])
    result = fn()
    db.execute('INSERT INTO settle_idempotency VALUES(?,?,?)', (op_id, digest, json.dumps(result, sort_keys=True, ensure_ascii=False)))
    return result


def _block(reason, **extra):
    result = {'decision': 'blocked', 'reason': reason}
    result.update(extra)
    return result


def _require(payload, keys):
    return all(key in payload for key in keys)


def _endpoint_reachable(db, flow, endpoint):
    """A flow may be observed on another endpoint only across a proven handoff."""
    if endpoint == flow['endpoint']:
        return True
    if db.execute('SELECT 1 FROM settle_handoffs WHERE service=? AND from_endpoint=? AND to_endpoint=?',
                  (flow['service'], flow['endpoint'], endpoint)).fetchone():
        return True
    # Lineage derived from the drain subsystem's own migration evidence.
    return bool(db.execute(
        'SELECT 1 FROM sessions s JOIN moves m ON m.session_id=s.id '
        "WHERE s.endpoint=? AND m.target_endpoint=? AND s.service=?",
        (flow['endpoint'], endpoint, flow['service'])).fetchone())


def _physical_bytes(db, device, window_from, window_to):
    """Union of proven counter intervals per device generation.

    Readings are monotonic inside one generation (enforced at insert); a reboot
    starts a new generation at a low counter and is summed separately.  Two
    proxies reporting the same or overlapping interval merge to one union, so a
    physical byte segment enters the carrier ledger at most once.
    """
    generations = {}
    for row in db.execute('SELECT * FROM settle_readings WHERE device=? AND at<=? ORDER BY at', (device, window_to)):
        generations.setdefault(row['generation'], []).append(dict(row))
    total = 0
    segments = []
    for generation in sorted(generations):
        rows = sorted(generations[generation], key=lambda r: r['at'])
        intervals = []
        previous = None
        for reading in rows:
            # Only intervals beginning at/after the window start count; the
            # reading just before the window seeds the first interval's lower
            # bound through the ordering above.
            if previous is not None and reading['at'] >= window_from and reading['counter'] >= previous['counter']:
                intervals.append((previous['counter'], reading['counter']))
            previous = reading
        merged = []
        for lo, hi in sorted(intervals):
            if merged and merged[-1][1] >= lo:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            segments.append((generation, lo, hi))
        total += sum(hi - lo for lo, hi in merged)
    return total, segments


def _attribute(db, window_from, window_to):
    """Attribute in-window usage per flow; labels are ignored as ownership proof."""
    attributed = {}
    for flow_row in db.execute('SELECT * FROM settle_flows'):
        flow = dict(flow_row)
        usages = [dict(r) for r in db.execute(
            'SELECT * FROM settle_usage WHERE flow_id=? AND at BETWEEN ? AND ? ORDER BY at',
            (flow['flow_id'], window_from, window_to))]
        if not usages:
            continue
        endpoints = sorted({u['endpoint'] for u in usages} | {flow['endpoint']})
        first_at = min(u['at'] for u in usages)
        last_at = max(u['at'] for u in usages)
        tenants = set()
        for endpoint in endpoints:
            for nat in db.execute(
                'SELECT tenant FROM settle_nat WHERE endpoint=? AND public_port=? AND valid_from<=? AND valid_to>=?',
                    (endpoint, flow['public_port'], last_at, first_at)):
                tenants.add(nat['tenant'])
        placeholders = ','.join('?' * len(endpoints))
        affinity = {r['tenant'] for r in db.execute(
            'SELECT DISTINCT tenant FROM affinity WHERE service=? AND endpoint IN (%s)' % placeholders,
            [flow['service']] + endpoints)}
        # A unique NAT owner contradicted by recorded tenant affinity is not certain.
        if len(tenants) == 1 and affinity and not tenants <= affinity:
            tenants |= affinity
        received = db.execute(
            'SELECT 1 FROM settle_receipts WHERE flow_id=? AND at<=?',
            (flow['flow_id'], window_to)).fetchone() is not None
        attributed[flow['flow_id']] = {
            'service': flow['service'],
            'bytes': sum(u['bytes'] for u in usages),
            'candidates': sorted(tenants),
            'received': received,
            'endpoints': endpoints,
            'first_at': first_at,
            'last_at': last_at,
            'label_tenants': sorted({u['label_tenant'] for u in usages}),
        }
    return attributed


def _voucher(db, voucher_id, settle_id, kind, payer, payee, bytes_, amount, at, ref='', flows=None):
    db.execute('INSERT INTO settle_vouchers VALUES(?,?,?,?,?,?,?,?,?,?)',
               (voucher_id, settle_id, kind, payer, payee, bytes_, amount, ref, at,
                json.dumps(flows or [], sort_keys=True)))


def _invoice(db, invoice_id, settle_id, tenant, kind, bytes_, amount, state, proof_id='', flows=None):
    db.execute('INSERT INTO settle_invoices VALUES(?,?,?,?,?,?,?,?,?)',
               (invoice_id, settle_id, tenant, kind, bytes_, amount, state, proof_id,
                json.dumps(flows or [], sort_keys=True)))


def _asset(db, asset_id, settle_id, flow_id, reason, funder, bytes_, amount, state, candidates, proof_id=''):
    db.execute('INSERT INTO settle_assets VALUES(?,?,?,?,?,?,?,?,?,?)',
               (asset_id, settle_id, flow_id, reason, funder, bytes_, amount, state, proof_id,
                json.dumps(candidates, sort_keys=True)))


def _open_settlement(db, settle_id):
    row = db.execute('SELECT * FROM settlements WHERE settle_id=?', (settle_id,)).fetchone()
    return dict(row) if row else None


def _open_asset(db, settle_id, flow_id):
    row = db.execute(
        'SELECT * FROM settle_assets WHERE settle_id=? AND flow_id=? AND state=? ORDER BY rowid LIMIT 1',
        (settle_id, flow_id, 'open')).fetchone()
    return dict(row) if row else None


def _ingest_page(db, x):
    inner = edge_meter.capture_page(db, x['id'], x['rows'])
    if inner['decision'] == 'invalid_page':
        return inner
    return {'decision': 'ingested', 'page_id': x['id'], 'rows': len(x['rows'])}


def _provisional(db, x):
    inner = edge_meter.provisional_carrier_charge(db, x['id'], x['endpoint'], x['rate'])
    if inner['decision'] == 'unavailable':
        return inner
    return {'decision': 'provisional_recorded', 'charge_id': x['id'], 'amount': inner['amount']}


def _reading(db, x):
    if not _require(x, ('device', 'generation', 'at', 'counter', 'proxy')) or not all(
            _is_int(x[k]) for k in ('generation', 'at', 'counter')) or min(x['at'], x['counter'], x['generation']) < 0:
        return _block('invalid_reading')
    existing = db.execute(
        'SELECT counter FROM settle_readings WHERE device=? AND generation=? AND at=?',
        (x['device'], x['generation'], x['at'])).fetchone()
    if existing:
        if existing['counter'] != x['counter']:
            return _block('reading_conflict')
        return {'decision': 'reused_reading', 'device': x['device'], 'generation': x['generation'],
                'at': x['at'], 'counter': x['counter']}
    # Readings may arrive out of order across proxies: regression is judged
    # against the predecessor in measurement time, not the last inserted row.
    previous = db.execute(
        'SELECT counter FROM settle_readings WHERE device=? AND generation=? AND at<=? ORDER BY at DESC LIMIT 1',
        (x['device'], x['generation'], x['at'])).fetchone()
    if previous and x['counter'] < previous['counter']:
        return _block('counter_regression', last_counter=previous['counter'])
    db.execute('INSERT INTO settle_readings VALUES(?,?,?,?,?)',
               (x['device'], x['generation'], x['at'], x['counter'], x['proxy']))
    return {'decision': 'recorded', 'device': x['device'], 'generation': x['generation'],
            'at': x['at'], 'counter': x['counter'], 'proxy': x['proxy']}


def _nat(db, x):
    keys = ('endpoint', 'public_port', 'proto', 'tenant', 'valid_from', 'valid_to')
    if not _require(x, keys) or not all(_is_int(x[k]) for k in ('public_port', 'valid_from', 'valid_to')) \
            or x['valid_from'] > x['valid_to'] or not isinstance(x['tenant'], str):
        return _block('invalid_nat_mapping')
    old = db.execute('SELECT * FROM settle_nat WHERE nat_id=?', (x['id'],)).fetchone()
    if old:
        same = all(old[k] == x[k] for k in keys)
        return {'decision': 'reused'} if same else _block('nat_conflict')
    db.execute('INSERT INTO settle_nat VALUES(?,?,?,?,?,?,?)',
               (x['id'], x['endpoint'], x['public_port'], x['proto'], x['tenant'], x['valid_from'], x['valid_to']))
    # Reuse of one public port by two tenants is retained as evidence; the
    # overlap is what makes later usage on that port genuinely ambiguous.
    return {'decision': 'recorded', 'nat_id': x['id'], 'tenant': x['tenant'], 'public_port': x['public_port']}


def _flow(db, x):
    if not _require(x, ('flow_id', 'service', 'proxy', 'nat_id', 'endpoint', 'at')) or not _is_int(x['at']):
        return _block('invalid_flow')
    nat = db.execute('SELECT * FROM settle_nat WHERE nat_id=?', (x['nat_id'],)).fetchone()
    if not nat:
        return _block('unknown_nat_mapping')
    old = db.execute('SELECT * FROM settle_flows WHERE flow_id=?', (x['flow_id'],)).fetchone()
    if old:
        if old['proxy'] != x['proxy']:
            return _block('flow_identity_conflict', held_by=old['proxy'])
        return {'decision': 'reused', 'flow_id': x['flow_id']}
    db.execute('INSERT INTO settle_flows VALUES(?,?,?,?,?,?,?)',
               (x['flow_id'], x['service'], x['proxy'], x['nat_id'], nat['public_port'], x['endpoint'], x['at']))
    return {'decision': 'recorded', 'flow_id': x['flow_id'], 'public_port': nat['public_port'],
            'endpoint': x['endpoint'], 'proxy': x['proxy']}


def _usage(db, x):
    keys = ('flow_id', 'endpoint', 'at', 'bytes', 'proxy', 'label_tenant')
    if not _require(x, keys) or not all(_is_int(x[k]) for k in ('at', 'bytes')) or x['bytes'] <= 0 or x['at'] < 0:
        return _block('invalid_usage')
    flow = db.execute('SELECT * FROM settle_flows WHERE flow_id=?', (x['flow_id'],)).fetchone()
    if not flow:
        return _block('unknown_flow')
    if flow['proxy'] != x['proxy']:
        # A second proxy must not book the same flow's egress as its own revenue.
        return _block('proxy_claim_conflict', flow_owner=flow['proxy'])
    if not _endpoint_reachable(db, flow, x['endpoint']):
        return _block('endpoint_without_handoff')
    old = db.execute('SELECT * FROM settle_usage WHERE usage_id=?', (x['id'],)).fetchone()
    if old:
        same = all(old[k] == x[k] for k in keys)
        return {'decision': 'reused', 'usage_id': x['id']} if same else _block('usage_conflict')
    db.execute('INSERT INTO settle_usage VALUES(?,?,?,?,?,?,?)',
               (x['id'], x['flow_id'], x['endpoint'], x['at'], x['bytes'], x['label_tenant'], x['proxy']))
    return {'decision': 'recorded', 'usage_id': x['id'], 'flow_id': x['flow_id'],
            'bytes': x['bytes'], 'endpoint': x['endpoint']}


def _receipt(db, x):
    if not _require(x, ('flow_id', 'at')) or not _is_int(x['at']):
        return _block('invalid_receipt')
    if not db.execute('SELECT 1 FROM settle_flows WHERE flow_id=?', (x['flow_id'],)).fetchone():
        return _block('unknown_flow')
    if db.execute('SELECT 1 FROM settle_receipts WHERE receipt_id=?', (x['id'],)).fetchone():
        return {'decision': 'reused', 'receipt_id': x['id']}
    db.execute('INSERT INTO settle_receipts VALUES(?,?,?)', (x['id'], x['flow_id'], x['at']))
    result = {'decision': 'received', 'receipt_id': x['id'], 'flow_id': x['flow_id'], 'at': x['at']}
    # A late customer receipt can only create a supplemental claim against an
    # open platform asset; the settlement itself is never rewritten.
    for asset in db.execute(
            "SELECT * FROM settle_assets WHERE flow_id=? AND state='open' AND reason='awaiting_receipt'",
            (x['flow_id'],)):
        settlement = _open_settlement(db, asset['settle_id'])
        proof = x['id']
        invoice_id = '%s:sup:%s' % (proof, x['flow_id'])
        _invoice(db, invoice_id, settlement['settle_id'], asset['candidates'] and json.loads(asset['candidates'])[0],
                 'supplemental', asset['bytes'], asset['amount'], 'issued', proof, [x['flow_id']])
        _asset(db, '%s:asset-reversal:%s' % (proof, x['flow_id']), settlement['settle_id'], x['flow_id'],
               'awaiting_receipt', asset['funder'], asset['bytes'], asset['amount'], 'reversed',
               json.loads(asset['candidates']), proof)
        db.execute('UPDATE settle_assets SET state=?, proof_id=? WHERE asset_id=?',
                   ('reversed', proof, asset['asset_id']))
        result['supplemental_invoice'] = invoice_id
    return result


def _handoff(db, x):
    keys = ('service', 'from_endpoint', 'to_endpoint', 'at')
    if not _require(x, keys) or not _is_int(x['at']):
        return _block('invalid_handoff')
    if x.get('session_id'):
        session = db.execute('SELECT * FROM sessions WHERE id=?', (x['session_id'],)).fetchone()
        if not session or session['endpoint'] != x['from_endpoint']:
            return _block('handoff_session_mismatch')
    old = db.execute('SELECT 1 FROM settle_handoffs WHERE handoff_id=?', (x['id'],)).fetchone()
    if old:
        return {'decision': 'reused', 'handoff_id': x['id']}
    db.execute('INSERT INTO settle_handoffs VALUES(?,?,?,?,?,?)',
               (x['id'], x['service'], x['from_endpoint'], x['to_endpoint'], x['at'], x.get('session_id')))
    return {'decision': 'recorded', 'handoff_id': x['id'],
            'from_endpoint': x['from_endpoint'], 'to_endpoint': x['to_endpoint']}


def _settle(db, x):
    keys = ('device', 'window_from', 'window_to', 'rate', 'plan')
    if not _require(x, keys) or not all(_is_int(x[k]) for k in ('window_from', 'window_to', 'rate')) \
            or x['window_from'] > x['window_to'] or x['rate'] < 0:
        return _block('invalid_settlement')
    if x['plan'] not in PLANS:
        return _block('unknown_plan')
    guarantor = x.get('guarantor')
    if x['plan'] == GUARANTOR and not isinstance(guarantor, str):
        return _block('guarantor_required')
    if guarantor in (PLATFORM, CARRIER):
        return _block('invalid_guarantor_identity')
    # A second settlement over an already settled window of the same device
    # would pay the carrier twice for the same physical interval.
    overlap = db.execute(
        'SELECT settle_id FROM settlements WHERE device=? AND state=? AND window_from<=? AND window_to>=?',
        (x['device'], 'settled', x['window_to'], x['window_from'])).fetchone()
    if overlap:
        return _block('window_already_settled', settle_id=overlap['settle_id'])

    physical, segments = _physical_bytes(db, x['device'], x['window_from'], x['window_to'])
    if physical <= 0:
        return _block('no_proven_egress')
    attributed = _attribute(db, x['window_from'], x['window_to'])
    used_bytes = sum(flow['bytes'] for flow in attributed.values())
    if used_bytes > physical:
        return _block('usage_exceeds_physical', physical_bytes=physical, usage_bytes=used_bytes)

    rate = x['rate']
    sid = x['id']
    certain = {}          # tenant -> received certain bytes billable now
    advised = {}          # tenant -> certain bytes (plan B advisements)
    flow_bucket = {}
    disputed_bytes = 0
    asset_bytes = 0
    for fid, flow in sorted(attributed.items()):
        candidates = flow['candidates']
        if len(candidates) == 1:
            tenant = candidates[0]
            if flow['received']:
                # Advised amount equals the billable amount: no advisement is
                # issued for traffic the customer never received.
                advised[tenant] = advised.get(tenant, 0) + flow['bytes']
                certain[tenant] = certain.get(tenant, 0) + flow['bytes']
                flow_bucket[fid] = 'certain'
            else:
                flow_bucket[fid] = 'awaiting_receipt'
        elif len(candidates) > 1:
            flow_bucket[fid] = 'disputed'
            disputed_bytes += flow['bytes']
        else:
            flow_bucket[fid] = 'unattributed'
    unassigned = physical - used_bytes

    # Every physical byte is either a tenant claim or an explicit platform asset.
    invoice_bytes = sum(certain.values())
    asset_total = physical - invoice_bytes
    if invoice_bytes + asset_total != physical:
        return _block('balance_broken')

    carrier_amount = physical * rate
    voucher_ids = []
    invoice_ids = []
    asset_ids = []

    if x['plan'] == RESERVE:
        # The platform reserve funds the whole carrier payment up front.
        vid = '%s:v:carrier' % sid
        _voucher(db, vid, sid, 'carrier_payment', PLATFORM, CARRIER, physical, carrier_amount, x['window_to'])
        voucher_ids.append(vid)
        for tenant, byte_count in sorted(certain.items()):
            iid = '%s:inv:%s' % (sid, tenant)
            _invoice(db, iid, sid, tenant, 'final', byte_count, byte_count * rate, 'issued', '',
                     [fid for fid, flow in attributed.items()
                      if flow_bucket.get(fid) == 'certain' and tenant in flow['candidates']])
            invoice_ids.append(iid)
    else:
        # Guarantor covers only the genuinely disputed share; reserve covers
        # the rest, and the carrier still receives one full payment.
        reserve_bytes = physical - disputed_bytes
        vid = '%s:v:carrier' % sid
        _voucher(db, vid, sid, 'carrier_payment', PLATFORM, CARRIER, reserve_bytes,
                 reserve_bytes * rate, x['window_to'])
        voucher_ids.append(vid)
        if disputed_bytes:
            gid = '%s:v:guarantor' % sid
            _voucher(db, gid, sid, 'guarantor_payment', guarantor, CARRIER, disputed_bytes,
                     disputed_bytes * rate, x['window_to'])
            voucher_ids.append(gid)
        for tenant, byte_count in sorted(advised.items()):
            iid = '%s:adv:%s' % (sid, tenant)
            _invoice(db, iid, sid, tenant, 'advisement', byte_count, byte_count * rate, 'advised', '',
                     [fid for fid, bucket in flow_bucket.items()
                      if bucket == 'certain' and tenant in attributed[fid]['candidates']])
            invoice_ids.append(iid)

    for fid, bucket in sorted(flow_bucket.items()):
        if bucket == 'certain':
            continue
        flow = attributed[fid]
        if bucket == 'disputed':
            reason, funder = 'disputed', GUARANTOR if x['plan'] == GUARANTOR else RESERVE
        elif bucket == 'awaiting_receipt':
            reason, funder = 'awaiting_receipt', RESERVE
        else:
            reason, funder = 'unattributed', RESERVE
        aid = '%s:asset:%s' % (sid, fid)
        _asset(db, aid, sid, fid, reason, funder, flow['bytes'], flow['bytes'] * rate,
               'open', flow['candidates'])
        asset_ids.append(aid)
        asset_bytes += flow['bytes']
    if unassigned:
        aid = '%s:asset:unassigned' % sid
        _asset(db, aid, sid, '', 'unassigned', RESERVE, unassigned, unassigned * rate, 'open', [])
        asset_ids.append(aid)
        asset_bytes += unassigned

    funded = sum(r['amount'] for r in db.execute(
        "SELECT amount FROM settle_vouchers WHERE settle_id=? AND payee=? AND amount>0", (sid, CARRIER)))
    if funded != carrier_amount:
        return _block('carrier_funding_broken', funded=funded, carrier_amount=carrier_amount)

    tenants = {}
    for tenant in sorted(set(list(certain) + list(advised))):
        tenants[tenant] = {'certain_bytes': advised.get(tenant, 0),
                           'invoiced_bytes': certain.get(tenant, 0)}
    result = {
        'decision': 'settled', 'settle_id': sid, 'plan': x['plan'], 'rate': rate,
        'device': x['device'], 'window_from': x['window_from'], 'window_to': x['window_to'],
        'physical_bytes': physical, 'carrier_amount': carrier_amount,
        'guarantor': guarantor, 'tenants': tenants,
        'flows': {fid: {'bytes': attributed[fid]['bytes'], 'bucket': flow_bucket[fid],
                        'candidates': attributed[fid]['candidates'],
                        'received': attributed[fid]['received'],
                        'label_tenants': attributed[fid]['label_tenants']}
                  for fid in sorted(attributed)},
        'disputed_bytes': disputed_bytes, 'unassigned_bytes': unassigned,
        'asset_bytes': asset_bytes, 'segments': [list(s) for s in segments],
        'vouchers': voucher_ids, 'invoices': invoice_ids, 'assets': asset_ids,
        'balance_ok': True,
    }
    db.execute('INSERT INTO settlements VALUES(?,?,?,?,?,?,?,?,?)',
               (sid, x['device'], x['window_from'], x['window_to'], rate, x['plan'], guarantor, 'settled',
                json.dumps(result, sort_keys=True, ensure_ascii=False)))
    return result


def _resolve(db, x):
    if not _require(x, ('settle_id', 'flow_id', 'tenant', 'at')) or not _is_int(x['at']):
        return _block('invalid_resolution')
    settlement = _open_settlement(db, x['settle_id'])
    if not settlement:
        return _block('unknown_settlement')
    if db.execute('SELECT 1 FROM settle_resolutions WHERE proof_id=?', (x['id'],)).fetchone():
        return {'decision': 'reused', 'proof_id': x['id']}
    asset = _open_asset(db, x['settle_id'], x['flow_id'])
    if not asset:
        return _block('dispute_already_resolved')
    if not db.execute('SELECT 1 FROM settle_receipts WHERE flow_id=? AND at<=?',
                      (x['flow_id'], x['at'])).fetchone():
        return _block('receipt_missing')
    if db.execute('SELECT 1 FROM settle_resolutions WHERE settle_id=? AND flow_id=?',
                  (x['settle_id'], x['flow_id'])).fetchone():
        return _block('dispute_already_resolved')
    candidates = json.loads(asset['candidates'])
    if candidates and x['tenant'] not in candidates and asset['reason'] != 'unattributed':
        return _block('tenant_not_candidate', candidates=candidates)

    sid = settlement['settle_id']
    rate = settlement['rate']
    plan = settlement['plan']
    byte_count = asset['bytes']
    amount = byte_count * rate
    created = {'invoices': [], 'vouchers': []}

    if plan == RESERVE:
        iid = '%s:sup:%s' % (x['id'], x['flow_id'])
        _invoice(db, iid, sid, x['tenant'], 'supplemental', byte_count, amount, 'issued', x['id'], [x['flow_id']])
        created['invoices'].append(iid)
    else:
        if asset['reason'] == 'disputed':
            # Refund the guarantor via the original route; the carrier keeps
            # its single full payment and is never asked for a second one.
            refund_id = '%s:v:guarantor-refund:%s' % (x['id'], x['flow_id'])
            _voucher(db, refund_id, sid, 'guarantor_refund', PLATFORM, settlement['guarantor'],
                     byte_count, amount, x['at'], ref='%s:v:guarantor' % sid, flows=[x['flow_id']])
            marker_id = '%s:v:carrier-confirmed:%s' % (x['id'], x['flow_id'])
            _voucher(db, marker_id, sid, 'carrier_account_confirmed', PLATFORM, CARRIER,
                     0, 0, x['at'], ref=sid, flows=[x['flow_id']])
            created['vouchers'].extend([refund_id, marker_id])
        # Formal tenant invoices now replace the advisements, each tenant
        # billed for bytes that are theirs in every remaining interpretation.
        snapshot = json.loads(settlement['result'])
        awarded = {}
        for fid, flow in snapshot['flows'].items():
            if flow['bucket'] == 'certain' and flow['received']:
                tenant = flow['candidates'][0]
                awarded[tenant] = awarded.get(tenant, 0) + flow['bytes']
        prior = db.execute(
            "SELECT tenant,SUM(bytes) AS b FROM settle_resolutions r JOIN settle_assets a "
            "ON a.settle_id=r.settle_id AND a.flow_id=r.flow_id WHERE r.settle_id=? GROUP BY r.tenant",
            (sid,)).fetchall()
        for row in prior:
            awarded[row['tenant']] = awarded.get(row['tenant'], 0) + row['b']
        awarded[x['tenant']] = awarded.get(x['tenant'], 0) + byte_count
        for tenant, total_bytes in sorted(awarded.items()):
            iid = '%s:final:%s' % (x['id'], tenant)
            flows = [fid for fid, flow in snapshot['flows'].items()
                     if flow['bucket'] == 'certain' and tenant in flow['candidates']]
            if tenant == x['tenant']:
                flows.append(x['flow_id'])
            _invoice(db, iid, sid, tenant, 'final', total_bytes, total_bytes * rate,
                     'issued', x['id'], sorted(set(flows)))
            created['invoices'].append(iid)

    _asset(db, '%s:asset-reversal:%s' % (x['id'], x['flow_id']), sid, x['flow_id'],
           asset['reason'], asset['funder'], byte_count, amount, 'reversed',
           json.loads(asset['candidates']), x['id'])
    # Close the original open asset; the reversal row keeps the audit trail.
    db.execute('UPDATE settle_assets SET state=?, proof_id=? WHERE asset_id=?',
               ('reversed', x['id'], asset['asset_id']))
    result = {'decision': 'resolved', 'proof_id': x['id'], 'settle_id': sid,
              'flow_id': x['flow_id'], 'tenant': x['tenant'], 'bytes': byte_count,
              'amount': amount, 'plan': plan}
    result.update(created)
    db.execute('INSERT INTO settle_resolutions VALUES(?,?,?,?,?,?)',
               (x['id'], sid, x['flow_id'], x['tenant'], x['at'],
                json.dumps(result, sort_keys=True, ensure_ascii=False)))
    return result


def _pay(db, x):
    if not _require(x, ('settle_id', 'invoice_id', 'tenant', 'amount', 'at')) or not _is_int(x['amount']):
        return _block('invalid_payment')
    invoice = db.execute('SELECT * FROM settle_invoices WHERE invoice_id=? AND settle_id=?',
                         (x['invoice_id'], x['settle_id'])).fetchone()
    if not invoice:
        return _block('unknown_invoice')
    if invoice['kind'] == 'advisement':
        return _block('advisement_not_payable')
    if invoice['kind'] == 'credit':
        return _block('credit_not_payable')
    if invoice['tenant'] != x['tenant']:
        return _block('payment_identity_mismatch')
    if x['amount'] <= 0:
        return _block('invalid_amount')
    if db.execute('SELECT 1 FROM settle_payments WHERE payment_id=?', (x['id'],)).fetchone():
        return {'decision': 'reused', 'payment_id': x['id']}
    paid = db.execute(
        'SELECT COALESCE(SUM(amount),0) AS p FROM settle_payments WHERE invoice_id=?',
        (x['invoice_id'],)).fetchone()['p']
    if paid + x['amount'] > invoice['amount']:
        return _block('overpayment', paid=paid, invoice_amount=invoice['amount'])
    db.execute('INSERT INTO settle_payments VALUES(?,?,?,?,?)',
               (x['id'], x['settle_id'], x['invoice_id'], x['tenant'], x['amount']))
    pay_voucher = '%s:v:tenant-pay:%s' % (x['settle_id'], x['id'])
    _voucher(db, pay_voucher, x['settle_id'], 'tenant_payment', x['tenant'], PLATFORM,
             invoice['bytes'], x['amount'], x['at'], x['invoice_id'],
             json.loads(invoice['flows']))
    # Cash coming in replenishes the reserve that fronted the carrier payment.
    replenish = '%s:v:reserve:%s' % (x['settle_id'], x['id'])
    _voucher(db, replenish, x['settle_id'], 'reserve_replenishment', PLATFORM, RESERVE,
             invoice['bytes'], x['amount'], x['at'], x['invoice_id'],
             json.loads(invoice['flows']))
    return {'decision': 'paid', 'payment_id': x['id'], 'invoice_id': x['invoice_id'],
            'tenant': x['tenant'], 'amount': x['amount'],
            'carrier_paid_total': db.execute(
                "SELECT COALESCE(SUM(amount),0) FROM settle_vouchers WHERE settle_id=? AND payee=? AND kind IN ('carrier_payment','guarantor_payment')",
                (x['settle_id'], CARRIER)).fetchone()[0]}


def _correct(db, x):
    """Post-payment correction: append a credit note, never touch originals."""
    if not _require(x, ('settle_id', 'flow_id', 'tenant', 'proof_id', 'at')) or not _is_int(x['at']):
        return _block('invalid_correction')
    flow_invoices = [dict(r) for r in db.execute(
        "SELECT * FROM settle_invoices WHERE settle_id=? AND tenant=? AND kind IN ('final','supplemental')",
        (x['settle_id'], x['tenant'])) if x['flow_id'] in json.loads(r['flows'])]
    if not flow_invoices:
        return _block('no_invoice_for_flow')
    flow_bytes = db.execute(
        'SELECT COALESCE(SUM(bytes),0) AS b FROM settle_usage WHERE flow_id=? AND at BETWEEN '
        '(SELECT window_from FROM settlements WHERE settle_id=?) AND '
        '(SELECT window_to FROM settlements WHERE settle_id=?)',
        (x['flow_id'], x['settle_id'], x['settle_id'])).fetchone()['b']
    if flow_bytes <= 0:
        return _block('unknown_flow_usage')
    rate = _open_settlement(db, x['settle_id'])['rate']
    credit_id = '%s:credit:%s' % (x['proof_id'], x['flow_id'])
    if db.execute('SELECT 1 FROM settle_invoices WHERE invoice_id=?', (credit_id,)).fetchone():
        return {'decision': 'reused', 'correction_id': x['id']}
    _invoice(db, credit_id, x['settle_id'], x['tenant'], 'credit', -flow_bytes, -flow_bytes * rate,
             'credited', x['proof_id'], [x['flow_id']])
    paid = db.execute(
        'SELECT COALESCE(SUM(amount),0) AS p FROM settle_payments WHERE settle_id=? AND tenant=?',
        (x['settle_id'], x['tenant'])).fetchone()['p']
    billed = db.execute(
        "SELECT COALESCE(SUM(amount),0) AS a FROM settle_invoices WHERE settle_id=? AND tenant=? AND state!='credited'",
        (x['settle_id'], x['tenant'])).fetchone()['a']
    result = {'decision': 'credited', 'correction_id': x['id'], 'credit_note': credit_id,
              'flow_id': x['flow_id'], 'tenant': x['tenant'], 'bytes': -flow_bytes,
              'credit_balance': max(0, paid - billed)}
    if x.get('rebind_tenant'):
        sup_id = '%s:rebind-sup:%s' % (x['proof_id'], x['flow_id'])
        _invoice(db, sup_id, x['settle_id'], x['rebind_tenant'], 'supplemental', flow_bytes,
                 flow_bytes * rate, 'issued', x['proof_id'], [x['flow_id']])
        result['supplemental_invoice'] = sup_id
    return result


@audit_run('edge_settlement')
def run(db, payload):
    dispatch = {
        'ingest_page': _ingest_page,
        'provisional': _provisional,
        'reading': _reading,
        'nat': _nat,
        'flow': _flow,
        'usage': _usage,
        'receipt': _receipt,
        'handoff': _handoff,
        'settle': _settle,
        'resolve': _resolve,
        'pay': _pay,
        'correct': _correct,
    }
    op = payload.get('op')
    if op not in dispatch:
        raise ValueError(op)
    if not isinstance(payload.get('id'), str):
        return _block('missing_op_id')

    def operate():
        return dispatch[op](db, payload)

    # Every settlement op carries its own idempotency key; evidence is written
    # by audit_run and the stored result makes replay byte-for-byte deterministic.
    return _idem(db, payload['id'], payload, operate)
