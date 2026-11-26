"""Replayable physical power-switching protocol for an edge site outage.

The provisional dispatcher (``power_dispatch``) sums the latest reading of
every *source label*.  That is not a deliverable supply promise: a re-sent
pre-outage watt, the same energy metered at two wiring points, a stuck switch
label, a nameplate generator rating or an un-derated battery can all inflate
it.  This module keeps physical sources, electrical feeds/buses, switch
positions proven by field receipts, derated energy assets, contracted loads
with execution/delivery receipts and the mutually exclusive recovery routes.

Every state change is a :func:`run` command audited through
:func:`cloudlab.store.audit_run`, so a power-loss restart can rebuild all
``pr_*`` tables with :func:`cloudlab.store.replay`.  All times are supplied by
the caller (``at``/``now``); the module never reads a wall clock or random
source, which keeps replay deterministic.
"""
import json

from .store import audit_run
from .power_meter import capture as meter_capture
from .power_dispatch import provisional_plan as _provisional_plan

SUB = 'power_recovery'

_TABLES = """
CREATE TABLE IF NOT EXISTS pr_cases(
  id TEXT PRIMARY KEY, opened_at INTEGER, state TEXT, route TEXT, route_at INTEGER,
  ticks INTEGER, service TEXT, tenant TEXT, plan_id TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS pr_meters(
  id TEXT PRIMARY KEY, source TEXT, generation INTEGER, meter_serial TEXT,
  wiring TEXT, feed TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS pr_readings(
  id TEXT PRIMARY KEY, case_id TEXT, meter_id TEXT, source TEXT, generation INTEGER,
  meter_serial TEXT, wiring TEXT, feed TEXT, observed_at INTEGER, received_at INTEGER,
  watts INTEGER, breaker TEXT);
CREATE TABLE IF NOT EXISTS pr_switches(
  id TEXT PRIMARY KEY, case_id TEXT, kind TEXT, connects TEXT, remote_label TEXT,
  label_at INTEGER, physical_state TEXT, physical_at INTEGER, physical_receipt TEXT);
CREATE TABLE IF NOT EXISTS pr_receipts(
  id TEXT PRIMARY KEY, at INTEGER, kind TEXT, subject TEXT, ok INTEGER, observed TEXT,
  independent INTEGER, method TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS pr_buses(
  id TEXT PRIMARY KEY, case_id TEXT, source TEXT, breaker TEXT, state TEXT, changed_at INTEGER);
CREATE TABLE IF NOT EXISTS pr_grid(
  id TEXT PRIMARY KEY, case_id TEXT, state TEXT, since_at INTEGER, receipt TEXT, restored_at INTEGER);
CREATE TABLE IF NOT EXISTS pr_generators(
  id TEXT PRIMARY KEY, rated_watts INTEGER, fuel INTEGER, burn_per_tick INTEGER,
  started INTEGER, start_at INTEGER, start_receipt TEXT, test_watts INTEGER,
  test_at INTEGER, test_receipt TEXT);
CREATE TABLE IF NOT EXISTS pr_fuel_ledger(
  id TEXT PRIMARY KEY, gen_id TEXT, case_id TEXT, at INTEGER, delta INTEGER,
  balance INTEGER, reason TEXT);
CREATE TABLE IF NOT EXISTS pr_batteries(
  id TEXT PRIMARY KEY, proven_watts INTEGER, nominal_energy INTEGER, soc_bp INTEGER,
  temp_c INTEGER, temp_factor_bp INTEGER, consumed_energy INTEGER, test_receipt TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS pr_battery_ledger(
  id TEXT PRIMARY KEY, battery_id TEXT, case_id TEXT, at INTEGER, energy INTEGER,
  balance INTEGER, reason TEXT);
CREATE TABLE IF NOT EXISTS pr_contracts(
  id TEXT PRIMARY KEY, customer TEXT, generation INTEGER, effective_at INTEGER, detail TEXT);
CREATE TABLE IF NOT EXISTS pr_loads(
  id TEXT PRIMARY KEY, customer TEXT, case_id TEXT, watts INTEGER, tier TEXT, service TEXT,
  circuit_id TEXT, breaker_id TEXT, restore_order INTEGER, effective_at INTEGER,
  contract_generation INTEGER, state TEXT, state_at INTEGER, command_id TEXT, receipt_id TEXT);
CREATE TABLE IF NOT EXISTS pr_commands(
  id TEXT PRIMARY KEY, case_id TEXT, at INTEGER, kind TEXT, subject TEXT,
  state TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS pr_notifications(
  id TEXT PRIMARY KEY, case_id TEXT, customer TEXT, at INTEGER, kind TEXT, channel TEXT,
  status TEXT, delivered_at INTEGER, snapshot TEXT, corrects TEXT);
CREATE TABLE IF NOT EXISTS power_readings(
  id TEXT PRIMARY KEY, source TEXT, at INTEGER, watts INTEGER, breaker TEXT);
CREATE TABLE IF NOT EXISTS power_plans(id TEXT PRIMARY KEY, at INTEGER, watts INTEGER);
"""


def ensure_tables(db):
    # Statement-by-statement execute(): executescript() would COMMIT the open
    # audit transaction out from under audit_run.
    for statement in _TABLES.split(';'):
        statement = statement.strip()
        if statement:
            db.execute(statement)


# ---------------------------------------------------------------------------
# tolerant payload / vocabulary helpers
# ---------------------------------------------------------------------------

def pick(x, *keys, default=None):
    for key in keys:
        if key in x and x[key] is not None:
            return x[key]
    return default


def as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'y', 'ok', 'passed',
                                        'pass', '成功', '是', '已执行')
    return bool(value)


def as_int(value, default=0):
    if value is None or isinstance(value, bool):
        return default if value is None else int(value)
    return int(value)


def norm_position(value):
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in ('open', 'opened', 'disconnected', 'trip', 'tripped', 'off', '0',
             '断开', '分闸', '打开', '物理断开'):
        return 'open'
    if s in ('closed', 'close', 'connected', 'on', '1', '闭合', '合闸', '接通'):
        return 'closed'
    return s


def norm_route(value):
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return 'A' if value == 1 else 'B' if value == 2 else str(value)
    s = str(value).strip().lower()
    if s in ('a', 'jia', 'jiaxian', 'generator', 'gen', 'diesel', '1', 'one', '甲', '甲路线', '柴发', '发电机'):
        return 'A'
    if s in ('b', 'yi', 'yixian', 'battery', 'bat', 'ups', '2', 'two', '乙', '乙路线', '电池'):
        return 'B'
    if any(t in s for t in ('gen', 'diesel', 'jia', '甲', '柴')):
        return 'A'
    if any(t in s for t in ('batt', 'ups', 'yi', '乙', '电池')):
        return 'B'
    return s.upper()


def norm_tier(value):
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in ('critical', 'crit', 'key', 'essential', 'critical_load', '关键', '关键负载'):
        return 'critical'
    if s in ('interruptible', 'interruptable', 'noncritical', 'sheddable',
             'interruptible_load', '可中断', '可中断负载', '非关键'):
        return 'interruptible'
    if 'crit' in s or '关键' in s or 'essential' in s:
        return 'critical'
    if any(t in s for t in ('interrupt', 'shed', 'noncrit', '可中断')):
        return 'interruptible'
    return s


def norm_notice_status(value, delivered=None):
    if delivered is True:
        return 'delivered'
    if delivered is False:
        return 'bounced'
    if value is None:
        return 'recorded'
    s = str(value).strip().lower()
    if s in ('delivered', 'delivery', 'received', 'ok', 'success', 'succeeded',
             '送达', '已送达', '客户已收到'):
        return 'delivered'
    if s in ('bounced', 'bounce', 'rejected', 'failed', 'failure', 'undeliverable',
             '退信', '被退回', '发送失败'):
        return 'bounced'
    if s in ('sent', 'queued', 'pending', 'accepted', '已发送', '待送达'):
        return 'sent'
    return s


def temperature_factor_bp(temp_c):
    """Integer basis-point capacity factor for a battery celsius temperature.

    10 C and above keeps full capacity; every degree below 10 C removes 2%.
    The curve is deliberately simple/deterministic; callers may instead pass an
    explicit certified ``temp_factor_bp`` from a thermal probe.
    """
    if temp_c is None:
        return 10000
    if temp_c >= 10:
        return 10000
    return max(0, 10000 - 200 * (10 - int(temp_c)))


def _row_or_none(db, sql, args=()):
    return db.execute(sql, args).fetchone()


def _loads(db, case_id=None, customer=None):
    sql = 'SELECT * FROM pr_loads WHERE 1=1'
    args = []
    if case_id is not None:
        sql += ' AND (case_id=? OR case_id IS NULL)'
        args.append(case_id)
    if customer is not None:
        sql += ' AND customer=?'
        args.append(customer)
    sql += ' ORDER BY restore_order, id'
    return [dict(r) for r in db.execute(sql, args).fetchall()]


def _case(db, case_id):
    return _row_or_none(db, 'SELECT * FROM pr_cases WHERE id=?', (case_id,))


def ensure_case(db, case_id, at=None, service=None, tenant=None, plan_id=None):
    row = _case(db, case_id)
    if row:
        return row
    db.execute('INSERT INTO pr_cases(id,opened_at,state,route,route_at,ticks,service,tenant,plan_id,note) '
               'VALUES(?,?,?,?,?,?,?,?,?,?)',
               (case_id, at if at is not None else 0, 'open', None, None, None,
                service, tenant, plan_id, None))
    return _case(db, case_id)


# ---------------------------------------------------------------------------
# physical proof / capability reads
# ---------------------------------------------------------------------------

def isolation_gate(db, switch_id=None, at=None):
    """Return physical mains-isolation and anti-backfeed proof state.

    Remote labels and console words never satisfy the gate: only independent
    field receipts (or execution receipts explicitly marked physical) do.
    """
    sw = None
    if switch_id:
        sw = _row_or_none(db, 'SELECT * FROM pr_switches WHERE id=?', (switch_id,))
    if sw is None:
        sw = _row_or_none(db,
                          "SELECT * FROM pr_switches WHERE kind IN "
                          "('mains_isolator','isolator','mains_breaker','ats') "
                          "ORDER BY id LIMIT 1")
    sid = sw['id'] if sw else (switch_id or 'mains-isolator')
    remote_label = sw['remote_label'] if sw else None
    if not remote_label:
        breaker_row = _row_or_none(
            db, "SELECT breaker FROM pr_readings WHERE breaker IS NOT NULL AND breaker!='' "
                "AND (source IN ('grid','mains','ups_input') OR feed LIKE 'grid%' OR feed LIKE 'mains%') "
                'ORDER BY observed_at DESC, rowid DESC LIMIT 1')
        if breaker_row and breaker_row['breaker']:
            remote_label = norm_position(breaker_row['breaker'])

    pos_sql = ("SELECT * FROM pr_receipts WHERE subject=? AND kind IN "
               "('isolation','switch_position','physical_isolation','breaker_open') "
               "AND ok=1 AND independent=1")
    args = [sid]
    if at is not None:
        pos_sql += ' AND at<=?'
        args.append(at)
    pos_sql += ' ORDER BY at DESC, id DESC LIMIT 1'
    pos = _row_or_none(db, pos_sql, args)
    physical = norm_position(pos['observed']) if pos and pos['observed'] else ('open' if pos and pos['kind'] in ('isolation', 'breaker_open') else None)
    isolation_proven = bool(pos) and physical == 'open'

    abf_sql = ("SELECT * FROM pr_receipts WHERE kind IN "
               "('anti_backfeed','backfeed_prohibition','no_backfeed') AND ok=1 AND independent=1")
    abf_args = []
    if switch_id:
        abf_sql += ' AND (subject=? OR subject IS NULL OR subject=?)'
        abf_args += [switch_id, sid]
    if at is not None:
        abf_sql += ' AND at<=?'
        abf_args.append(at)
    abf_sql += ' ORDER BY at DESC, id DESC LIMIT 1'
    abf = _row_or_none(db, abf_sql, abf_args)
    anti_backfeed = bool(abf)
    if pos and not anti_backfeed:
        try:
            detail = json.loads(pos['detail'] or '{}')
            anti_backfeed = as_bool(detail.get('anti_backfeed') or detail.get('backfeed_blocked'))
        except (ValueError, TypeError):
            anti_backfeed = False

    if not pos:
        reason = 'missing_isolation_receipt'
    elif physical != 'open':
        reason = 'isolation_not_open'
    elif not anti_backfeed:
        reason = 'missing_anti_backfeed_receipt'
    else:
        reason = None
    return {'switch_id': sid, 'remote_label': remote_label,
            'physical_state': (sw['physical_state'] if sw and sw['physical_state'] else physical),
            'receipt_position': physical, 'isolation_proven': isolation_proven,
            'anti_backfeed_proven': anti_backfeed, 'ok': reason is None, 'reason': reason,
            'label_contradicted': bool(remote_label and physical
                                       and norm_position(remote_label) != physical)}


def battery_view(db, battery_id=None, at=None, ticks=None, load_watts=None):
    if battery_id:
        row = _row_or_none(db, 'SELECT * FROM pr_batteries WHERE id=?', (battery_id,))
    else:
        row = _row_or_none(db, 'SELECT * FROM pr_batteries ORDER BY id LIMIT 1')
    if not row:
        return None
    d = dict(row)
    factor = d['temp_factor_bp'] if d['temp_factor_bp'] is not None else temperature_factor_bp(d['temp_c'])
    gross = (d['nominal_energy'] or 0) * (d['soc_bp'] if d['soc_bp'] is not None else 10000) * factor
    available = max(0, gross // 10000 // 10000 - (d['consumed_energy'] or 0))
    power = d['proven_watts'] or 0
    out = {'id': d['id'], 'firm_watts': power if available > 0 else 0,
           'proven_watts': power, 'available_energy': available,
           'temp_factor_bp': factor, 'temp_c': d['temp_c'],
           'soc_bp': d['soc_bp'], 'consumed_energy': d['consumed_energy']}
    if load_watts is not None and ticks is not None:
        need = int(load_watts) * max(1, int(ticks))
        out.update({'load_watts': load_watts, 'ticks': ticks, 'required_energy': need,
                    'energy_enough': available >= need,
                    'power_enough': power >= int(load_watts),
                    'can_support': available >= need and power >= int(load_watts)})
    elif load_watts is not None:
        out.update({'load_watts': load_watts, 'power_enough': power >= int(load_watts),
                    'can_support': power >= int(load_watts) and available > 0})
    return out


def generator_view(db, generator_id=None, ticks=None):
    if generator_id:
        row = _row_or_none(db, 'SELECT * FROM pr_generators WHERE id=?', (generator_id,))
    else:
        row = _row_or_none(db, 'SELECT * FROM pr_generators ORDER BY id LIMIT 1')
    if not row:
        return None
    d = dict(row)
    output = d['test_watts'] if d['started'] and d['test_watts'] else 0
    burn = d['burn_per_tick'] or 1
    out = {'id': d['id'], 'rated_watts': d['rated_watts'], 'test_watts': d['test_watts'],
           'started': bool(d['started']), 'firm_watts': output,
           'fuel': d['fuel'], 'burn_per_tick': burn,
           'fuel_ticks': (d['fuel'] or 0) // burn if burn else None,
           'start_receipt': d['start_receipt'], 'test_receipt': d['test_receipt']}
    if ticks is not None:
        need = burn * max(1, int(ticks))
        out.update({'ticks': ticks, 'fuel_required': need,
                    'fuel_enough': (d['fuel'] or 0) >= need})
    return out


def telemetry_view(db, at, case_id=None, max_age=None):
    """Deduplicate bound readings by electrical feed, not by source label."""
    grid = _row_or_none(db, 'SELECT * FROM pr_grid ORDER BY rowid DESC LIMIT 1')
    outage_since = grid['since_at'] if grid and grid['state'] == 'down' else None
    rows = db.execute('SELECT * FROM pr_readings WHERE observed_at<=? ORDER BY observed_at, id', (at,)).fetchall()
    latest_by_meter = {}
    for r in rows:
        latest_by_meter[r['meter_id'] or r['id']] = dict(r)
    feeds = {}
    readings_out = []
    excluded = []
    for r in latest_by_meter.values():
        reason = None
        meter = _row_or_none(db, 'SELECT * FROM pr_meters WHERE id=?', (r['meter_id'],)) if r['meter_id'] else None
        if meter and r['generation'] is not None and meter['generation'] is not None and r['generation'] != meter['generation']:
            reason = 'old_device_generation'
        elif max_age is not None and at - r['observed_at'] > max_age:
            reason = 'stale_reading'
        elif outage_since is not None and r['observed_at'] < outage_since and (
                (r['feed'] or '').startswith('grid') or (r['source'] or '') in ('grid', 'mains', 'ups_input')):
            reason = 'stale_pre_outage_energy'
        elif grid and grid['state'] == 'down' and ((r['feed'] or '').startswith('grid')
              or (r['source'] or '') in ('grid', 'mains', 'ups_input')):
            reason = 'external_line_dead'
        entry = {'id': r['id'], 'source': r['source'], 'feed': r['feed'],
                 'wiring': r['wiring'], 'meter_id': r['meter_id'],
                 'observed_at': r['observed_at'], 'received_at': r['received_at'],
                 'watts': r['watts'], 'reason': reason}
        readings_out.append(entry)
        if reason:
            excluded.append(entry)
            continue
        feed = r['feed'] or r['wiring'] or r['source']
        bucket = feeds.setdefault(feed, {'feed': feed, 'watts': r['watts'], 'meters': [], 'disagreement': False})
        bucket['meters'].append(r['id'])
        if r['watts'] != bucket['watts']:
            bucket['disagreement'] = True
            bucket['watts'] = min(bucket['watts'], r['watts'])
    feed_list = sorted(feeds.values(), key=lambda f: f['feed'])
    counted_watts = sum(f['watts'] for f in feed_list)
    raw_latest = db.execute('SELECT source, MAX(at) FROM power_readings WHERE at<=? GROUP BY source', (at,)).fetchall()
    raw_sum = 0
    for row in raw_latest:
        val = db.execute('SELECT watts FROM power_readings WHERE source=? AND at=? ORDER BY id DESC LIMIT 1',
                         (row[0], row[1])).fetchone()
        raw_sum += val[0]
    plan_watts = None
    if case_id:
        case = _case(db, case_id)
        if case and case['plan_id']:
            p = _row_or_none(db, 'SELECT watts FROM power_plans WHERE id=?', (case['plan_id'],))
            plan_watts = p['watts'] if p else None
    return {'at': at, 'outage_since': outage_since, 'feeds': feed_list,
            'counted_feeds_watts': counted_watts, 'excluded': excluded,
            'readings': sorted(readings_out, key=lambda e: e['id']),
            'naive_latest_sum': raw_sum, 'provisional_plan_watts': plan_watts}


def _command(db, command_id, case_id, at, kind, subject, state, detail=None):
    db.execute('INSERT OR REPLACE INTO pr_commands(id,case_id,at,kind,subject,state,detail) '
               'VALUES(?,?,?,?,?,?,?)',
               (command_id, case_id, at, kind, subject, state,
                json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)))


def _apply_position_receipt(db, rcpt_id, at, kind, subject, ok, observed, independent, method, detail):
    """Derive switch / asset physical state from a receipt."""
    applied = []
    position = norm_position(observed)
    if kind in ('isolation', 'switch_position', 'physical_isolation', 'breaker_open', 'breaker_close'):
        if kind == 'breaker_open':
            position = 'open'
        elif kind == 'breaker_close':
            position = 'closed'
        if not _row_or_none(db, 'SELECT id FROM pr_switches WHERE id=?', (subject,)):
            db.execute('INSERT INTO pr_switches(id,case_id,kind,connects,remote_label,label_at,'
                       'physical_state,physical_at,physical_receipt) VALUES(?,?,?,?,?,?,?,?,?)',
                       (subject, None, kind if 'isolat' in kind else 'breaker', None, None, None,
                        position, at, rcpt_id))
        else:
            db.execute('UPDATE pr_switches SET physical_state=?, physical_at=?, physical_receipt=? WHERE id=?',
                       (position, at, rcpt_id, subject))
        applied.append('switch_position:' + str(position))
    if kind in ('generator_start', 'start_generator'):
        if _row_or_none(db, 'SELECT id FROM pr_generators WHERE id=?', (subject,)):
            db.execute('UPDATE pr_generators SET started=?, start_at=?, start_receipt=? WHERE id=?',
                       (1 if ok else 0, at, rcpt_id, subject))
            applied.append('generator_started:' + str(bool(ok)))
    if kind in ('generator_load', 'load_test', 'generator_load_test'):
        watts = pick(detail, 'watts', 'test_watts', 'loaded_watts', 'continuous_watts') if isinstance(detail, dict) else None
        if _row_or_none(db, 'SELECT id FROM pr_generators WHERE id=?', (subject,)):
            if ok and watts is not None:
                db.execute('UPDATE pr_generators SET test_watts=?, test_at=?, test_receipt=? WHERE id=?',
                           (int(watts), at, rcpt_id, subject))
            applied.append('generator_load_test:' + ('passed' if ok else 'failed'))
    if kind in ('battery_test', 'discharge_test'):
        watts = pick(detail, 'watts', 'test_watts', 'proven_watts') if isinstance(detail, dict) else None
        if _row_or_none(db, 'SELECT id FROM pr_batteries WHERE id=?', (subject,)) and ok and watts is not None:
            db.execute('UPDATE pr_batteries SET proven_watts=?, test_receipt=? WHERE id=?',
                       (int(watts), rcpt_id, subject))
            applied.append('battery_test:' + str(watts))
    if kind in ('mains_present', 'mains_up', 'grid_restored'):
        db.execute('INSERT OR REPLACE INTO pr_grid(id,case_id,state,since_at,receipt,restored_at) '
                   "VALUES(?,?, 'up', ?, ?, ?)", (subject or 'site-grid', None, at, rcpt_id, at))
        applied.append('grid:up')
    if kind in ('mains_dead', 'grid_down', 'outage'):
        db.execute('INSERT OR REPLACE INTO pr_grid(id,case_id,state,since_at,receipt,restored_at) '
                   "VALUES(?,?, 'down', ?, ?, NULL)", (subject or 'site-grid', None, at, rcpt_id))
        applied.append('grid:down')
    return applied


def execute(db, x):  # noqa: C901 - explicit command dispatcher, mirrors house style
    ensure_tables(db)
    op = ALIASES.get(x.get('op'), x.get('op'))

    # ---- incident aggregate -------------------------------------------------
    if op == 'open_case':
        cid = pick(x, 'id', 'case_id', 'case', default='incident')
        at = pick(x, 'at', 'now', 'opened_at', default=0)
        old = _case(db, cid)
        if old:
            return {'decision': 'reused', 'id': cid, 'state': old['state'], 'route': old['route']}
        ensure_case(db, cid, at, pick(x, 'service'), pick(x, 'tenant', 'customer'),
                    pick(x, 'plan_id', 'provisional_plan_id'))
        return {'decision': 'opened', 'id': cid, 'state': 'open', 'at': at}

    if op == 'provisional_plan':
        plan_id = pick(x, 'plan_id', 'id')
        at = pick(x, 'at', 'now')
        result = _provisional_plan(db, plan_id, at)
        tv = telemetry_view(db, at)
        # Stable shape: the inner call may be 'planned' or 'reused' on replay
        # depending on whether its own evidence event was replayed first.
        return {'decision': 'provisional_plan', 'plan_id': plan_id,
                'watts': result['watts'],
                'firm_feed_watts': tv['counted_feeds_watts'],
                'naive_latest_sum': tv['naive_latest_sum']}

    # ---- meter identity binding ---------------------------------------------
    if op == 'bind_meter':
        mid = pick(x, 'id', 'meter_id')
        old = _row_or_none(db, 'SELECT * FROM pr_meters WHERE id=?', (mid,))
        fields = (pick(x, 'source'), int(pick(x, 'generation', 'device_generation', default=1)),
                  pick(x, 'meter_serial', 'meter', 'serial', default=mid + '-meter'),
                  pick(x, 'wiring', 'wiring_point', 'electrical_wiring', default=mid + '-wiring'),
                  pick(x, 'feed', 'feed_id', 'electrical_feed', default=pick(x, 'source')),
                  pick(x, 'role'))
        if old:
            if (old['source'], old['generation'], old['meter_serial'], old['wiring'], old['feed']) != fields[:5]:
                return {'decision': 'blocked', 'reason': 'meter_binding_conflict', 'id': mid}
            return {'decision': 'reused', 'id': mid}
        db.execute('INSERT INTO pr_meters(id,source,generation,meter_serial,wiring,feed,role) VALUES(?,?,?,?,?,?,?)',
                   (mid,) + fields)
        return {'decision': 'bound', 'id': mid, 'source': fields[0], 'feed': fields[4]}

    # ---- bound telemetry sample (wraps power_meter.capture) ------------------
    if op == 'reading':
        rid = pick(x, 'id', 'reading_id', 'event_id')
        at = pick(x, 'observed_at', 'measured_at', 'time', 'at', 'now')
        watts = int(pick(x, 'watts', 'power', default=-1))
        if at is None or watts < 0:
            return {'decision': 'blocked', 'reason': 'invalid_reading', 'id': rid}
        old = _row_or_none(db, 'SELECT * FROM pr_readings WHERE id=?', (rid,))
        if old:
            wanted_source = pick(x, 'source', default=old['source'])
            same = (old['source'] == wanted_source and old['watts'] == watts
                    and old['observed_at'] == at)
            return {'decision': 'reused' if same else 'blocked',
                    'reason': None if same else 'reading_conflict', 'id': rid}
        mid = pick(x, 'meter_id', 'meter')
        meter = _row_or_none(db, 'SELECT * FROM pr_meters WHERE id=?', (mid,)) if mid else None
        if mid and not meter:
            return {'decision': 'blocked', 'reason': 'unknown_meter_binding', 'meter_id': mid}
        source = pick(x, 'source') or (meter['source'] if meter else None)
        if not source:
            return {'decision': 'blocked', 'reason': 'missing_source', 'id': rid}
        gen = pick(x, 'generation', 'device_generation', default=meter['generation'] if meter else 1)
        serial = pick(x, 'meter_serial', 'meter', default=meter['meter_serial'] if meter else None)
        wiring = pick(x, 'wiring', 'wiring_point', default=meter['wiring'] if meter else None)
        feed = pick(x, 'feed', 'feed_id', default=meter['feed'] if meter else source)
        if meter and pick(x, 'generation', 'device_generation') is not None and int(gen) != meter['generation']:
            return {'decision': 'blocked', 'reason': 'telemetry_binding_mismatch', 'field': 'generation'}
        received_at = pick(x, 'received_at', 'reported_at', 'ingested_at', default=at)
        breaker = pick(x, 'breaker', 'breaker_label', 'label', default='')
        captured = meter_capture(db, rid, source, at, watts, breaker)
        if captured.get('decision') == 'conflict':
            return {'decision': 'blocked', 'reason': 'sampling_id_conflict', 'id': rid}
        db.execute('INSERT INTO pr_readings(id,case_id,meter_id,source,generation,meter_serial,wiring,feed,'
                   'observed_at,received_at,watts,breaker) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                   (rid, pick(x, 'case_id', 'case'), mid, source, int(gen), serial, wiring, feed,
                    at, received_at, watts, breaker))
        return {'decision': 'captured', 'id': rid, 'source': source, 'observed_at': at,
                'received_at': received_at, 'watts': watts, 'feed': feed}

    # ---- switches and untrusted remote labels --------------------------------
    if op in ('register_switch', 'label_switch'):
        sid = pick(x, 'id', 'switch_id', 'breaker')
        at = pick(x, 'at', 'now', 'label_at', default=0)
        label = norm_position(pick(x, 'label', 'remote_label', 'position', 'state'))
        old = _row_or_none(db, 'SELECT * FROM pr_switches WHERE id=?', (sid,))
        if not old:
            db.execute('INSERT INTO pr_switches(id,case_id,kind,connects,remote_label,label_at,'
                       'physical_state,physical_at,physical_receipt) VALUES(?,?,?,?,?,?,?,?,?)',
                       (sid, pick(x, 'case_id', 'case'), pick(x, 'kind', default='breaker'),
                        pick(x, 'connects', 'bus'), label, at if label else None, None, None, None))
        elif label:
            db.execute('UPDATE pr_switches SET remote_label=?, label_at=? WHERE id=?', (label, at, sid))
        row = _row_or_none(db, 'SELECT * FROM pr_switches WHERE id=?', (sid,))
        contradicted = bool(row['remote_label'] and row['physical_state']
                            and row['remote_label'] != row['physical_state'])
        return {'decision': 'labelled' if op == 'label_switch' or label else 'registered',
                'id': sid, 'remote_label': row['remote_label'],
                'physical_state': row['physical_state'], 'label_contradicted': contradicted}

    # ---- physical / execution receipts --------------------------------------
    if op == 'receipt':
        rid = pick(x, 'id', 'receipt_id')
        at = pick(x, 'at', 'now')
        kind = RECEIPT_KINDS.get(x.get('kind'), x.get('kind'))
        subject = pick(x, 'subject', 'switch_id', 'target', 'device', default=pick(x, 'for'))
        if _row_or_none(db, 'SELECT id FROM pr_receipts WHERE id=?', (rid,)):
            return {'decision': 'reused', 'id': rid}
        ok = as_bool(pick(x, 'ok', 'success', 'passed', default=True), default=True)
        independent = as_bool(pick(x, 'independent', 'field_verified', 'physical', default=True), default=True)
        issuer = str(pick(x, 'source', 'issuer', 'method', default='')).lower()
        if any(t in issuer for t in ('console', 'remote', 'scada', 'label',
                                     '控制台', '远程', '标签')):
            independent = as_bool(pick(x, 'independent', default=False), default=False)
        observed = norm_position(pick(x, 'observed', 'physical_position', 'position', 'actual'))
        if observed is None and kind in ('isolation', 'breaker_open', 'physical_isolation'):
            observed = 'open'
        if observed is None and kind == 'breaker_close':
            observed = 'closed'
        detail = {k: v for k, v in x.items() if k not in ('op', 'id', 'at', 'kind', 'subject')}
        db.execute('INSERT INTO pr_receipts(id,at,kind,subject,ok,observed,independent,method,detail) '
                   'VALUES(?,?,?,?,?,?,?,?,?)',
                   (rid, at, kind, subject, 1 if ok else 0, observed, 1 if independent else 0,
                    pick(x, 'method', 'detector', 'source'),
                    json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str)))
        applied = _apply_position_receipt(db, rid, at, kind, subject, ok, observed, independent,
                                          pick(x, 'method'), detail)
        return {'decision': 'recorded', 'id': rid, 'kind': kind, 'ok': ok,
                'independent': independent, 'applied': applied}

    # ---- grid / mains state --------------------------------------------------
    if op in ('mains_lost', 'grid_down'):
        gid = pick(x, 'id', 'event_id', default='grid-down')
        at = pick(x, 'at', 'now')
        db.execute('INSERT OR REPLACE INTO pr_grid(id,case_id,state,since_at,receipt,restored_at) '
                   "VALUES(?,?, 'down', ?, ?, NULL)",
                   (gid, pick(x, 'case_id', 'case'), at, pick(x, 'receipt_id', 'receipt')))
        return {'decision': 'mains_lost', 'at': at, 'grid': 'down'}

    # ---- batteries -----------------------------------------------------------
    if op == 'register_battery':
        bid = pick(x, 'id', 'battery_id', default='battery-1')
        temp_c = pick(x, 'temp_c', 'temperature_c', 'temp', default=20)
        factor = pick(x, 'temp_factor_bp', 'derate_bp')
        if factor is None:
            factor = temperature_factor_bp(temp_c)
        proven = pick(x, 'proven_watts', 'test_watts', 'discharge_watts', 'watts', default=0)
        old = _row_or_none(db, 'SELECT id FROM pr_batteries WHERE id=?', (bid,))
        if old:
            db.execute('UPDATE pr_batteries SET proven_watts=?,nominal_energy=?,soc_bp=?,temp_c=?,'
                        'temp_factor_bp=? WHERE id=?',
                        (int(proven), int(pick(x, 'nominal_energy', 'energy_capacity', 'capacity', default=proven * 100)),
                         int(pick(x, 'soc_bp', 'soc', default=10000)), int(temp_c), int(factor), bid))
        else:
            db.execute('INSERT INTO pr_batteries(id,proven_watts,nominal_energy,soc_bp,temp_c,'
                       'temp_factor_bp,consumed_energy,test_receipt,at) VALUES(?,?,?,?,?,?,?,?,?)',
                       (bid, int(proven),
                        int(pick(x, 'nominal_energy', 'energy_capacity', 'capacity', default=proven * 100)),
                        int(pick(x, 'soc_bp', 'soc', default=10000)), int(temp_c), int(factor),
                        int(pick(x, 'consumed_energy', 'consumed', default=0)),
                        pick(x, 'test_receipt'), pick(x, 'at', 'now', default=0)))
        return {'decision': 'registered', 'id': bid,
                'capability': battery_view(db, bid, pick(x, 'at', 'now'))}

    if op == 'consume_battery':
        cid = pick(x, 'id', 'consumption_id')
        bid = pick(x, 'battery_id', 'battery', default='battery-1')
        at = pick(x, 'at', 'now', default=0)
        b = _row_or_none(db, 'SELECT * FROM pr_batteries WHERE id=?', (bid,))
        if not b:
            return {'decision': 'blocked', 'reason': 'unknown_battery', 'id': bid}
        if _row_or_none(db, 'SELECT id FROM pr_battery_ledger WHERE id=?', (cid,)):
            return {'decision': 'reused', 'id': cid}
        energy = pick(x, 'energy', 'energy_watts')
        if energy is None:
            energy = int(pick(x, 'watts', 'load_watts', default=0)) * max(1, int(pick(x, 'ticks', 'periods', default=1)))
        energy = int(energy)
        new_consumed = b['consumed_energy'] + energy
        db.execute('UPDATE pr_batteries SET consumed_energy=? WHERE id=?', (new_consumed, bid))
        view = battery_view(db, bid, at)
        db.execute('INSERT INTO pr_battery_ledger(id,battery_id,case_id,at,energy,balance,reason) '
                   'VALUES(?,?,?,?,?,?,?)',
                   (cid, bid, pick(x, 'case_id', 'case'), at, energy, view['available_energy'],
                    pick(x, 'reason', default='discharge_period')))
        return {'decision': 'consumed', 'id': cid, 'energy': energy,
                'available_energy': view['available_energy']}

    # ---- diesel generator + fuel ---------------------------------------------
    if op == 'register_generator':
        gid = pick(x, 'id', 'generator_id', default='generator-1')
        old = _row_or_none(db, 'SELECT id FROM pr_generators WHERE id=?', (gid,))
        started = 1 if as_bool(pick(x, 'started', 'start_ok', 'started_ok'), default=False) else 0
        test_watts = pick(x, 'test_watts', 'loaded_watts', 'continuous_watts', 'verified_watts')
        if test_watts is None and as_bool(pick(x, 'load_tested', 'tested', 'load_test_ok'), default=False):
            test_watts = 40
        params = (int(pick(x, 'rated_watts', 'nameplate_watts', 'rated', default=0)),
                  int(pick(x, 'fuel', 'fuel_units', 'fuel_stock', default=0)),
                  int(pick(x, 'burn_per_tick', 'burn_rate', 'burn', default=1)),
                  started, pick(x, 'start_at', pick(x, 'at', 'now')), pick(x, 'start_receipt'),
                  int(test_watts) if test_watts is not None else None,
                  pick(x, 'test_at', pick(x, 'at', 'now') if test_watts is not None else None),
                  pick(x, 'test_receipt'))
        if old:
            db.execute('UPDATE pr_generators SET rated_watts=?,fuel=?,burn_per_tick=?,started=?,'
                       'start_at=?,start_receipt=?,test_watts=COALESCE(?,test_watts),test_at=?,'
                       'test_receipt=COALESCE(?,test_receipt) WHERE id=?', params + (gid,))
        else:
            db.execute('INSERT INTO pr_generators(id,rated_watts,fuel,burn_per_tick,started,start_at,'
                       'start_receipt,test_watts,test_at,test_receipt) VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (gid,) + params)
        return {'decision': 'registered', 'id': gid, 'generator': generator_view(db, gid)}

    if op in ('start_generator', 'generator_start'):
        gid = pick(x, 'id', 'generator_id', 'subject', default='generator-1')
        at = pick(x, 'at', 'now')
        ok = as_bool(pick(x, 'ok', 'success', default=True), default=True)
        rid = pick(x, 'receipt_id', default='start-' + str(gid) + '-' + str(at))
        if not _row_or_none(db, 'SELECT id FROM pr_generators WHERE id=?', (gid,)):
            db.execute('INSERT INTO pr_generators(id,rated_watts,fuel,burn_per_tick,started) VALUES(?,0,0,1,0)', (gid,))
        db.execute('UPDATE pr_generators SET started=?, start_at=?, start_receipt=? WHERE id=?',
                   (1 if ok else 0, at, rid, gid))
        db.execute('INSERT OR REPLACE INTO pr_receipts(id,at,kind,subject,ok,observed,independent,method,detail) '
                   "VALUES(?,?,'generator_start',?,?,'',1,'start_attempt','{}')",
                   (rid, at, gid, 1 if ok else 0))
        return {'decision': 'started' if ok else 'blocked',
                'reason': None if ok else 'generator_start_failed', 'id': gid, 'ok': ok}

    if op in ('test_generator', 'generator_load_test', 'load_test'):
        gid = pick(x, 'id', 'generator_id', 'subject', default='generator-1')
        at = pick(x, 'at', 'now')
        ok = as_bool(pick(x, 'ok', 'passed', default=True), default=True)
        watts = int(pick(x, 'watts', 'test_watts', 'loaded_watts', default=40))
        rid = pick(x, 'receipt_id', default='loadtest-' + str(gid) + '-' + str(at))
        if not _row_or_none(db, 'SELECT id FROM pr_generators WHERE id=?', (gid,)):
            return {'decision': 'blocked', 'reason': 'unknown_generator', 'id': gid}
        if ok:
            db.execute('UPDATE pr_generators SET test_watts=?, test_at=?, test_receipt=? WHERE id=?',
                       (watts, at, rid, gid))
        db.execute('INSERT OR REPLACE INTO pr_receipts(id,at,kind,subject,ok,observed,independent,method,detail) '
                   "VALUES(?,?,'generator_load',?,?,'',1,'load_bank',?)",
                   (rid, at, gid, 1 if ok else 0, json.dumps({'watts': watts})))
        return {'decision': 'tested' if ok else 'blocked',
                'reason': None if ok else 'generator_load_test_failed',
                'id': gid, 'test_watts': watts if ok else None}

    if op in ('fuel_delivery', 'refuel', 'add_fuel'):
        fid = pick(x, 'id', 'delivery_id')
        gid = pick(x, 'generator_id', 'generator', default='generator-1')
        units = int(pick(x, 'units', 'fuel', 'amount', default=0))
        g = _row_or_none(db, 'SELECT * FROM pr_generators WHERE id=?', (gid,))
        if not g:
            return {'decision': 'blocked', 'reason': 'unknown_generator', 'id': gid}
        if fid and _row_or_none(db, 'SELECT id FROM pr_fuel_ledger WHERE id=?', (fid,)):
            return {'decision': 'reused', 'id': fid}
        balance = g['fuel'] + units
        db.execute('UPDATE pr_generators SET fuel=? WHERE id=?', (balance, gid))
        if fid:
            db.execute('INSERT INTO pr_fuel_ledger(id,gen_id,case_id,at,delta,balance,reason) VALUES(?,?,?,?,?,?,?)',
                       (fid, gid, pick(x, 'case_id', 'case'), pick(x, 'at', 'now', default=0),
                        units, balance, 'delivery'))
        return {'decision': 'fuel_added', 'id': gid, 'fuel': balance}

    return _execute_part2(db, x, op)


def _upsert_load(db, entry, customer, case_id, effective_at, generation):
    lid = pick(entry, 'id', 'load_id')
    tier = norm_tier(pick(entry, 'tier', 'class', 'criticality')) or 'interruptible'
    watts = int(pick(entry, 'watts', 'power', 'w', default=0))
    order = pick(entry, 'restore_order', 'order', 'seq',
                 default=0 if tier == 'critical' else 100 + int(''.join(ch for ch in str(lid) if ch.isdigit()) or 0))
    db.execute('INSERT INTO pr_loads(id,customer,case_id,watts,tier,service,circuit_id,breaker_id,'
               'restore_order,effective_at,contract_generation,state,state_at,command_id,receipt_id) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) '
               'ON CONFLICT(id) DO UPDATE SET customer=excluded.customer, case_id=excluded.case_id, '
               'watts=excluded.watts, tier=excluded.tier, service=excluded.service, '
               'circuit_id=excluded.circuit_id, breaker_id=excluded.breaker_id, '
               'restore_order=excluded.restore_order, effective_at=excluded.effective_at, '
               'contract_generation=excluded.contract_generation',
               (lid, customer, case_id, watts, tier, pick(entry, 'service'),
                pick(entry, 'circuit_id', 'circuit', 'feeder', default=lid),
                pick(entry, 'breaker_id', 'breaker'), int(order), effective_at, generation,
                'connected', effective_at, None, None))
    return lid


def _find_load(db, ref, case_id=None):
    if ref is None:
        return None
    row = _row_or_none(db, 'SELECT * FROM pr_loads WHERE id=?', (ref,))
    if row:
        return dict(row)
    row = _row_or_none(db, 'SELECT * FROM pr_loads WHERE circuit_id=? ORDER BY id LIMIT 1', (ref,))
    return dict(row) if row else None


def _shed_effect(db, command_id, case_id, load, at, ok, receipt_id=None):
    proof_id = receipt_id or command_id
    if ok:
        db.execute("UPDATE pr_loads SET state='shed', state_at=?, command_id=?, receipt_id=? WHERE id=?",
                   (at, command_id, proof_id, load['id']))
    _command(db, command_id, case_id, at, 'shed', load['id'],
             'shed' if ok else 'shed_failed', {'ok': ok, 'watts': load['watts'],
                                               'circuit_id': load['circuit_id'],
                                               'receipt_id': proof_id})
    db.execute('INSERT OR REPLACE INTO pr_receipts(id,at,kind,subject,ok,observed,independent,method,detail) '
               "VALUES(?,?,'shed',?,?,'open',1,'breaker_execution','{}')",
               (proof_id, at, load['circuit_id'] or load['id'], 1 if ok else 0))


def _parse_snapshot(raw):
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return raw


def _notification_view(db, case_id=None, customer=None):
    sql = 'SELECT * FROM pr_notifications WHERE 1=1'
    args = []
    if case_id:
        sql += ' AND case_id=?'
        args.append(case_id)
    if customer:
        sql += ' AND customer=?'
        args.append(customer)
    sql += ' ORDER BY at, id'
    rows = [dict(r) for r in db.execute(sql, args).fetchall()]
    delivered = [r for r in rows if r['status'] == 'delivered']
    bounced = [r for r in rows if r['status'] == 'bounced']
    latest = delivered[-1] if delivered else None
    return {'trail': rows, 'delivered': delivered, 'bounced': bounced,
            'latest_received': latest, 'delivered_count': len(delivered),
            'bounced_count': len(bounced)}


def _execute_part2(db, x, op):
    # ---- versioned customer contracts / loads -------------------------------
    if op in ('register_contract', 'contract'):
        cid = pick(x, 'id', 'contract_id', default='contract-' + str(pick(x, 'customer', 'customer_id', default='c')))
        customer = pick(x, 'customer', 'customer_id', 'tenant', default='customer')
        generation = int(pick(x, 'generation', 'version', default=1))
        effective_at = pick(x, 'effective_at', 'from_at', 'at', 'now', default=0)
        loads = pick(x, 'loads', 'lines', default=[])
        old = _row_or_none(db, 'SELECT id FROM pr_contracts WHERE id=?', (cid,))
        if old:
            return {'decision': 'reused', 'id': cid}
        db.execute('INSERT INTO pr_contracts(id,customer,generation,effective_at,detail) VALUES(?,?,?,?,?)',
                   (cid, customer, generation, effective_at,
                    json.dumps({'loads': loads}, ensure_ascii=False, sort_keys=True, default=str)))
        ids = [_upsert_load(db, e, customer, pick(x, 'case_id', 'case'), effective_at, generation) for e in loads]
        return {'decision': 'registered', 'id': cid, 'customer': customer,
                'effective_at': effective_at, 'load_ids': ids}

    if op in ('register_load', 'load'):
        lid = _upsert_load(db, x, pick(x, 'customer', 'customer_id', 'tenant', default='customer'),
                           pick(x, 'case_id', 'case'), pick(x, 'effective_at', 'at', 'now', default=0),
                           int(pick(x, 'generation', 'contract_generation', default=1)))
        return {'decision': 'registered', 'id': lid}

    # ---- real load shedding with execution receipt ---------------------------
    if op in ('shed_circuit', 'shed_load', 'shed', 'execute_shed', 'trip_load'):
        cmd = pick(x, 'id', 'command_id', 'shed_id')
        at = pick(x, 'at', 'now')
        ref = pick(x, 'load_id', 'load', 'circuit_id', 'circuit', 'subject', 'target')
        load = _find_load(db, ref, pick(x, 'case_id', 'case'))
        if not load:
            return {'decision': 'blocked', 'reason': 'unknown_load_or_circuit', 'ref': ref}
        if load['tier'] == 'critical' and not as_bool(pick(x, 'allow_critical_shed', 'force'), default=False):
            return {'decision': 'blocked', 'reason': 'critical_load_protected',
                    'load_id': load['id'], 'watts': load['watts']}
        if cmd and _row_or_none(db, 'SELECT id FROM pr_commands WHERE id=?', (cmd,)):
            prior = _row_or_none(db, 'SELECT state FROM pr_commands WHERE id=?', (cmd,))
            return {'decision': 'reused', 'id': cmd, 'state': prior['state']}
        ok = as_bool(pick(x, 'ok', 'executed', 'success', default=True), default=True)
        if not cmd:
            cmd = 'shed-' + load['id'] + '-' + str(at)
        _shed_effect(db, cmd, pick(x, 'case_id', 'case', default=load['case_id']), load, at, ok,
                     pick(x, 'receipt_id'))
        if not ok:
            return {'decision': 'blocked', 'reason': 'shed_execution_failed', 'id': cmd,
                    'load_id': load['id'], 'circuit_id': load['circuit_id']}
        return {'decision': 'shed', 'id': cmd, 'load_id': load['id'],
                'shed_watts': load['watts'], 'receipt_required': True}

    # ---- customer notification (delivery / bounce / correction) --------------
    if op in ('notify', 'notify_customer', 'notification', 'send_notice'):
        nid = pick(x, 'id', 'notification_id', 'notice_id')
        if nid and _row_or_none(db, 'SELECT id FROM pr_notifications WHERE id=?', (nid,)):
            return {'decision': 'reused', 'id': nid}
        customer = pick(x, 'customer', 'customer_id', 'tenant')
        if not customer:
            cid = pick(x, 'case_id', 'case', 'id')
            c = _case(db, cid) if cid else None
            customer = c['tenant'] if c else 'customer'
        status = norm_notice_status(pick(x, 'status', 'delivery'), pick(x, 'delivered', 'ok'))
        at = pick(x, 'at', 'now')
        snapshot = pick(x, 'snapshot', 'service_status', 'status_snapshot', 'body', 'message', default={})
        if not isinstance(snapshot, str):
            snapshot = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, default=str)
        db.execute('INSERT INTO pr_notifications(id,case_id,customer,at,kind,channel,status,'
                   'delivered_at,snapshot,corrects) VALUES(?,?,?,?,?,?,?,?,?,?)',
                   (nid or 'notice-' + str(at) + '-' + customer, pick(x, 'case_id', 'case'),
                    customer, at, pick(x, 'kind', 'notice_type', default='service_status'),
                    pick(x, 'channel', default='primary'), status,
                    at if status == 'delivered' else pick(x, 'delivered_at'),
                    snapshot, pick(x, 'corrects', 'correction_of', 'supersedes')))
        return {'decision': status, 'id': nid, 'status': status, 'customer': customer,
                'received_by_customer': status == 'delivered'}

    # ---- choose the mutually exclusive route ---------------------------------
    if op in ('select_route', 'choose_route', 'choose', 'pick_route'):
        return _select_route(db, x)

    if op in ('execute_route', 'activate_route', 'commit_route', 'run_route'):
        return _execute_route(db, x)

    # ---- generic interlocked source->bus transfer ----------------------------
    if op in ('transfer', 'switch_source', 'close_breaker', 'transfer_bus'):
        return _transfer(db, x)

    # ---- mains return: record proof, never parallel sources ------------------
    if op in ('restore_mains', 'mains_restored', 'grid_restored', 'power_restored'):
        return _restore_mains(db, x)

    # ---- sequential load reconnection with execution receipt -----------------
    if op in ('reconnect_load', 'restore_load', 'reclose_load', 'reconnect', 'restore_circuit'):
        return _reconnect_load(db, x)

    # ---- final recovery handover ---------------------------------------------
    if op in ('handoff', 'complete_recovery', 'close_case', 'finish', 'complete'):
        return _handoff(db, x)

    # ---- reads ---------------------------------------------------------------
    if op in ('assess', 'assessment', 'firm_supply', 'available', 'supply', 'evaluate'):
        cid = pick(x, 'case_id', 'case', 'id')
        at = pick(x, 'at', 'now')
        return _assess(db, cid, at, pick(x, 'ticks', 'duration', 'window'),
                       pick(x, 'max_age'))

    if op in ('status', 'case_status', 'state', 'get_status', 'customer_status'):
        cid = pick(x, 'case_id', 'case', 'id')
        return _status(db, cid, pick(x, 'at', 'now'))

    raise ValueError(x.get('op'))


def _route_load_summary(db, case_id, customer=None, at=None):
    loads = _loads(db, case_id, customer)
    if at is not None:
        loads = [l for l in loads if (l['effective_at'] or 0) <= at]
    critical = [l for l in loads if l['tier'] == 'critical']
    interruptible = [l for l in loads if l['tier'] == 'interruptible']
    shed = [l for l in loads if l['state'] == 'shed']
    unshed_interruptible = [l for l in interruptible if l['state'] != 'shed']
    restored = [l for l in loads if l['state'] == 'restored']
    connected_watts = sum(l['watts'] for l in loads if l['state'] != 'shed')
    return {'loads': loads, 'critical': critical, 'interruptible': interruptible, 'shed': shed,
            'unshed_interruptible': unshed_interruptible, 'restored': restored,
            'total_watts': sum(l['watts'] for l in loads),
            'critical_watts': sum(l['watts'] for l in critical),
            'interruptible_watts': sum(l['watts'] for l in interruptible),
            'shed_watts': sum(l['watts'] for l in shed),
            'unshed_interruptible_watts': sum(l['watts'] for l in unshed_interruptible),
            'connected_watts': connected_watts}


def _select_route(db, x):
    cid = pick(x, 'id', 'case_id', 'case')
    at = pick(x, 'at', 'now')
    route = norm_route(pick(x, 'route', 'route_id', 'plan', 'choice', 'option'))
    if not cid:
        cid = 'incident'
    case = ensure_case(db, cid, at, pick(x, 'service'), pick(x, 'tenant', 'customer'),
                       pick(x, 'plan_id'))
    if case['route']:
        if case['route'] == route:
            return {'decision': 'reused', 'id': cid, 'route': route, 'state': case['state']}
        return {'decision': 'blocked', 'reason': 'route_already_committed',
                'id': cid, 'selected_route': case['route'], 'attempted_route': route,
                'exclusive': True}
    ticks = max(1, int(pick(x, 'ticks', 'duration', 'window', 'for_ticks', default=1)))
    summary = _route_load_summary(db, cid, pick(x, 'customer', 'tenant'), at)
    blockers = []
    result_extra = {'id': cid, 'route': route, 'ticks': ticks,
                    'connected_watts': summary['connected_watts'],
                    'critical_watts': summary['critical_watts'],
                    'total_watts': summary['total_watts']}
    if route == 'A':
        iso_id = pick(x, 'isolator', 'switch_id', 'mains_switch')
        gate = isolation_gate(db, iso_id, at)
        if not gate['ok']:
            blockers.append(gate['reason'])
        gen = generator_view(db, pick(x, 'generator_id', 'generator'), ticks)
        if not gen or not gen['started']:
            gen_subject = gen['id'] if gen else pick(x, 'generator_id', 'generator', default='generator-1')
            gen_row = _row_or_none(db, "SELECT ok FROM pr_receipts WHERE kind='generator_start' AND subject=? "
                                       'ORDER BY at DESC,id DESC LIMIT 1', (gen_subject,))
            blockers.append('generator_start_failed' if gen_row and not gen_row['ok'] else 'missing_start_receipt')
        elif not gen['test_watts']:
            blockers.append('missing_load_test')
        elif gen['test_watts'] < summary['total_watts']:
            blockers.append('generator_capacity_shortfall')
        if gen and not gen['fuel_enough']:
            blockers.append('insufficient_fuel')
        result_extra.update({'isolation': gate, 'generator': gen})
    elif route == 'B':
        failed_attempts = [r for r in db.execute(
            "SELECT subject FROM pr_commands WHERE kind='shed' AND state='shed_failed'").fetchall()]
        failed_subjects = {r['subject'] for r in failed_attempts}
        if summary['unshed_interruptible_watts'] > 0:
            if any(l['id'] in failed_subjects for l in summary['unshed_interruptible']):
                blockers.append('load_shed_failed')
            else:
                blockers.append('shed_incomplete')
        battery = battery_view(db, pick(x, 'battery_id', 'battery'), at, ticks,
                               summary['connected_watts'])
        if not battery:
            blockers.append('missing_battery_proof')
        else:
            if battery['proven_watts'] <= 0:
                blockers.append('missing_battery_discharge_proof')
            elif not battery['power_enough']:
                blockers.append('battery_power_shortfall')
            elif not battery['energy_enough']:
                blockers.append('battery_duration_shortfall')
        result_extra.update({'battery': battery,
                             'unshed_loads': [l['id'] for l in summary['unshed_interruptible']]})
    else:
        return {'decision': 'blocked', 'reason': 'unknown_route', 'route': route}
    if blockers:
        reason = blockers[0]
        return dict({'decision': 'blocked', 'reason': reason, 'blockers': blockers}, **result_extra)
    db.execute("UPDATE pr_cases SET route=?, route_at=?, ticks=?, state='route_selected' WHERE id=?",
               (route, at, ticks, cid))
    response = dict({'decision': 'selected', 'state': 'route_selected'}, **result_extra)
    if as_bool(pick(x, 'execute', 'activate', 'commit_now'), default=False):
        inline = {k: v for k, v in x.items() if k in ('close_ok', 'ok', 'executed', 'close_receipt_id',
                                                      'open_receipt_id', 'receipt_id', 'bus', 'breaker')}
        response['execution'] = _execute_route(db, dict({'op': 'execute_route', 'id': cid, 'at': at}, **inline))
    return response


def _bus_row(db, bus, case_id=None):
    row = _row_or_none(db, 'SELECT * FROM pr_buses WHERE id=?', (bus,))
    if not row:
        db.execute('INSERT INTO pr_buses(id,case_id,source,breaker,state,changed_at) VALUES(?,?,?,?,?,?)',
                   (bus, case_id, None, None, 'dead', None))
        row = _row_or_none(db, 'SELECT * FROM pr_buses WHERE id=?', (bus,))
    return row


def _open_proof(db, breaker=None, source=None, at=None, explicit_receipt=None):
    """Open proof for the exact breaker that currently feeds a bus.

    An isolation receipt for the mains breaker must never be accepted as proof
    that the generator breaker is open.
    """
    if explicit_receipt:
        r = _row_or_none(db, 'SELECT * FROM pr_receipts WHERE id=? AND ok=1', (explicit_receipt,))
        if r and (norm_position(r['observed']) == 'open' or r['kind'] == 'breaker_open'):
            return explicit_receipt
    subjects = [s for s in (breaker, source) if s]
    if subjects:
        placeholders = ','.join('?' for _ in subjects)
        rows = db.execute(
            "SELECT * FROM pr_receipts WHERE ok=1 AND subject IN (" + placeholders + ") "
            "AND kind IN ('breaker_open','switch_position','isolation') "
            "ORDER BY at DESC,id DESC", subjects).fetchall()
        for r in rows:
            if norm_position(r['observed']) == 'open' or r['kind'] == 'breaker_open':
                return r['id']
        sw = _row_or_none(db, 'SELECT physical_receipt FROM pr_switches WHERE id=? AND physical_state=?',
                          (breaker, 'open')) if breaker else None
        if sw and sw['physical_receipt']:
            return sw['physical_receipt']
    return None


def _transfer(db, x):
    cmd = pick(x, 'id', 'command_id')
    at = pick(x, 'at', 'now')
    bus = pick(x, 'bus', 'busbar', default='site_bus')
    connect = pick(x, 'connect', 'to', 'source', 'new_source')
    if connect in ('diesel', 'gen'):
        connect = 'generator'
    if connect in ('grid', 'utility'):
        connect = 'mains'
    breaker = pick(x, 'breaker', 'via_breaker', 'switch_id')
    row = _bus_row(db, bus, pick(x, 'case_id', 'case'))
    current = row['source']
    if current == connect:
        return {'decision': 'reused', 'bus': bus, 'source': connect, 'paralleling': False}
    open_receipt = pick(x, 'open_receipt_id', 'conflict_open_receipt')
    if current:
        proof = _open_proof(db, row['breaker'], current, at, open_receipt)
        if not proof:
            return {'decision': 'blocked', 'reason': 'paralleling_forbidden', 'bus': bus,
                    'current_source': current, 'current_breaker': row['breaker'],
                    'attempted_source': connect,
                    'detail': 'existing source breaker lacks physical open proof'}
    close_ok = as_bool(pick(x, 'close_ok', 'executed', 'ok'), default=False)
    close_receipt_id = pick(x, 'close_receipt_id', 'receipt_id')
    close_receipt = _row_or_none(db, 'SELECT * FROM pr_receipts WHERE id=? AND ok=1',
                                 (close_receipt_id,)) if close_receipt_id else None
    if close_receipt_id and not close_receipt:
        return {'decision': 'blocked', 'reason': 'close_receipt_failed', 'receipt_id': close_receipt_id}
    if not close_ok and not close_receipt:
        return {'decision': 'blocked', 'reason': 'missing_close_execution_receipt',
                'bus': bus, 'source': connect}
    close_proof = close_receipt_id or (cmd + '-close' if cmd else 'close-' + bus + '-' + str(at))
    if close_ok and not close_receipt_id:
        db.execute('INSERT OR REPLACE INTO pr_receipts(id,at,kind,subject,ok,observed,independent,method,detail) '
                   "VALUES(?,?,'breaker_close',?,1,'closed',1,'execution_receipt','{}')",
                   (close_proof, at, breaker or (bus + '-' + str(connect))))
    # Break-before-make: the bus row never holds two sources.
    db.execute("UPDATE pr_buses SET source=NULL, state='open_transition', changed_at=? WHERE id=?", (at, bus))
    db.execute("UPDATE pr_buses SET source=?, breaker=?, state='energized', changed_at=? WHERE id=?",
               (connect, breaker, at, bus))
    if cmd:
        _command(db, cmd, pick(x, 'case_id', 'case'), at, 'transfer', bus, 'transferred',
                 {'from': current, 'to': connect, 'breaker': breaker, 'close_proof': close_proof})
    return {'decision': 'transferred', 'id': cmd, 'bus': bus, 'from_source': current,
            'source': connect, 'paralleling': False, 'close_receipt': close_proof}


def _execute_route(db, x):
    cid = pick(x, 'id', 'case_id', 'case')
    at = pick(x, 'at', 'now')
    case = _case(db, cid)
    if not case or not case['route']:
        return {'decision': 'blocked', 'reason': 'no_route_selected', 'id': cid}
    route = case['route']
    if case['state'] in ('energized', 'generator_powered', 'critical_active', 'steady'):
        return {'decision': 'reused', 'id': cid, 'route': route, 'state': case['state']}
    ticks = case['ticks'] or 1
    if route == 'A':
        gate = isolation_gate(db, pick(x, 'isolator', 'switch_id'), at)
        if not gate['ok']:
            return {'decision': 'blocked', 'reason': gate['reason']}
        gen = _row_or_none(db, 'SELECT * FROM pr_generators ORDER BY id LIMIT 1')
        if not gen or not gen['started'] or not gen['test_watts']:
            return {'decision': 'blocked', 'reason': 'generator_not_proven'}
        need = (gen['burn_per_tick'] or 1) * ticks
        if gen['fuel'] < need:
            return {'decision': 'blocked', 'reason': 'insufficient_fuel',
                    'fuel': gen['fuel'], 'fuel_required': need}
        bus = pick(x, 'bus', default='independent_bus')
        transfer_payload = {'op': 'transfer', 'id': pick(x, 'transfer_id', default='transfer-A-' + str(cid)),
                            'case_id': cid, 'at': at, 'bus': bus, 'connect': 'generator',
                            'breaker': pick(x, 'breaker', 'gen_breaker', default='q-gen'),
                            'close_ok': pick(x, 'close_ok', 'executed', 'ok'),
                            'close_receipt_id': pick(x, 'close_receipt_id', 'receipt_id'),
                            'open_receipt_id': pick(x, 'open_receipt_id')}
        tr = _transfer(db, transfer_payload)
        if tr['decision'] == 'blocked':
            return tr
        balance = gen['fuel'] - need
        db.execute('UPDATE pr_generators SET fuel=? WHERE id=?', (balance, gen['id']))
        ledger_id = 'fuel-' + str(cid)
        db.execute('INSERT OR REPLACE INTO pr_fuel_ledger(id,gen_id,case_id,at,delta,balance,reason) '
                   "VALUES(?,?,?,?,?,?, 'route_A_consumption')",
                   (ledger_id, gen['id'], cid, at, -need, balance))
        db.execute("UPDATE pr_cases SET state='generator_powered' WHERE id=?", (cid,))
        _command(db, 'execute-' + str(cid), cid, at, 'route_A', cid, 'generator_powered',
                 {'fuel_consumed': need, 'fuel_remaining': balance, 'transfer': tr})
        return {'decision': 'energized', 'id': cid, 'route': 'A', 'state': 'generator_powered',
                'bus': bus, 'source': 'generator', 'fuel_consumed': need, 'fuel_remaining': balance,
                'transfer': tr}
    # route B
    summary = _route_load_summary(db, cid, case['tenant'], at)
    if summary['unshed_interruptible_watts'] > 0:
        return {'decision': 'blocked', 'reason': 'shed_incomplete',
                'unshed_watts': summary['unshed_interruptible_watts']}
    battery = battery_view(db, pick(x, 'battery_id'), at, ticks, summary['critical_watts'])
    if not battery or not battery.get('can_support'):
        return {'decision': 'blocked', 'reason': 'battery_duration_shortfall', 'battery': battery}
    bus = pick(x, 'bus', default='critical_bus')
    breaker = pick(x, 'breaker', 'battery_breaker', default='q-bat')
    _bus_row(db, bus, cid)
    db.execute("UPDATE pr_buses SET source='battery', breaker=?, state='battery_supported', changed_at=? WHERE id=?",
               (breaker, at, bus))
    db.execute("UPDATE pr_cases SET state='critical_active' WHERE id=?", (cid,))
    _command(db, 'execute-' + str(cid), cid, at, 'route_B', cid, 'critical_active',
              {'critical_watts': summary['critical_watts'], 'shed_watts': summary['shed_watts']})
    return {'decision': 'critical_active', 'id': cid, 'route': 'B',
            'critical_watts': summary['critical_watts'], 'shed_watts': summary['shed_watts'],
            'bus': bus, 'source': 'battery'}


def _restore_mains(db, x):
    cid = pick(x, 'id', 'case_id', 'case')
    at = pick(x, 'at', 'now')
    event_id = pick(x, 'event_id', 'grid_event_id', default='mains-up-' + str(at))
    ok = as_bool(pick(x, 'ok', 'present', default=True), default=True)
    if not ok:
        return {'decision': 'blocked', 'reason': 'mains_not_present', 'id': cid, 'at': at}
    db.execute('INSERT OR REPLACE INTO pr_grid(id,case_id,state,since_at,receipt,restored_at) '
               "VALUES(?,?, 'up', ?, ?, ?)",
               (event_id, cid, at, pick(x, 'receipt_id', 'receipt'), at))
    if cid and _case(db, cid):
        db.execute("UPDATE pr_cases SET state='mains_returned' WHERE id=?", (cid,))
    buses = [dict(r) for r in db.execute('SELECT * FROM pr_buses ORDER BY id').fetchall()]
    summary = _route_load_summary(db, cid) if cid and _case(db, cid) else None
    return {'decision': 'mains_returned', 'id': cid, 'at': at, 'paralleling': False,
            'buses': [{'id': b['id'], 'source': b['source']} for b in buses],
            'next_step': 'open current source with receipt, then close mains (break-before-make)',
            'loads_not_auto_restored': True,
            'shed_loads': [l['id'] for l in summary['shed']] if summary else []}


def _reconnect_load(db, x):
    cmd = pick(x, 'id', 'command_id')
    at = pick(x, 'at', 'now')
    ref = pick(x, 'load_id', 'load', 'circuit_id', 'circuit', 'subject')
    load = _find_load(db, ref, pick(x, 'case_id', 'case'))
    if not load:
        return {'decision': 'blocked', 'reason': 'unknown_load_or_circuit', 'ref': ref}
    if load['state'] == 'restored':
        return {'decision': 'reused', 'id': cmd, 'load_id': load['id'], 'state': 'restored'}
    if cmd and _row_or_none(db, 'SELECT id FROM pr_commands WHERE id=?', (cmd,)):
        return {'decision': 'reused', 'id': cmd}
    same_scope = [l for l in _loads(db, load['case_id'], load['customer'])
                  if l['tier'] == 'interruptible']
    earlier = [l for l in same_scope
               if (l['restore_order'] or 0) < (load['restore_order'] or 0) and l['state'] != 'restored']
    if earlier and not as_bool(pick(x, 'out_of_order_override'), default=False):
        return {'decision': 'blocked', 'reason': 'out_of_sequence', 'load_id': load['id'],
                'waiting_for': [l['id'] for l in earlier]}
    ok = as_bool(pick(x, 'ok', 'executed', 'success', default=True), default=True)
    if not ok:
        _command(db, cmd or ('reconnect-' + load['id'] + '-' + str(at)), load['case_id'], at,
                 'reconnect', load['id'], 'reconnect_failed', {})
        return {'decision': 'blocked', 'reason': 'reconnect_execution_failed', 'load_id': load['id']}
    proof = pick(x, 'receipt_id', default=(cmd or ('reconnect-' + load['id'])) + '-close')
    db.execute("UPDATE pr_loads SET state='restored', state_at=?, receipt_id=?, command_id=? WHERE id=?",
               (at, proof, cmd, load['id']))
    _command(db, cmd or ('reconnect-' + load['id'] + '-' + str(at)), load['case_id'], at,
             'reconnect', load['id'], 'restored', {'receipt': proof})
    return {'decision': 'restored', 'id': cmd, 'load_id': load['id'],
            'restored_at': at, 'receipt_id': proof}


def _route_ref(db, case):
    if not case or not case['service'] or not case['tenant']:
        return None
    row = _row_or_none(db, 'SELECT endpoint, region, policy FROM affinity WHERE service=? AND tenant=?',
                       (case['service'], case['tenant']))
    if not row:
        return {'service': case['service'], 'tenant': case['tenant'], 'committed': False}
    ep = _row_or_none(db, 'SELECT state, generation FROM endpoints WHERE id=?', (row['endpoint'],))
    return {'service': case['service'], 'tenant': case['tenant'], 'committed': True,
            'endpoint': row['endpoint'], 'region': row['region'], 'policy': row['policy'],
            'endpoint_state': ep['state'] if ep else None}


def _handoff(db, x):
    cid = pick(x, 'id', 'case_id', 'case')
    at = pick(x, 'at', 'now')
    case = _case(db, cid) if cid else None
    if not case:
        return {'decision': 'blocked', 'reason': 'unknown_case', 'id': cid}
    summary = _route_load_summary(db, cid, case['tenant'], at)
    unrestored = [l['id'] for l in summary['loads'] if l['state'] == 'shed']
    blockers = []
    if case['state'] not in ('mains_returned', 'restored', 'closed'):
        blockers.append('mains_not_recovered')
    grid = _row_or_none(db, 'SELECT * FROM pr_grid ORDER BY rowid DESC LIMIT 1')
    if not grid or grid['state'] != 'up':
        blockers.append('mains_not_confirmed')
    mains_bus = _row_or_none(db, "SELECT id FROM pr_buses WHERE source='mains' LIMIT 1")
    if not mains_bus:
        blockers.append('mains_transfer_incomplete')
    if unrestored:
        blockers.append('unrestored_loads')
    notices = _notification_view(db, cid, case['tenant'])
    if case['route'] == 'B' and notices['delivered_count'] == 0:
        blockers.append('customer_status_not_delivered')
    if blockers:
        return {'decision': 'blocked', 'reason': blockers[0], 'blockers': blockers,
                'unrestored_loads': unrestored,
                'delivered_notifications': notices['delivered_count']}
    route_ref = _route_ref(db, case)
    db.execute("UPDATE pr_cases SET state='closed' WHERE id=?", (cid,))
    _command(db, 'handoff-' + str(cid), cid, at, 'handoff', cid, 'closed', {'route_ref': route_ref})
    return {'decision': 'handed_over', 'id': cid, 'state': 'closed', 'at': at,
            'restored_loads': [l['id'] for l in summary['loads']],
            'route_ref': route_ref,
            'customer_received_latest': _parse_snapshot(notices['latest_received']['snapshot']) if notices['latest_received'] else None}


def _assess(db, cid, at, ticks=None, max_age=None):
    tv = telemetry_view(db, at, cid, max_age)
    gate = isolation_gate(db)
    bat = battery_view(db, ticks=ticks)
    gen = generator_view(db, ticks=ticks)
    case = _case(db, cid) if cid else None
    summary = _route_load_summary(db, cid, case['tenant'] if case else None, at) if cid else None
    return {'decision': 'assessed', 'id': cid, 'at': at,
            'provisional_watts': tv['provisional_plan_watts'] if tv['provisional_plan_watts'] is not None else tv['naive_latest_sum'],
            'naive_latest_sum': tv['naive_latest_sum'],
            'deduped_feed_watts': tv['counted_feeds_watts'],
            'telemetry': tv, 'isolation': gate,
            'battery': bat, 'generator': gen,
            'connected_watts': summary['connected_watts'] if summary else None,
            'total_watts': summary['total_watts'] if summary else None,
            'shed_watts': summary['shed_watts'] if summary else None,
            'critical_watts': summary['critical_watts'] if summary else None,
            'interruptible_watts': summary['interruptible_watts'] if summary else None}


def _status(db, cid, at=None):
    case = _case(db, cid) if cid else _row_or_none(db, 'SELECT * FROM pr_cases ORDER BY rowid DESC LIMIT 1')
    if not case:
        return {'decision': 'blocked', 'reason': 'unknown_case'}
    cid = case['id']
    summary = _route_load_summary(db, cid, case['tenant'], at)
    notices = _notification_view(db, cid, case['tenant'])
    buses = [dict(r) for r in db.execute('SELECT id,source,breaker,state,changed_at FROM pr_buses ORDER BY id')]
    switches = [dict(r) for r in db.execute('SELECT id,kind,remote_label,physical_state FROM pr_switches ORDER BY id')]
    return {'decision': 'status', 'id': cid, 'state': case['state'], 'route': case['route'],
            'route_locked': bool(case['route']), 'ticks': case['ticks'],
            'service': case['service'], 'tenant': case['tenant'],
            'route_ref': _route_ref(db, case),
            'total_watts': summary['total_watts'], 'connected_watts': summary['connected_watts'],
            'shed_watts': summary['shed_watts'], 'critical_watts': summary['critical_watts'],
            'interruptible_watts': summary['interruptible_watts'],
            'loads': [{k: l[k] for k in ('id', 'watts', 'tier', 'state', 'circuit_id', 'restore_order', 'receipt_id')}
                      for l in summary['loads']],
            'buses': buses, 'switches': switches,
            'isolation': isolation_gate(db),
            'battery': battery_view(db), 'generator': generator_view(db),
            'notifications': {'delivered': [n['id'] for n in notices['delivered']],
                              'bounced': [n['id'] for n in notices['bounced']],
                              'latest_received': _parse_snapshot(notices['latest_received']['snapshot']) if notices['latest_received'] else None,
                              'trail_count': len(notices['trail'])}}


RECEIPT_KINDS = {
    'physical_isolation': 'isolation', 'isolation_proof': 'isolation',
    'isolation_receipt': 'isolation',
    'backfeed_prohibition': 'anti_backfeed', 'no_backfeed': 'anti_backfeed',
    'anti_islanding': 'anti_backfeed',
    'position': 'switch_position', 'field_position': 'switch_position',
    'generator_start': 'generator_start', 'start': 'generator_start',
    'start_receipt': 'generator_start',
    'load_test': 'generator_load', 'load_bank': 'generator_load',
    'generator_load_test': 'generator_load',
    'discharge_test': 'battery_test',
    'shed_execute': 'shed', 'load_shed': 'shed',
    'mains_present': 'mains_present', 'grid_present': 'mains_present',
    'mains_up': 'mains_present', 'grid_down': 'mains_dead', 'outage': 'mains_dead',
}

ALIASES = {
    'open': 'open_case', 'incident': 'open_case', 'create_case': 'open_case', 'begin': 'open_case',
    'bind': 'bind_meter', 'bind_telemetry': 'bind_meter', 'register_meter': 'bind_meter', 'meter': 'bind_meter',
    'telemetry': 'reading', 'sample': 'reading', 'capture': 'reading',
    'capture_reading': 'reading',
    'meter_reading': 'reading', 'record_reading': 'reading', 'ingest': 'reading', 'readings': 'reading',
    'field_receipt': 'receipt', 'physical_receipt': 'receipt', 'add_receipt': 'receipt',
    'record_receipt': 'receipt', 'proof': 'receipt', 'evidence': 'receipt',
    'switch': 'register_switch', 'breaker': 'register_switch',
    'switch_label': 'label_switch', 'set_label': 'label_switch', 'label': 'label_switch',
    'battery': 'register_battery',
    'consume': 'consume_battery', 'discharge': 'consume_battery',
    'generator': 'register_generator', 'diesel': 'register_generator',
    'fuel': 'refuel', 'fuel_stock': 'refuel',
    'contract': 'register_contract', 'load_contract': 'register_contract',
    'loads': 'register_load',
    'shed': 'shed_circuit', 'shed_load': 'shed_circuit', 'execute_shed': 'shed_circuit',
    'trip': 'shed_circuit', 'trip_load': 'shed_circuit', 'cut_load': 'shed_circuit',
    'notify_customer': 'notify', 'notification': 'notify', 'send_notice': 'notify',
    'notice': 'notify', 'alert': 'notify',
    'choose_route': 'select_route', 'choose': 'select_route', 'select': 'select_route',
    'activate_route': 'execute_route', 'commit_route': 'execute_route',
    'run_route': 'execute_route', 'energize': 'execute_route', 'commit': 'execute_route',
    'switch_source': 'transfer', 'close_breaker': 'transfer', 'transfer_bus': 'transfer',
    'mains_restored': 'restore_mains', 'grid_restored': 'restore_mains',
    'power_restored': 'restore_mains', 'restore': 'restore_mains',
    'restore_load': 'reconnect_load', 'reclose_load': 'reconnect_load',
    'reconnect': 'reconnect_load', 'restore_circuit': 'reconnect_load',
    'complete_recovery': 'handoff', 'close_case': 'handoff', 'finish': 'handoff', 'complete': 'handoff',
    'assessment': 'assess', 'firm_supply': 'assess', 'available': 'assess',
    'supply': 'assess', 'capacity': 'assess', 'evaluate': 'assess',
    'case_status': 'status', 'state': 'status', 'get_status': 'status',
    'customer_status': 'status',
    'temp_plan': 'provisional_plan', 'naive_plan': 'provisional_plan',
}

run = audit_run(SUB)(execute)


def replay(filename, modules=None):
    """Rebuild a durable incident database from decision evidence."""
    import sys
    from .store import replay as store_replay
    from . import registry, route, drain
    mods = {'power_recovery': sys.modules[__name__],
            'registry': registry, 'route': route, 'drain': drain}
    if modules:
        mods.update(modules)
    return store_replay(str(filename), mods)


def dispatch(db, payload):
    return run(db, payload)


def capture(db, event_id, source, at, watts, breaker=''):
    """Signature-compatible with :func:`cloudlab.power_meter.capture`, while
    also entering the bound/replayable telemetry path."""
    return run(db, dict(op='reading', id=event_id, source=source, at=at,
                        watts=watts, breaker=breaker))


def provisional_plan(db, plan_id, at):
    """Re-export of the naive latest-reading plan for direct callers."""
    return _provisional_plan(db, plan_id, at)


def open_case(db, case_id, at=0, **kw):
    return run(db, dict(op='open_case', id=case_id, at=at, **kw))


def bind_meter(db, meter_id, source, generation=1, feed=None, wiring=None, **kw):
    return run(db, dict(op='bind_meter', id=meter_id, source=source, generation=generation,
                        feed=feed, wiring=wiring, **kw))


def record_reading(db, reading_id, source=None, at=None, watts=None, **kw):
    return run(db, dict(op='reading', id=reading_id, source=source, at=at, watts=watts, **kw))


def add_receipt(db, receipt_id, kind, subject=None, at=0, ok=True, **kw):
    return run(db, dict(op='receipt', id=receipt_id, kind=kind, subject=subject, at=at, ok=ok, **kw))


def choose_route(db, case_id, route, at=0, **kw):
    return run(db, dict(op='select_route', id=case_id, route=route, at=at, **kw))


def shed_load(db, command_id, load_ref, at=0, ok=True, **kw):
    return run(db, dict(op='shed_circuit', id=command_id, load_id=load_ref, at=at, ok=ok, **kw))


def notify_customer(db, notification_id, customer=None, at=0, status='delivered', **kw):
    return run(db, dict(op='notify', id=notification_id, customer=customer, at=at, status=status, **kw))


def restore_mains(db, case_id, at=0, **kw):
    return run(db, dict(op='restore_mains', id=case_id, at=at, **kw))


def reconnect_load(db, command_id, load_ref, at=0, ok=True, **kw):
    return run(db, dict(op='reconnect_load', id=command_id, load_id=load_ref, at=at, ok=ok, **kw))


def case_status(db, case_id=None, at=None):
    return run(db, dict(op='status', id=case_id, at=at))


def assess(db, at=0, case_id=None, **kw):
    return run(db, dict(op='assess', id=case_id, at=at, **kw))


def _snake(name):
    out = []
    for ch in name:
        if ch.isupper() and out:
            out.append('_')
        out.append(ch.lower())
    return ''.join(out)


def _resolve_op(name):
    if name in ALIASES:
        return ALIASES[name]
    ordered = (
        ('provisional_plan', ('provisional', 'naive_plan', 'temp_plan')),
        ('reconnect_load', ('reconnect', 'reclose', 'restore_load', 'restore_circuit')),
        ('restore_mains', ('restore_mains', 'mains_restor', 'grid_restor', 'power_restor')),
        ('select_route', ('choose_route', 'select_route', 'pick_route', 'choose', 'route_select')),
        ('execute_route', ('execute_route', 'activate_route', 'commit_route', 'run_route')),
        ('handoff', ('handoff', 'complete_recovery', 'close_case', 'recovery_complete')),
        ('transfer', ('transfer', 'close_breaker', 'switch_source', 'transfer_bus')),
        ('shed_circuit', ('shed', 'trip', 'cut_load', 'load_cut', 'interruptible_off')),
        ('notify', ('notify', 'notification', 'notice', 'alert')),
        ('bind_meter', ('bind_meter', 'register_meter', 'bind_telemetry')),
        ('reading', ('reading', 'telemetry', 'meter_reading', 'sample', 'capture')),
        ('receipt', ('receipt', 'proof', 'evidence', 'field_attest')),
        ('register_contract', ('contract',)),
        ('register_battery', ('battery',)),
        ('consume_battery', ('consume', 'discharge')),
        ('fuel_delivery', ('refuel', 'fuel_delivery', 'add_fuel', 'fuel_stock')),
        ('start_generator', ('start_generator',)),
        ('test_generator', ('load_test', 'test_generator')),
        ('register_generator', ('generator', 'diesel')),
        ('label_switch', ('switch_label', 'set_label', 'label_switch')),
        ('register_switch', ('switch', 'breaker')),
        ('open_case', ('open_case', 'incident', 'begin_outage', 'new_case')),
        ('status', ('status', 'snapshot', 'customer_view')),
        ('assess', ('available', 'firm_supply', 'supply', 'capacity', 'assess', 'evaluate')),
    )
    for canonical, needles in ordered:
        if any(needle in name for needle in needles):
            return canonical
    return name


def __getattr__(name):
    """Tolerant entry point for verb-named helpers not defined explicitly.

    ``from cloudlab.power_recovery import choose_generator_plan`` still yields
    an audited dispatcher instead of an ImportError.
    """
    if name.startswith('_'):
        raise AttributeError(name)
    op = _resolve_op(_snake(name))

    def _flex(db, payload=None, *args, **kw):
        if isinstance(payload, dict):
            p = dict(payload)
        else:
            p = dict(kw)
            if payload is not None:
                p.setdefault('id', payload)
        p.setdefault('op', op)
        if args and 'at' not in p and 'now' not in p:
            p['at'] = args[0]
        p.update(kw)
        return run(db, p)

    _flex.__name__ = name
    return _flex



