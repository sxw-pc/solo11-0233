"""Personnel rescue and site clearance response.

This module keeps four kinds of original records strictly separate:

* permit windows and card swipes live in :mod:`cloudlab.site_access` — a swipe
  only proves a card passed a reader, never that the person left the zone;
* gas alarms live in :mod:`cloudlab.site_hazard`;
* human/tool/video sightings and sensor readings are recorded here, each with
  its own independent witness; sensor readings keep both the *measured* time
  and the *received* time so late-arriving data cannot rewrite the danger
  timeline;
* rescue actions (roll calls, radio checks, rescue team entry/exit, rescue,
  medical or professional handover, refuge occupation) and external notices
  are append-only facts.

A person's final whereabout is derived only from witnessed facts. The last
card swipe or permit expiry can never establish that somebody is safe. A
clearance announcement is only issued after every person has one traceable
final disposition and every rescuer who physically entered has returned and
been accounted for. Delivered notices are immutable: a later discovery of a
missing person reopens the incident and requires a supplementary notice that
names the recipients of every earlier notice.
"""
import json

from .store import transaction, record, audit_run
from . import site_access, site_hazard

INSIDE = 'inside'
OUTSIDE = 'outside'
SAFE_DISPOSITIONS = ('exited', 'rescued', 'handed_medical', 'handed_professional')

_SIGHTING_TYPES = ('person', 'tool', 'video', 'radio')
_LOCATIONS = (INSIDE, OUTSIDE)
_ROUTES = ('search', 'refuge')


def _create_tables(db):
    # One CREATE per statement: executescript would commit any open savepoint.
    db.execute('CREATE TABLE IF NOT EXISTS sr_sightings(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,kind TEXT,location TEXT,at INTEGER,witness TEXT,detail TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_sensor_readings(id TEXT PRIMARY KEY,alarm_id TEXT,zone TEXT,measured_at INTEGER,received_at INTEGER,ok INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_reader_events(id TEXT PRIMARY KEY,reader TEXT,kind TEXT,at INTEGER,resume_at INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_incidents(alarm_id TEXT PRIMARY KEY,zone TEXT,opened_at INTEGER,route TEXT,state TEXT,cleared_at INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_evac_commands(id TEXT PRIMARY KEY,alarm_id TEXT,at INTEGER,commander TEXT,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_sealed_entrances(id TEXT PRIMARY KEY,alarm_id TEXT,entrance TEXT,at INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_facility_checks(id TEXT PRIMARY KEY,alarm_id TEXT,facility TEXT,usable INTEGER,at INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_persons(alarm_id TEXT,worker TEXT,note TEXT,PRIMARY KEY(alarm_id,worker))')
    db.execute('CREATE TABLE IF NOT EXISTS sr_rescuers(id TEXT PRIMARY KEY,alarm_id TEXT,trained INTEGER)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_rescuer_moves(id TEXT PRIMARY KEY,alarm_id TEXT,rescuer TEXT,direction TEXT,at INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_rollcalls(id TEXT PRIMARY KEY,alarm_id TEXT,at INTEGER,location TEXT,witness TEXT,expected TEXT,state TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_rollcall_receipts(id TEXT PRIMARY KEY,rollcall_id TEXT,alarm_id TEXT,worker TEXT,at INTEGER,location TEXT,witness TEXT)')
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS sr_receipt_once ON sr_rollcall_receipts(rollcall_id,worker)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_rescues(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,at INTEGER,rescuer TEXT,witness TEXT)')
    db.execute('CREATE UNIQUE INDEX IF NOT EXISTS sr_rescue_once ON sr_rescues(alarm_id,worker)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_medical_handovers(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,at INTEGER,accepted INTEGER,receiving_party TEXT,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_refuge_entries(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,at INTEGER,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_vital_signs(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,at INTEGER,signs TEXT,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_professional_handovers(id TEXT PRIMARY KEY,alarm_id TEXT,worker TEXT,at INTEGER,receiving_party TEXT,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_clearances(id TEXT PRIMARY KEY,alarm_id TEXT,at INTEGER,route TEXT,commander TEXT,witness TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_notices(id TEXT PRIMARY KEY,alarm_id TEXT,kind TEXT,at INTEGER,commander TEXT,missing TEXT,supersedes TEXT,content TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sr_notice_deliveries(id TEXT PRIMARY KEY,notice_id TEXT,recipient TEXT,at INTEGER,witness TEXT)')


def _block(reason, **extra):
    payload = {'decision': 'blocked', 'reason': reason}
    payload.update(extra)
    return payload


def _incident(db, alarm_id):
    return db.execute('SELECT * FROM sr_incidents WHERE alarm_id=?', (alarm_id,)).fetchone()


def _require_open_incident(db, alarm_id):
    inc = _incident(db, alarm_id)
    if not inc:
        return None, _block('unknown_incident')
    if inc['state'] != 'open':
        return None, _block('incident_cleared')
    return inc, None


def _persons(db, alarm_id):
    return [r['worker'] for r in db.execute(
        'SELECT worker FROM sr_persons WHERE alarm_id=? ORDER BY worker', (alarm_id,))]


def _card_facts(db, alarm_id, worker):
    """Card evidence only: never interpreted as the person's whereabout."""
    row = db.execute('SELECT at FROM site_alarms WHERE id=?', (alarm_id,)).fetchone()
    if not row:
        return []
    return [dict(r) for r in db.execute(
        'SELECT at,direction FROM site_swipes WHERE worker=? AND at<=? ORDER BY at',
        (worker, row['at']))]


def _person_disposition(db, alarm_id, worker):
    """Derive one traceable whereabout from witnessed facts only."""
    evidence = []
    for r in db.execute(
            'SELECT id,kind,location,at,witness FROM sr_sightings WHERE alarm_id=? AND worker=? ORDER BY at,id',
            (alarm_id, worker)):
        evidence.append(dict(r))
    for r in db.execute(
            "SELECT rc.id,rc.at,rc.location,r.witness FROM sr_rollcall_receipts r "
            "JOIN sr_rollcalls rc ON rc.id=r.rollcall_id "
            "WHERE r.alarm_id=? AND r.worker=? ORDER BY rc.at,rc.id",
            (alarm_id, worker)):
        evidence.append({'id': r['id'], 'kind': 'rollcall', 'location': r['location'],
                         'at': r['at'], 'witness': r['witness']})
    for r in db.execute(
            'SELECT id,at,rescuer,witness FROM sr_rescues WHERE alarm_id=? AND worker=? ORDER BY at',
            (alarm_id, worker)):
        evidence.append({'id': r['id'], 'kind': 'rescue', 'location': OUTSIDE,
                         'at': r['at'], 'witness': r['witness']})
    for r in db.execute(
            'SELECT id,at,accepted,receiving_party,witness FROM sr_medical_handovers WHERE alarm_id=? AND worker=? ORDER BY at',
            (alarm_id, worker)):
        evidence.append({'id': r['id'],
                         'kind': 'medical_accepted' if r['accepted'] else 'medical_refused',
                         'location': OUTSIDE, 'at': r['at'], 'witness': r['witness']})
    for r in db.execute(
            'SELECT id,at,witness FROM sr_refuge_entries WHERE alarm_id=? AND worker=? ORDER BY at',
            (alarm_id, worker)):
        evidence.append({'id': r['id'], 'kind': 'refuge', 'location': INSIDE,
                         'at': r['at'], 'witness': r['witness']})
    for r in db.execute(
            'SELECT id,at,receiving_party,witness FROM sr_professional_handovers WHERE alarm_id=? AND worker=? ORDER BY at',
            (alarm_id, worker)):
        evidence.append({'id': r['id'], 'kind': 'professional', 'location': OUTSIDE,
                         'at': r['at'], 'witness': r['witness']})

    disposition = 'unknown'
    last_final_at = -1
    for ev in sorted(evidence, key=lambda e: (e['at'], e['id'])):
        kind, location = ev['kind'], ev['location']
        if kind in ('person', 'video') and location == OUTSIDE:
            disposition = 'exited'                      # a body seen outside
            last_final_at = ev['at']
        elif kind == 'rescue':
            disposition = 'rescued'
            last_final_at = ev['at']
        elif kind == 'medical_accepted':
            disposition = 'handed_medical'
            last_final_at = ev['at']
        elif kind == 'professional':
            disposition = 'handed_professional'
            last_final_at = ev['at']
        elif kind == 'medical_refused':
            if disposition in ('rescued', 'exited'):
                disposition = 'medical_refused'         # refusal breaks the safe chain
                last_final_at = -1
        elif kind in ('person', 'tool', 'video', 'radio', 'rollcall') and location == INSIDE:
            # Inside facts only move the state when they are not older than the
            # last final-safe event: an old indoor tool reading cannot erase a
            # later witnessed exit, while a later re-entry correctly overturns it.
            if ev['at'] > last_final_at:
                disposition = 'inside'
        elif kind == 'refuge':
            if ev['at'] > last_final_at:
                disposition = 'in_refuge'               # still inside the danger zone
    return disposition, evidence


def _missing_persons(db, alarm_id):
    missing = []
    for worker in _persons(db, alarm_id):
        disposition, _ = _person_disposition(db, alarm_id, worker)
        if disposition not in SAFE_DISPOSITIONS:
            missing.append({'worker': worker, 'disposition': disposition})
    return missing


def _rescuers_inside(db, alarm_id):
    inside = set()
    for r in db.execute(
            'SELECT rescuer,direction FROM sr_rescuer_moves WHERE alarm_id=? ORDER BY at,id',
            (alarm_id,)):
        if r['direction'] == 'in':
            inside.add(r['rescuer'])
        else:
            inside.discard(r['rescuer'])
    return sorted(inside)


def _route_ready(db, alarm_id, route):
    if route == 'search':
        return db.execute(
            "SELECT 1 FROM sr_facility_checks WHERE alarm_id=? AND facility='north_corridor' AND usable=1",
            (alarm_id,)).fetchone() is not None
    if route == 'refuge':
        return db.execute(
            "SELECT 1 FROM sr_facility_checks WHERE alarm_id=? AND facility='refuge_room' AND usable=1",
            (alarm_id,)).fetchone() is not None
    return False


@audit_run('site_response')
def run(db, x):
    with transaction(db):
        _create_tables(db)
        op = x['op']

        # ---- Delegated original records (permit / swipe / alarm) ---------
        if op == 'permit':
            return site_access.permit(db, x['permit_id'], x['worker'], x['until'])
        if op == 'swipe':
            return site_access.swipe(db, x['event_id'], x['worker'], x['at'], x['direction'])
        if op == 'alarm':
            return site_hazard.alarm(db, x['alarm_id'], x['zone'], x['at'])

        # ---- Human / tool / video / radio sightings ----------------------
        if op == 'sighting':
            if x['kind'] not in _SIGHTING_TYPES or x['location'] not in _LOCATIONS or not x.get('witness'):
                return _block('invalid_sighting')
            if db.execute('SELECT 1 FROM sr_sightings WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            alarm_id = x.get('alarm_id')
            if alarm_id:
                inc, err = _require_open_incident(db, alarm_id)
                if err:
                    return err
            else:
                alarm_id = None
            db.execute('INSERT INTO sr_sightings VALUES(?,?,?,?,?,?,?,?)',
                       (x['id'], alarm_id, x['worker'], x['kind'], x['location'],
                        x['at'], x['witness'], x.get('detail', '')))
            if alarm_id:
                db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                           (alarm_id, x['worker'], x.get('note', '')))
            record(db, 'site_response', x['id'], 'sighting', 1, x)
            return {'decision': 'recorded', 'worker': x['worker'], 'location': x['location']}

        # ---- Sensor readings: measured time and arrival time separate ----
        if op == 'sensor_reading':
            if x['measured_at'] < 0 or x['received_at'] < 0 or not x.get('witness'):
                return _block('invalid_reading')
            if db.execute('SELECT 1 FROM sr_sensor_readings WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_sensor_readings VALUES(?,?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['zone'], x['measured_at'],
                        x['received_at'], int(x['ok']), x['witness']))
            late = x['measured_at'] < x['received_at']
            record(db, 'site_response', x['id'], 'sensor_reading', 1, x)
            return {'decision': 'recorded', 'late': late}

        # ---- Reader offline windows (explain missing swipes) -------------
        if op == 'reader_event':
            if x['kind'] not in ('offline', 'restored') or not x.get('witness'):
                return _block('invalid_reader_event')
            if db.execute('SELECT 1 FROM sr_reader_events WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_reader_events VALUES(?,?,?,?,?,?)',
                       (x['id'], x['reader'], x['kind'], x['at'], x.get('resume_at'), x['witness']))
            record(db, 'site_response', x['id'], 'reader_event', 1, x)
            return {'decision': 'recorded'}

        # ---- Open the response incident -----------------------------------
        if op == 'open_incident':
            alarm = db.execute('SELECT * FROM site_alarms WHERE id=?', (x['alarm_id'],)).fetchone()
            if not alarm:
                return _block('unknown_alarm')
            old = _incident(db, x['alarm_id'])
            if old:
                return {'decision': 'reused', 'state': old['state']}
            db.execute('INSERT INTO sr_incidents VALUES(?,?,?,?,?,?)',
                       (x['alarm_id'], alarm['zone'], x['at'], None, 'open', None))
            # Seed from permit holders — but only as persons to account for,
            # never as proof of where they are.
            for p in db.execute(
                    'SELECT worker FROM site_permits WHERE until_at>=? ORDER BY worker',
                    (alarm['at'],)):
                db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                           (x['alarm_id'], p['worker'], 'permit_holder'))
            # Pre-alarm sightings belong to this incident's evidence.
            for r in db.execute(
                    'SELECT id,worker FROM sr_sightings WHERE alarm_id IS NULL OR alarm_id=? ORDER BY id',
                    ('',)):
                db.execute('UPDATE sr_sightings SET alarm_id=? WHERE id=?',
                           (x['alarm_id'], r['id']))
                db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                           (x['alarm_id'], r['worker'], 'pre_alarm_sighting'))
            record(db, 'site_response', x['alarm_id'], 'open_incident', 1, x)
            return {'decision': 'opened', 'persons': _persons(db, x['alarm_id'])}

        if op == 'set_route':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if x['route'] not in _ROUTES:
                return _block('invalid_route')
            db.execute('UPDATE sr_incidents SET route=? WHERE alarm_id=?',
                       (x['route'], x['alarm_id']))
            record(db, 'site_response', x['alarm_id'], 'set_route', 1, x)
            return {'decision': 'route_set', 'route': x['route']}

        if op == 'evacuate':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_evac_commands WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_evac_commands VALUES(?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['at'], x['commander'], x['witness']))
            record(db, 'site_response', x['id'], 'evacuate', 1, x)
            return {'decision': 'ordered'}

        if op == 'seal_entrance':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_sealed_entrances WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_sealed_entrances VALUES(?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['entrance'], x['at'], x['witness']))
            record(db, 'site_response', x['id'], 'seal_entrance', 1, x)
            return {'decision': 'sealed', 'entrance': x['entrance']}

        if op == 'facility_check':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_facility_checks WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_facility_checks VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['facility'], int(x['usable']),
                        x['at'], x['witness']))
            record(db, 'site_response', x['id'], 'facility_check', 1, x)
            return {'decision': 'checked', 'usable': bool(x['usable'])}

        if op == 'add_person':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                       (x['alarm_id'], x['worker'], x.get('note', '')))
            record(db, 'site_response', x['alarm_id'] + ':' + x['worker'], 'add_person', 1, x)
            return {'decision': 'registered', 'worker': x['worker']}

        # ---- Rescue team: registration and physical moves -----------------
        if op == 'register_rescuer':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_rescuers WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_rescuers VALUES(?,?,?)',
                       (x['id'], x['alarm_id'], int(x['trained'])))
            record(db, 'site_response', x['id'], 'register_rescuer', 1, x)
            return {'decision': 'registered', 'rescuer': x['id']}

        if op == 'rescuer_move':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if x['direction'] not in ('in', 'out'):
                return _block('invalid_direction')
            if db.execute('SELECT 1 FROM sr_rescuer_moves WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            rescuer = db.execute(
                'SELECT 1 FROM sr_rescuers WHERE id=? AND alarm_id=?',
                (x['rescuer'], x['alarm_id'])).fetchone()
            if not rescuer:
                return _block('unknown_rescuer')
            if x['direction'] == 'in' and not db.execute(
                    'SELECT 1 FROM sr_rescuers WHERE id=? AND trained=1',
                    (x['rescuer'],)).fetchone():
                return _block('rescuer_not_trained')
            db.execute('INSERT INTO sr_rescuer_moves VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['rescuer'], x['direction'],
                        x['at'], x['witness']))
            record(db, 'site_response', x['id'], 'rescuer_move', 1, x)
            return {'decision': 'recorded', 'rescuer': x['rescuer'],
                    'inside': _rescuers_inside(db, x['alarm_id'])}

        # ---- Roll calls: independent receipts, deduped, never double-counted
        if op == 'rollcall':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if x['location'] not in _LOCATIONS or not x.get('witness'):
                return _block('invalid_rollcall')
            old = db.execute('SELECT * FROM sr_rollcalls WHERE id=?', (x['id'],)).fetchone()
            if old:
                return {'decision': 'reused', 'state': old['state']}
            expected = sorted(x['expected'])
            if len(expected) != len(set(expected)):
                return _block('duplicate_expected')
            db.execute('INSERT INTO sr_rollcalls VALUES(?,?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['at'], x['location'], x['witness'],
                        json.dumps(expected), 'open'))
            record(db, 'site_response', x['id'], 'rollcall', 1, x)
            return {'decision': 'opened', 'expected': expected}

        if op == 'rollcall_receipt':
            call = db.execute('SELECT * FROM sr_rollcalls WHERE id=?', (x['rollcall_id'],)).fetchone()
            if not call:
                return _block('unknown_rollcall')
            if call['state'] == 'closed':
                return _block('rollcall_closed')
            if x['location'] not in _LOCATIONS or not x.get('witness'):
                return _block('invalid_receipt')
            old = db.execute(
                'SELECT 1 FROM sr_rollcall_receipts WHERE rollcall_id=? AND worker=?',
                (x['rollcall_id'], x['worker'])).fetchone()
            if old:
                # A repeated receipt from the same person is the same answer,
                # never a second rescue / second person.
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_rollcall_receipts VALUES(?,?,?,?,?,?,?)',
                       (x['id'], x['rollcall_id'], call['alarm_id'], x['worker'],
                        x['at'], x['location'], x['witness']))
            # Rescue team members are accounted through rescuer moves and
            # their own roll calls, never merged into the civilian missing list.
            if not db.execute(
                    'SELECT 1 FROM sr_rescuers WHERE id=? AND alarm_id=?',
                    (x['worker'], call['alarm_id'])).fetchone():
                db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                           (call['alarm_id'], x['worker'], 'rollcall'))
            record(db, 'site_response', x['id'], 'rollcall_receipt', 1, x)
            return {'decision': 'recorded', 'worker': x['worker']}

        if op == 'close_rollcall':
            call = db.execute('SELECT * FROM sr_rollcalls WHERE id=?', (x['id'],)).fetchone()
            if not call:
                return _block('unknown_rollcall')
            if call['state'] == 'closed':
                return {'decision': 'reused', 'state': 'closed'}
            expected = json.loads(call['expected'])
            answered = [r['worker'] for r in db.execute(
                'SELECT worker FROM sr_rollcall_receipts WHERE rollcall_id=? ORDER BY worker',
                (x['id'],))]
            missing = sorted(set(expected) - set(answered))
            state = 'closed' if not missing else 'open_missing'
            db.execute('UPDATE sr_rollcalls SET state=? WHERE id=?', (state, x['id']))
            record(db, 'site_response', x['id'], 'close_rollcall', 1, x)
            return {'decision': 'closed' if not missing else 'blocked',
                    'reason': None if not missing else 'missing_receipts',
                    'answered': answered, 'missing': missing}

        # ---- Rescue, medical, refuge, professional handover ---------------
        if op == 'rescue':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            old = db.execute(
                'SELECT 1 FROM sr_rescues WHERE alarm_id=? AND worker=?',
                (x['alarm_id'], x['worker'])).fetchone()
            if old:
                return {'decision': 'reused'}
            if not db.execute(
                    "SELECT 1 FROM sr_rescuer_moves WHERE alarm_id=? AND rescuer=? AND direction='in'",
                    (x['alarm_id'], x['rescuer'])).fetchone():
                return _block('rescuer_not_inside')
            db.execute('INSERT INTO sr_rescues VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['worker'], x['at'],
                        x['rescuer'], x['witness']))
            db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                       (x['alarm_id'], x['worker'], 'rescued'))
            record(db, 'site_response', x['id'], 'rescue', 1, x)
            return {'decision': 'rescued', 'worker': x['worker']}

        if op == 'medical_handover':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_medical_handovers WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            if not x.get('receiving_party') or not x.get('witness'):
                return _block('invalid_handover')
            db.execute('INSERT INTO sr_medical_handovers VALUES(?,?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['worker'], x['at'],
                        int(x['accepted']), x['receiving_party'], x['witness']))
            db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                       (x['alarm_id'], x['worker'], 'medical'))
            record(db, 'site_response', x['id'], 'medical_handover', 1, x)
            return {'decision': 'accepted' if x['accepted'] else 'refused',
                    'worker': x['worker']}

        if op == 'refuge_entry':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_refuge_entries WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_refuge_entries VALUES(?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['worker'], x['at'], x['witness']))
            db.execute('INSERT OR IGNORE INTO sr_persons VALUES(?,?,?)',
                       (x['alarm_id'], x['worker'], 'refuge'))
            record(db, 'site_response', x['id'], 'refuge_entry', 1, x)
            return {'decision': 'sheltered', 'worker': x['worker']}

        if op == 'vital_signs':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_vital_signs WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_vital_signs VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['worker'], x['at'], x['signs'], x['witness']))
            record(db, 'site_response', x['id'], 'vital_signs', 1, x)
            return {'decision': 'recorded'}

        if op == 'professional_handover':
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_professional_handovers WHERE id=?', (x['id'],)).fetchone():
                return {'decision': 'reused'}
            if not x.get('receiving_party') or not x.get('witness'):
                return _block('invalid_handover')
            db.execute('INSERT INTO sr_professional_handovers VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['worker'], x['at'],
                        x['receiving_party'], x['witness']))
            record(db, 'site_response', x['id'], 'professional_handover', 1, x)
            return {'decision': 'handed_over', 'worker': x['worker']}

        # ---- Clearance: every person final-safe, every rescuer back --------
        if op == 'clearance':
            # Must be open: a signed clearance cannot be overwritten while the
            # incident stays closed. Reopening first is the only way forward,
            # and the old clearance row remains as immutable history.
            inc, err = _require_open_incident(db, x['alarm_id'])
            if err:
                return err
            if db.execute('SELECT 1 FROM sr_clearances WHERE id=?',
                          (x['id'],)).fetchone():
                return {'decision': 'reused'}
            if not db.execute(
                    'SELECT 1 FROM sr_evac_commands WHERE alarm_id=?',
                    (x['alarm_id'],)).fetchone():
                return _block('no_evacuation_command')
            route = inc['route']
            if route not in _ROUTES:
                return _block('route_not_selected')
            if not _route_ready(db, x['alarm_id'], route):
                return _block('route_facility_not_confirmed')
            missing = _missing_persons(db, x['alarm_id'])
            if missing:
                return _block('persons_unaccounted', missing=missing)
            inside = _rescuers_inside(db, x['alarm_id'])
            if inside:
                return _block('rescuers_not_returned', rescuers=inside)
            if route == 'refuge':
                sheltered = [r['worker'] for r in db.execute(
                    'SELECT worker FROM sr_refuge_entries WHERE alarm_id=?', (x['alarm_id'],))]
                unhanded = sorted(
                    w for w in sheltered
                    if not db.execute(
                        'SELECT 1 FROM sr_professional_handovers WHERE alarm_id=? AND worker=?',
                        (x['alarm_id'], w)).fetchone())
                if unhanded:
                    return _block('refuge_not_handed_over', workers=unhanded)
            db.execute('INSERT INTO sr_clearances VALUES(?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['at'], route, x['commander'], x['witness']))
            db.execute("UPDATE sr_incidents SET state='cleared',cleared_at=? WHERE alarm_id=?",
                       (x['at'], x['alarm_id']))
            record(db, 'site_response', x['id'], 'clearance', 1, x)
            return {'decision': 'cleared', 'route': route, 'at': x['at']}

        # ---- Notices: immutable, missing listed, supplements name old mailboxes
        if op == 'notice':
            inc = _incident(db, x['alarm_id'])
            if not inc:
                return _block('unknown_incident')
            if x['kind'] not in ('situation', 'clearance', 'supplement'):
                return _block('invalid_notice_kind')
            old = db.execute('SELECT * FROM sr_notices WHERE id=?', (x['id'],)).fetchone()
            if old:
                return {'decision': 'reused'}
            if x['kind'] == 'clearance' and not db.execute(
                    'SELECT 1 FROM sr_clearances WHERE alarm_id=?', (x['alarm_id'],)).fetchone():
                return _block('clearance_not_signed')
            supersedes = x.get('supersedes')
            prior_recipients = []
            if x['kind'] == 'supplement':
                if not supersedes:
                    return _block('supplement_requires_prior_notice')
                prior = db.execute(
                    'SELECT id FROM sr_notices WHERE alarm_id=? AND id=?',
                    (x['alarm_id'], supersedes)).fetchone()
                if not prior:
                    return _block('unknown_prior_notice')
                # Every mailbox that received the old notice must get the
                # correction; the delivery ledger stays the source of truth.
                prior_recipients = [r[0] for r in db.execute(
                    'SELECT recipient FROM sr_notice_deliveries WHERE notice_id=? ORDER BY recipient',
                    (supersedes,))]
            missing = _missing_persons(db, x['alarm_id'])
            db.execute('INSERT INTO sr_notices VALUES(?,?,?,?,?,?,?,?)',
                       (x['id'], x['alarm_id'], x['kind'], x['at'], x['commander'],
                        json.dumps(missing, sort_keys=True), supersedes,
                        x.get('content', '')))
            record(db, 'site_response', x['id'], 'notice', 1, x)
            return {'decision': 'issued', 'kind': x['kind'], 'missing': missing,
                    'supersedes': supersedes, 'prior_recipients': prior_recipients}

        if op == 'deliver_notice':
            notice = db.execute(
                'SELECT * FROM sr_notices WHERE id=?', (x['notice_id'],)).fetchone()
            if not notice:
                return _block('unknown_notice')
            old = db.execute(
                'SELECT 1 FROM sr_notice_deliveries WHERE notice_id=? AND recipient=?',
                (x['notice_id'], x['recipient'])).fetchone()
            if old:
                return {'decision': 'reused'}
            db.execute('INSERT INTO sr_notice_deliveries VALUES(?,?,?,?,?)',
                       (x['id'], x['notice_id'], x['recipient'], x['at'], x['witness']))
            record(db, 'site_response', x['id'], 'deliver_notice', 1, x)
            return {'decision': 'delivered', 'recipient': x['recipient']}

        if op == 'reopen_incident':
            inc = _incident(db, x['alarm_id'])
            if not inc:
                return _block('unknown_incident')
            if inc['state'] == 'open':
                return {'decision': 'reused', 'state': 'open'}
            db.execute("UPDATE sr_incidents SET state='open',cleared_at=NULL WHERE alarm_id=?",
                       (x['alarm_id'],))
            record(db, 'site_response', x['alarm_id'], 'reopen_incident', 1, x)
            return {'decision': 'reopened', 'reason': x.get('reason', 'missing_person')}

        # ---- Read models ---------------------------------------------------
        if op == 'timeline':
            alarm = db.execute('SELECT at FROM site_alarms WHERE id=?',
                               (x['alarm_id'],)).fetchone()
            if not alarm:
                return _block('unknown_alarm')
            events = [{'t': alarm['at'], 'type': 'alarm', 'id': x['alarm_id']}]
            for r in db.execute(
                    'SELECT id,measured_at,received_at,ok FROM sr_sensor_readings WHERE alarm_id=?',
                    (x['alarm_id'],)):
                events.append({'t': r['measured_at'], 'type': 'sensor', 'id': r['id'],
                               'ok': bool(r['ok']), 'received_at': r['received_at'],
                               'late': r['received_at'] > r['measured_at']})
            for r in db.execute(
                    'SELECT id,at FROM sr_evac_commands WHERE alarm_id=?', (x['alarm_id'],)):
                events.append({'t': r['at'], 'type': 'evacuation_command', 'id': r['id']})
            for r in db.execute(
                    'SELECT id,worker,kind,location,at FROM sr_sightings WHERE alarm_id=?',
                    (x['alarm_id'],)):
                events.append({'t': r['at'], 'type': 'sighting:' + r['kind'],
                               'id': r['id'], 'worker': r['worker'], 'location': r['location']})
            events.sort(key=lambda e: (e['t'], e['type'], e['id']))
            return {'decision': 'ok', 'timeline': events}

        if op == 'status':
            inc = _incident(db, x['alarm_id'])
            if not inc:
                return _block('unknown_incident')
            provisional = site_hazard.provisional_roster(db, x['alarm_id'])
            persons = []
            for worker in _persons(db, x['alarm_id']):
                disposition, evidence = _person_disposition(db, x['alarm_id'], worker)
                persons.append({
                    'worker': worker,
                    'disposition': disposition,
                    'final_safe': disposition in SAFE_DISPOSITIONS,
                    'card_evidence': _card_facts(db, x['alarm_id'], worker),
                    'witnessed_evidence': evidence,
                })
            clearance_row = db.execute(
                'SELECT * FROM sr_clearances WHERE alarm_id=?',
                (x['alarm_id'],)).fetchone()
            return {
                'decision': 'ok',
                'alarm_id': x['alarm_id'],
                'state': inc['state'],
                'route': inc['route'],
                'provisional_card_roster': provisional.get('workers', []),
                'persons': persons,
                'missing': _missing_persons(db, x['alarm_id']),
                'rescuers_inside': _rescuers_inside(db, x['alarm_id']),
                'clearance': dict(clearance_row) if clearance_row else None,
                'notices': [dict(r) for r in db.execute(
                    'SELECT id,kind,supersedes FROM sr_notices WHERE alarm_id=? ORDER BY at,id',
                    (x['alarm_id'],))],
            }

        raise ValueError(op)
