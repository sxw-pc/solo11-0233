import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect, replay
from cloudlab.site_hazard import provisional_roster
from cloudlab import site_response


def call(**kw):
    return kw


class SiteResponseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = connect(str(Path(self.tmp.name) / 'response.sqlite'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def r(self, **kw):
        return site_response.run(self.db, kw)

    # ------------------------------------------------------------------
    # Canonical acceptance facts: electrician He and contractor Zheng.
    # ------------------------------------------------------------------
    def load_acceptance_facts(self):
        self.r(op='permit', permit_id='p-he', worker='he', until=30)
        self.r(op='permit', permit_id='p-zheng', worker='zheng', until=30)
        self.r(op='swipe', event_id='in-he', worker='he', at=10, direction='in')
        self.r(op='swipe', event_id='in-zheng', worker='zheng', at=11, direction='in')
        # t17: both cards read as leaving the same reader.
        self.r(op='swipe', event_id='out-he', worker='he', at=17, direction='out')
        self.r(op='swipe', event_id='out-zheng', worker='zheng', at=17, direction='out')
        # t18: two-person video shows only He walking out.
        self.r(op='sighting', id='cam-18', worker='he', kind='video',
               location='outside', at=18, witness='camera-2',
               detail='two-person camera, only he visible')
        # t19: Zheng's tools are still identified by the indoor cabinet.
        self.r(op='sighting', id='tool-19', worker='zheng', kind='tool',
               location='inside', at=19, witness='cabinet-reader-5',
               detail='zheng toolbag scanned at indoor cabinet')
        # t20: gas alarm.
        self.r(op='alarm', alarm_id='a1', zone='edge-room', at=20)
        self.r(op='sensor_reading', id='gas-20', alarm_id='a1', zone='edge-room',
               measured_at=20, received_at=20, ok=False, witness='gas-panel')
        # t22: a normal reading measured at t16 arrives late.
        self.r(op='sensor_reading', id='gas-late', alarm_id='a1', zone='edge-room',
               measured_at=16, received_at=22, ok=True, witness='gas-panel')
        self.assertEqual(self.r(op='open_incident', alarm_id='a1', at=20)['decision'], 'opened')

    def test_card_roster_says_clear_but_witnessed_accounting_keeps_zheng(self):
        self.load_acceptance_facts()
        # The card-only provisional roster claims nobody remains.
        self.assertEqual(provisional_roster(self.db, 'a1')['workers'], [])
        status = self.r(op='status', alarm_id='a1')
        by_worker = {p['worker']: p for p in status['persons']}
        self.assertEqual(by_worker['he']['disposition'], 'exited')
        self.assertEqual(by_worker['zheng']['disposition'], 'inside')
        self.assertFalse(by_worker['zheng']['final_safe'])
        # The card-out is retained as card evidence, yet cannot move the person.
        self.assertEqual(by_worker['zheng']['card_evidence'][-1],
                         {'at': 17, 'direction': 'out'})
        self.assertEqual([m['worker'] for m in status['missing']], ['zheng'])

    def test_late_normal_reading_does_not_erase_alarm_or_evacuation_order(self):
        self.load_acceptance_facts()
        self.assertEqual(self.r(op='evacuate', id='ev-1', alarm_id='a1', at=20,
                                commander='ic-li', witness='dispatch-radio')['decision'], 'ordered')
        timeline = self.r(op='timeline', alarm_id='a1')['timeline']
        ordered = [(e['t'], e['type']) for e in timeline]
        # The late reading is placed at its MEASURED time, before the alarm.
        self.assertIn((16, 'sensor'), ordered)
        self.assertLess(ordered.index((16, 'sensor')), ordered.index((20, 'alarm')))
        late = next(e for e in timeline if e['id'] == 'gas-late')
        self.assertTrue(late['late'])
        # The evacuation order survives the later normal reading.
        self.assertIn((20, 'evacuation_command'), ordered)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM sr_evac_commands WHERE alarm_id='a1'").fetchone()[0], 1)

    # ------------------------------------------------------------------
    # Route 1: trained team searches via the independently checked north
    # corridor, two-way roll call, escort Zheng to outdoor medical.
    # ------------------------------------------------------------------
    def test_route_one_search_rescue_and_clearance(self):
        self.load_acceptance_facts()
        self.r(op='evacuate', id='ev-1', alarm_id='a1', at=20,
               commander='ic-li', witness='dispatch-radio')
        self.assertEqual(self.r(op='set_route', alarm_id='a1', route='search')['decision'], 'route_set')
        self.assertEqual(self.r(op='facility_check', id='fc-north', alarm_id='a1',
                                facility='north_corridor', usable=True, at=21,
                                witness='patrol-zhou')['decision'], 'checked')
        self.r(op='seal_entrance', id='seal-east', alarm_id='a1', entrance='east',
               at=21, witness='guard-wang')
        self.r(op='seal_entrance', id='seal-south', alarm_id='a1', entrance='south',
               at=21, witness='guard-wang')
        for rescuer in ('r1', 'r2'):
            self.r(op='register_rescuer', id=rescuer, alarm_id='a1', trained=True)

        # Clearance is impossible while Zheng is unaccounted.
        blocked = self.r(op='clearance', id='cl-1', alarm_id='a1', at=50,
                         commander='ic-li', witness='ic-li')
        self.assertEqual(blocked['reason'], 'persons_unaccounted')
        self.assertEqual([m['worker'] for m in blocked['missing']], ['zheng'])

        self.r(op='rescuer_move', id='m-r1-in', alarm_id='a1', rescuer='r1',
               direction='in', at=23, witness='north-reader-guard')
        self.r(op='rescuer_move', id='m-r2-in', alarm_id='a1', rescuer='r2',
               direction='in', at=23, witness='north-reader-guard')
        # Two-way roll call: Zheng plus every team member answers.
        self.r(op='rollcall', id='rc-in', alarm_id='a1', at=25, location='inside',
               witness='radio-operator-chen', expected=['zheng', 'r1', 'r2'])
        self.r(op='rollcall_receipt', id='rcpt-zheng', rollcall_id='rc-in',
               worker='zheng', at=25, location='inside', witness='radio-operator-chen')
        self.r(op='rollcall_receipt', id='rcpt-r1', rollcall_id='rc-in',
               worker='r1', at=25, location='inside', witness='radio-operator-chen')
        self.r(op='rollcall_receipt', id='rcpt-r2', rollcall_id='rc-in',
               worker='r2', at=26, location='inside', witness='radio-operator-chen')
        # A repeated receipt is the same answer, never a second person.
        again = self.r(op='rollcall_receipt', id='rcpt-zheng-2', rollcall_id='rc-in',
                       worker='zheng', at=26, location='inside',
                       witness='radio-operator-chen')
        self.assertEqual(again['decision'], 'reused')
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM sr_rollcall_receipts WHERE rollcall_id='rc-in'").fetchone()[0], 3)
        self.assertEqual(self.r(op='close_rollcall', id='rc-in')['decision'], 'closed')

        self.assertEqual(self.r(op='rescue', id='rescue-zheng', alarm_id='a1',
                                worker='zheng', at=30, rescuer='r1',
                                witness='r2')['decision'], 'rescued')
        # Same person cannot be rescued twice.
        self.assertEqual(self.r(op='rescue', id='rescue-zheng-again', alarm_id='a1',
                                worker='zheng', at=31, rescuer='r1',
                                witness='r2')['decision'], 'reused')
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM sr_rescues WHERE alarm_id='a1' AND worker='zheng'").fetchone()[0], 1)
        # Rescued is not yet a safe handover: medical acceptance is still missing.
        self.assertEqual([m['worker'] for m in self.r(op='status', alarm_id='a1')['missing']], [])

        self.r(op='rescuer_move', id='m-r1-out', alarm_id='a1', rescuer='r1',
               direction='out', at=35, witness='north-reader-guard')
        self.r(op='rescuer_move', id='m-r2-out', alarm_id='a1', rescuer='r2',
               direction='out', at=35, witness='north-reader-guard')
        self.r(op='rollcall', id='rc-out', alarm_id='a1', at=36, location='outside',
               witness='guard-wang', expected=['r1', 'r2'])
        self.r(op='rollcall_receipt', id='rcpt2-r1', rollcall_id='rc-out',
               worker='r1', at=36, location='outside', witness='guard-wang')
        self.r(op='rollcall_receipt', id='rcpt2-r2', rollcall_id='rc-out',
               worker='r2', at=36, location='outside', witness='guard-wang')
        self.assertEqual(self.r(op='close_rollcall', id='rc-out')['decision'], 'closed')

        # With rescuers still inside the same call is blocked on their return;
        # prove that guard independently before anyone exits.
        self.r(op='rescuer_move', id='m-r1-in-again', alarm_id='a1', rescuer='r1',
               direction='in', at=37, witness='north-reader-guard')
        blocked = self.r(op='clearance', id='cl-1', alarm_id='a1', at=40,
                         commander='ic-li', witness='ic-li')
        self.assertEqual(blocked['reason'], 'rescuers_not_returned')
        self.assertEqual(blocked['rescuers'], ['r1'])
        self.r(op='rescuer_move', id='m-r1-out-again', alarm_id='a1', rescuer='r1',
               direction='out', at=38, witness='north-reader-guard')

        # Escort to the outdoor medical point, independently witnessed.
        self.assertEqual(self.r(op='medical_handover', id='med-1', alarm_id='a1',
                                worker='zheng', at=40, accepted=True,
                                receiving_party='medic-7', witness='medic-7')['decision'], 'accepted')
        # Zheng leaves the site that night, independently witnessed.
        self.r(op='sighting', id='cam-night', alarm_id='a1', worker='zheng', kind='person',
               location='outside', at=45, witness='gate-guard')

        cleared = self.r(op='clearance', id='cl-1', alarm_id='a1', at=50,
                         commander='ic-li', witness='safety-officer')
        self.assertEqual(cleared['decision'], 'cleared')
        self.assertEqual(cleared['route'], 'search')
        status = self.r(op='status', alarm_id='a1')
        self.assertEqual(status['state'], 'cleared')
        self.assertEqual(status['missing'], [])
        self.assertTrue(all(p['final_safe'] for p in status['persons']))

        # Clearance notice can only follow a signed clearance.
        self.assertEqual(self.r(op='notice', id='n-clear', alarm_id='a1',
                                kind='clearance', at=51, commander='ic-li',
                                content='all clear')['decision'], 'issued')

    # ------------------------------------------------------------------
    # Route 2: Zheng shelters in the independently supplied refuge room;
    # the professional team takes over only after the agent disperses.
    # ------------------------------------------------------------------
    def test_route_two_refuge_and_professional_handover(self):
        self.load_acceptance_facts()
        self.r(op='evacuate', id='ev-1', alarm_id='a1', at=20,
               commander='ic-li', witness='dispatch-radio')
        self.r(op='set_route', alarm_id='a1', route='refuge')
        self.assertEqual(self.r(op='facility_check', id='fc-refuge', alarm_id='a1',
                                facility='refuge_room', usable=True, at=21,
                                witness='patrol-zhou')['decision'], 'checked')
        # North corridor is kept on standby, also independently checked.
        self.r(op='facility_check', id='fc-north', alarm_id='a1',
               facility='north_corridor', usable=True, at=21, witness='patrol-zhou')

        # Radio contact gives an inside two-way check.
        self.r(op='rollcall', id='rc-radio', alarm_id='a1', at=22, location='inside',
               witness='radio-operator-chen', expected=['zheng'])
        self.r(op='rollcall_receipt', id='rcpt-zheng', rollcall_id='rc-radio',
               worker='zheng', at=22, location='inside', witness='radio-operator-chen')
        self.assertEqual(self.r(op='close_rollcall', id='rc-radio')['decision'], 'closed')

        self.assertEqual(self.r(op='refuge_entry', id='ref-1', alarm_id='a1',
                                worker='zheng', at=24,
                                witness='refuge-camera')['decision'], 'sheltered')
        self.assertEqual(self.r(op='vital_signs', id='vs-1', alarm_id='a1',
                                worker='zheng', at=25, signs='stable, breathing normal',
                                witness='remote-medical-monitor')['decision'], 'recorded')
        # Inside the refuge is still inside the danger zone: not final-safe.
        status = self.r(op='status', alarm_id='a1')
        self.assertEqual(next(p for p in status['persons'] if p['worker'] == 'zheng')['disposition'],
                         'in_refuge')
        self.assertEqual(self.r(op='clearance', id='cl-2', alarm_id='a1', at=40,
                                commander='ic-li', witness='safety-officer')['reason'],
                         'persons_unaccounted')

        # After the extinguishing agent disperses, the professional team
        # takes Zheng (and the on-scene personnel) over.
        self.assertEqual(self.r(op='professional_handover', id='ph-1', alarm_id='a1',
                                worker='zheng', at=90,
                                receiving_party='hazmat-pro-team',
                                witness='hazmat-lead')['decision'], 'handed_over')
        cleared = self.r(op='clearance', id='cl-2', alarm_id='a1', at=95,
                         commander='ic-li', witness='safety-officer')
        self.assertEqual(cleared['decision'], 'cleared')
        self.assertEqual(cleared['route'], 'refuge')

    def test_clearance_guards_route_evac_order_and_facility(self):
        self.load_acceptance_facts()
        # No evacuation command yet.
        self.assertEqual(self.r(op='clearance', id='cl-x', alarm_id='a1', at=40,
                                commander='ic-li', witness='ic-li')['reason'],
                         'no_evacuation_command')
        self.r(op='evacuate', id='ev-1', alarm_id='a1', at=20,
               commander='ic-li', witness='dispatch-radio')
        # Route not selected.
        self.assertEqual(self.r(op='clearance', id='cl-x', alarm_id='a1', at=40,
                                commander='ic-li', witness='ic-li')['reason'],
                         'route_not_selected')
        self.r(op='set_route', alarm_id='a1', route='search')
        # Facility not independently confirmed.
        self.assertEqual(self.r(op='clearance', id='cl-x', alarm_id='a1', at=40,
                                commander='ic-li', witness='ic-li')['reason'],
                         'route_facility_not_confirmed')

    def test_untrained_rescuer_cannot_enter(self):
        self.load_acceptance_facts()
        self.r(op='register_rescuer', id='r9', alarm_id='a1', trained=False)
        self.assertEqual(self.r(op='rescuer_move', id='m-bad', alarm_id='a1',
                                rescuer='r9', direction='in', at=23,
                                witness='guard')['reason'], 'rescuer_not_trained')

    # ------------------------------------------------------------------
    # Edge cases demanded by the brief.
    # ------------------------------------------------------------------
    def test_tailgating_shared_work_order_worker_has_no_card_but_must_be_found(self):
        self.load_acceptance_facts()
        # Tailgater entered behind He on one shared work order; no card at all.
        self.r(op='add_person', alarm_id='a1', worker='tail-wu',
               note='shared work order WO-7, tailgated through gate')
        status = self.r(op='status', alarm_id='a1')
        wu = next(p for p in status['persons'] if p['worker'] == 'tail-wu')
        self.assertEqual(wu['card_evidence'], [])
        self.assertEqual(wu['disposition'], 'unknown')
        self.assertIn('tail-wu', [m['worker'] for m in status['missing']])
        # Permit expiry cannot imply safety either: well past t30, with no
        # human witness, the person is still missing and blocks clearance.
        self.assertEqual(self.r(op='clearance', id='cl', alarm_id='a1', at=120,
                                commander='ic-li', witness='ic-li')['reason'],
                         'no_evacuation_command')
        self.r(op='evacuate', id='ev-x', alarm_id='a1', at=20,
               commander='ic-li', witness='dispatch-radio')
        self.r(op='set_route', alarm_id='a1', route='search')
        self.r(op='facility_check', id='fc-x', alarm_id='a1',
               facility='north_corridor', usable=True, at=21, witness='patrol-zhou')
        blocked = self.r(op='clearance', id='cl', alarm_id='a1', at=120,
                         commander='ic-li', witness='ic-li')
        self.assertEqual(blocked['reason'], 'persons_unaccounted')
        self.assertIn('tail-wu', [m['worker'] for m in blocked['missing']])

    def test_reader_offline_window_never_infers_safety(self):
        self.r(op='permit', permit_id='p-v', worker='v', until=30)
        self.r(op='swipe', event_id='in-v', worker='v', at=4, direction='in')
        # Reader is offline between t5 and t12, so no swipes exist in that window.
        self.r(op='reader_event', id='rd-off', reader='gate-1', kind='offline',
               at=5, witness='access-monitor')
        self.r(op='reader_event', id='rd-on', reader='gate-1', kind='restored',
               at=12, resume_at=12, witness='access-monitor')
        self.r(op='alarm', alarm_id='a2', zone='edge-room', at=20)
        self.r(op='open_incident', alarm_id='a2', at=20)
        status = self.r(op='status', alarm_id='a2')
        v = next(p for p in status['persons'] if p['worker'] == 'v')
        # Last swipe is 'in'; without a human witness the person stays unaccounted.
        self.assertEqual(v['disposition'], 'unknown')
        self.assertFalse(v['final_safe'])

    def test_lost_rollcall_receipt_blocks_then_late_receipt_closes(self):
        self.load_acceptance_facts()
        self.r(op='add_person', alarm_id='a1', worker='b')
        self.r(op='rollcall', id='rc', alarm_id='a1', at=25, location='inside',
               witness='radio-operator-chen', expected=['b', 'zheng'])
        self.r(op='rollcall_receipt', id='r1', rollcall_id='rc', worker='b',
               at=25, location='inside', witness='radio-operator-chen')
        first = self.r(op='close_rollcall', id='rc')
        self.assertEqual(first['reason'], 'missing_receipts')
        self.assertEqual(first['missing'], ['zheng'])
        # The delayed radio answer arrives; closing again now succeeds.
        self.r(op='rollcall_receipt', id='r2', rollcall_id='rc', worker='zheng',
               at=27, location='inside', witness='radio-operator-chen')
        self.assertEqual(self.r(op='close_rollcall', id='rc')['decision'], 'closed')

    def test_person_re_entry_invalidates_earlier_safe_disposition(self):
        self.load_acceptance_facts()
        # A witnessed exit while the response is active...
        self.r(op='sighting', id='out-z', alarm_id='a1', worker='zheng', kind='person',
               location='outside', at=25, witness='gate-guard')
        self.assertEqual(next(p for p in self.r(op='status', alarm_id='a1')['persons']
                              if p['worker'] == 'zheng')['disposition'], 'exited')
        # ...then Zheng re-enters; the LATER inside witness supersedes the exit
        # while the older t19 tool fact cannot retroactively erase it.
        self.r(op='sighting', id='in-z', alarm_id='a1', worker='zheng', kind='person',
               location='inside', at=35, witness='corridor-camera')
        status = self.r(op='status', alarm_id='a1')
        zheng = next(p for p in status['persons'] if p['worker'] == 'zheng')
        self.assertEqual(zheng['disposition'], 'inside')
        self.assertIn('zheng', [m['worker'] for m in status['missing']])

    def test_medical_refusal_keeps_person_unaccounted_until_accepted(self):
        self.load_acceptance_facts()
        self.r(op='register_rescuer', id='r1', alarm_id='a1', trained=True)
        self.r(op='rescuer_move', id='m1', alarm_id='a1', rescuer='r1',
               direction='in', at=23, witness='guard')
        self.r(op='rescue', id='rs', alarm_id='a1', worker='zheng', at=30,
               rescuer='r1', witness='r2')
        self.r(op='rescuer_move', id='m2', alarm_id='a1', rescuer='r1',
               direction='out', at=33, witness='guard')
        self.assertEqual(self.r(op='medical_handover', id='med-bad', alarm_id='a1',
                                worker='zheng', at=40, accepted=False,
                                receiving_party='medic-7', witness='medic-7')['decision'], 'refused')
        status = self.r(op='status', alarm_id='a1')
        self.assertEqual(next(p for p in status['persons']
                              if p['worker'] == 'zheng')['disposition'], 'medical_refused')
        self.assertIn('zheng', [m['worker'] for m in status['missing']])
        self.r(op='medical_handover', id='med-ok', alarm_id='a1',
               worker='zheng', at=45, accepted=True,
               receiving_party='medic-9', witness='medic-9')
        self.assertEqual(next(p for p in self.r(op='status', alarm_id='a1')['persons']
                              if p['worker'] == 'zheng')['disposition'], 'handed_medical')

    def test_post_clearance_missing_person_requires_supplement_to_old_recipients(self):
        # Run route one to a signed clearance with delivered notices.
        self.test_route_one_search_rescue_and_clearance()
        self.r(op='deliver_notice', id='d1', notice_id='n-clear',
               recipient='duty-manager', at=52, witness='dispatch-radio')
        self.r(op='deliver_notice', id='d2', notice_id='n-clear',
               recipient='security-room', at=52, witness='dispatch-radio')
        original = self.db.execute(
            "SELECT content FROM sr_notices WHERE id='n-clear'").fetchone()[0]

        # A tailgater is found inside after the clearance was announced.
        self.assertEqual(self.r(op='reopen_incident', alarm_id='a1',
                                reason='missing tailgater')['decision'], 'reopened')
        self.r(op='add_person', alarm_id='a1', worker='tail-wu',
               note='shared work order WO-7, tailgated through gate')
        self.r(op='sighting', id='late-find', worker='tail-wu', kind='person',
               location='inside', at=70, witness='corridor-camera')
        status = self.r(op='status', alarm_id='a1')
        self.assertEqual(status['state'], 'open')
        self.assertIn('tail-wu', [m['worker'] for m in status['missing']])

        # A supplement must point at the earlier notice; there is no edit API.
        self.assertEqual(self.r(op='notice', id='n-supp-bad', alarm_id='a1',
                                kind='supplement', at=71,
                                commander='ic-li')['reason'],
                         'supplement_requires_prior_notice')
        supplement = self.r(op='notice', id='n-supp', alarm_id='a1',
                            kind='supplement', at=71, commander='ic-li',
                            supersedes='n-clear',
                            content='tail-wu still missing, clearance withdrawn')
        self.assertEqual(supplement['decision'], 'issued')
        self.assertEqual([m['worker'] for m in supplement['missing']], ['tail-wu'])
        # The supplement carries every recipient of the withdrawn notice.
        self.assertEqual(supplement['prior_recipients'],
                         ['duty-manager', 'security-room'])

        # The old notice is untouched and its original recipients remain traceable.
        self.assertEqual(self.db.execute(
            "SELECT content FROM sr_notices WHERE id='n-clear'").fetchone()[0], original)
        old_recipients = [r[0] for r in self.db.execute(
            "SELECT recipient FROM sr_notice_deliveries WHERE notice_id='n-clear' ORDER BY recipient")]
        self.assertEqual(old_recipients, ['duty-manager', 'security-room'])
        # Re-issuing the same id is idempotent, never an in-place rewrite.
        self.assertEqual(self.r(op='notice', id='n-clear', alarm_id='a1',
                                kind='clearance', at=99, commander='ic-li',
                                content='tampered')['decision'], 'reused')
        self.assertEqual(self.db.execute(
            "SELECT content FROM sr_notices WHERE id='n-clear'").fetchone()[0], original)

        # New clearance stays blocked until the newly found person is resolved.
        self.assertEqual(self.r(op='clearance', id='cl-3', alarm_id='a1', at=80,
                                commander='ic-li', witness='ic-li')['reason'],
                         'persons_unaccounted')

    def test_clearance_notice_blocked_before_signed_clearance(self):
        self.load_acceptance_facts()
        self.assertEqual(self.r(op='notice', id='n-early', alarm_id='a1',
                                kind='clearance', at=21,
                                commander='ic-li')['reason'], 'clearance_not_signed')
        # Situation notices are allowed while the incident is still open and
        # carry the current missing list.
        situation = self.r(op='notice', id='n-sit', alarm_id='a1', kind='situation',
                           at=21, commander='ic-li', content='search in progress')
        self.assertEqual(situation['decision'], 'issued')
        self.assertEqual([m['worker'] for m in situation['missing']], ['zheng'])

    def test_writes_are_idempotent_and_full_history_replays(self):
        self.load_acceptance_facts()
        # Replaying an identical alarm and sighting does not duplicate rows.
        self.assertEqual(self.r(op='alarm', alarm_id='a1', zone='edge-room', at=20)['decision'], 'reused')
        self.assertEqual(self.r(op='sighting', id='tool-19', worker='zheng', kind='tool',
                                location='inside', at=19,
                                witness='cabinet-reader-5')['decision'], 'reused')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM sr_sightings').fetchone()[0], 2)
        # Read models run through the same decision ledger and must reproduce.
        self.r(op='status', alarm_id='a1')
        self.r(op='timeline', alarm_id='a1')
        path = str(Path(self.tmp.name) / 'replay.sqlite')
        # Physical snapshot: lazy tables (site_permits, sr_*, ...) must all
        # exist before store.replay replays the decision ledger into them.
        snapshot = connect(path)
        self.db.backup(snapshot)
        snapshot.close()
        result = replay(path, {'site_response': site_response})
        self.assertTrue(result['verified'], result['divergences'])
        self.assertGreater(result['decision_count'], 0)


if __name__ == '__main__':
    unittest.main()
