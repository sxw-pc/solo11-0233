import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect, replay as store_replay
from cloudlab.power_meter import capture
from cloudlab.power_dispatch import provisional_plan
from cloudlab import power_recovery as pr
from cloudlab import registry, route


class RecoveryBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'incident.sqlite')
        self.db = connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def cmd(self, payload):  # dispatch one audited power_recovery command
        return pr.run(self.db, payload)

    # -- canonical incident fixture pieces -----------------------------------
    def telemetry(self, at=11):
        self.cmd(dict(op='open_case', id='inc', at=11, service='svc', tenant='cust1', plan_id='p2'))
        self.cmd(dict(op='mains_lost', id='grid-down', case='inc', at=11))
        self.cmd(dict(op='bind_meter', id='m-grid', source='grid', generation=2, feed='mains'))
        self.cmd(dict(op='bind_meter', id='m-ups', source='ups_input', generation=2, feed='mains'))
        self.cmd(dict(op='bind_meter', id='m-bat', source='battery', generation=3, feed='battery'))
        self.cmd(dict(op='reading', id='r-grid', meter='m-grid', at=10, watts=100, breaker='closed'))
        self.cmd(dict(op='reading', id='r-bat', meter='m-bat', at=11, watts=20))
        # UPS input meter re-sends the old measurement at time 11; the value
        # was actually measured at time 10.
        self.cmd(dict(op='reading', id='r-ups', meter='m-ups', at=10, received_at=11, watts=100))

    def proofs(self, label='closed'):
        self.cmd(dict(op='register_switch', id='q-mains', kind='mains_isolator',
                      label=label, at=11))
        self.cmd(dict(op='receipt', id='rcpt-iso', kind='isolation', subject='q-mains',
                      at=12, observed='open', independent=True, method='direct_contact_test'))
        self.cmd(dict(op='receipt', id='rcpt-abf', kind='anti_backfeed', subject='q-mains', at=12))

    def battery(self, **kw):
        payload = dict(op='register_battery', id='bat1', proven_watts=20,
                       nominal_energy=240, soc_bp=10000, temp_c=20)
        payload.update(kw)
        return self.cmd(payload)

    def generator(self, **kw):
        payload = dict(op='register_generator', id='gen1', rated_watts=60,
                       fuel=100, burn_per_tick=1, started=True, test_watts=40)
        payload.update(kw)
        return self.cmd(payload)

    def contract(self):
        return self.cmd(dict(
            op='contract', id='ct1', customer='cust1', case='inc', generation=1, effective_at=1,
            loads=[
                {'id': 'lcrit', 'watts': 12, 'tier': 'critical'},
                {'id': 'fc1-load', 'watts': 9, 'tier': 'interruptible',
                 'circuit': 'fc1', 'restore_order': 1},
                {'id': 'fc2-load', 'watts': 9, 'tier': 'interruptible',
                 'circuit': 'fc2', 'restore_order': 2},
            ]))

    def routed_service(self):
        registry.run(self.db, dict(op='register', id='a', service='svc', region='east',
                                   capacity=120, generation=1))
        registry.run(self.db, dict(op='attest', id='a', revision=1, cert_region='east'))
        registry.run(self.db, dict(op='renew', id='a', revision=1, until=100))
        route.run(self.db, dict(op='draft', id='p', service='svc', generation=1,
                                weights={'east': 100}))
        route.run(self.db, dict(op='plan', id='p', plan_id='pp', now=10))
        route.run(self.db, dict(op='activate', id='p', plan_id='pp', now=10))
        return route.run(self.db, dict(op='decide', service='svc', tenant='cust1', now=10))


class ProvisionalBaselineTest(RecoveryBase):
    def test_latest_readings_still_sum_to_120(self):
        # Preserve the existing enhanced behaviour exactly.
        capture(self.db, 'g', 'grid', 10, 100, 'closed')
        self.assertEqual(provisional_plan(self.db, 'p1', 10)['watts'], 100)
        capture(self.db, 'b', 'battery', 11, 20, 'closed')
        self.assertEqual(provisional_plan(self.db, 'p2', 11)['watts'], 120)

    def test_physical_assessment_recovers_20_not_120(self):
        capture(self.db, 'g', 'grid', 10, 100, 'closed')
        capture(self.db, 'b', 'battery', 11, 20, 'closed')
        provisional_plan(self.db, 'p2', 11)
        self.cmd(dict(op='open_case', id='inc', at=11, plan_id='p2'))
        self.cmd(dict(op='mains_lost', id='gd', case='inc', at=11))
        self.cmd(dict(op='bind_meter', id='m-grid', source='grid', feed='mains'))
        self.cmd(dict(op='bind_meter', id='m-bat', source='battery', feed='battery'))
        self.cmd(dict(op='reading', id='r-grid', meter='m-grid', at=10, watts=100))
        self.cmd(dict(op='reading', id='r-bat', meter='m-bat', at=11, watts=20))
        result = self.cmd(dict(op='assess', id='inc', at=12))
        self.assertEqual(result['provisional_watts'], 120)
        self.assertEqual(result['deduped_feed_watts'], 20)
        self.assertEqual([e['reason'] for e in result['telemetry']['excluded']],
                         ['stale_pre_outage_energy'])


class TelemetryDedupTest(RecoveryBase):
    def test_ups_replay_and_duplicate_feed_do_not_add_supply(self):
        self.telemetry()
        result = self.cmd(dict(op='assess', id='inc', at=12))
        # Naive per-source plan now sees grid + battery + ups_input = 220.
        self.assertEqual(result['naive_latest_sum'], 220)
        self.assertEqual(result['deduped_feed_watts'], 20)
        reasons = {e['id']: e['reason'] for e in result['telemetry']['excluded']}
        self.assertEqual(reasons['r-grid'], 'stale_pre_outage_energy')
        self.assertEqual(reasons['r-ups'], 'stale_pre_outage_energy')
        feeds = {f['feed']: f['watts'] for f in result['telemetry']['feeds']}
        self.assertEqual(feeds, {'battery': 20})

    def test_same_energy_at_two_metering_points_counted_once(self):
        # UPS input and battery output meter the same electrical contribution.
        self.cmd(dict(op='bind_meter', id='m-in', source='ups_input', feed='shared-dc'))
        self.cmd(dict(op='bind_meter', id='m-out', source='battery_output', feed='shared-dc'))
        self.cmd(dict(op='reading', id='z1', meter='m-in', at=12, watts=20))
        self.cmd(dict(op='reading', id='z2', meter='m-out', at=12, watts=20))
        view = pr.telemetry_view(self.db, 12)
        self.assertEqual(view['counted_feeds_watts'], 20)
        self.assertEqual(len(view['feeds']), 1)
        self.assertEqual(view['feeds'][0]['meters'], ['z1', 'z2'])

    def test_old_device_generation_is_not_current_telemetry(self):
        self.cmd(dict(op='bind_meter', id='m1', source='battery', generation=3, feed='bat'))
        blocked = self.cmd(dict(op='reading', id='old', meter='m1', generation=2, at=12, watts=20))
        self.assertEqual(blocked['decision'], 'blocked')
        self.assertEqual(blocked['reason'], 'telemetry_binding_mismatch')

    def test_duplicate_reading_id_is_reused_not_double_inserted(self):
        self.cmd(dict(op='bind_meter', id='m1', source='battery', feed='bat'))
        payload = dict(op='reading', id='same', meter='m1', at=11, watts=20)
        self.assertEqual(self.cmd(payload)['decision'], 'captured')
        self.assertEqual(self.cmd(payload)['decision'], 'reused')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM pr_readings').fetchone()[0], 1)


class SwitchLabelVersusPhysicalTest(RecoveryBase):
    def test_field_open_overrides_remote_closed_label(self):
        self.proofs(label='closed')
        gate = pr.isolation_gate(self.db)
        self.assertTrue(gate['isolation_proven'])
        self.assertTrue(gate['anti_backfeed_proven'])
        self.assertTrue(gate['label_contradicted'])
        self.assertEqual(gate['remote_label'], 'closed')
        self.assertEqual(gate['physical_state'], 'open')

    def test_breaker_label_carried_by_old_meter_sample_is_overridden(self):
        # No switch row: the only "closed" label rides on the grid sample.
        self.cmd(dict(op='reading', id='g', source='grid', at=10, watts=100, breaker='closed'))
        self.cmd(dict(op='receipt', id='iso', kind='isolation', subject='mains-isolator',
                      at=12, observed='open', independent=True))
        self.cmd(dict(op='receipt', id='abf', kind='anti_backfeed', at=12))
        gate = pr.isolation_gate(self.db)
        self.assertEqual(gate['remote_label'], 'closed')
        self.assertTrue(gate['isolation_proven'])
        self.assertTrue(gate['label_contradicted'])

    def test_console_open_label_without_field_receipt_is_not_proof(self):
        self.cmd(dict(op='register_switch', id='q-mains', kind='mains_isolator',
                      label='open', at=11))
        gate = pr.isolation_gate(self.db)
        self.assertFalse(gate['isolation_proven'])
        self.assertEqual(gate['reason'], 'missing_isolation_receipt')

    def test_non_independent_console_receipt_cannot_isolate(self):
        self.cmd(dict(op='register_switch', id='q-mains', kind='mains_isolator'))
        self.cmd(dict(op='receipt', id='console-says-open', kind='isolation',
                      subject='q-mains', at=12, observed='open', independent=False,
                      source='console'))
        gate = pr.isolation_gate(self.db)
        self.assertFalse(gate['isolation_proven'])
        self.assertEqual(gate['reason'], 'missing_isolation_receipt')

    def test_field_receipt_closed_blocks_route_a(self):
        self.telemetry()
        self.contract()
        self.battery()
        self.generator()
        self.cmd(dict(op='register_switch', id='q-mains', kind='mains_isolator', label='open'))
        self.cmd(dict(op='receipt', id='iso-closed', kind='isolation', subject='q-mains',
                      at=12, observed='closed', independent=True))
        self.cmd(dict(op='receipt', id='abf', kind='anti_backfeed', subject='q-mains', at=12))
        result = self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(result['decision'], 'blocked')
        self.assertEqual(result['reason'], 'isolation_not_open')


class GeneratorAndFuelTest(RecoveryBase):
    def _ready_for_a(self, **gen_kw):
        self.telemetry()
        self.proofs()
        self.contract()
        self.battery()
        self.generator(**gen_kw)

    def test_start_failure_blocks_route_a(self):
        self._ready_for_a(started=False)
        self.cmd(dict(op='start_generator', id='gen1', at=12, ok=False))
        result = self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(result['reason'], 'generator_start_failed')

    def test_missing_start_receipt_blocks(self):
        self._ready_for_a(started=False)
        result = self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(result['reason'], 'missing_start_receipt')

    def test_nameplate_without_load_test_cannot_promise_40(self):
        self._ready_for_a()
        self.db.execute('UPDATE pr_generators SET test_watts=NULL')
        result = self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(result['reason'], 'missing_load_test')

    def test_fuel_shortage_blocks_whole_window(self):
        self._ready_for_a(fuel=3)
        result = self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(result['reason'], 'insufficient_fuel')
        self.assertEqual(result['generator']['fuel_required'], 8)


class BatteryDeratingTest(RecoveryBase):
    def test_temperature_curve_is_deterministic_integer_basis_points(self):
        self.assertEqual(pr.temperature_factor_bp(25), 10000)
        self.assertEqual(pr.temperature_factor_bp(10), 10000)
        self.assertEqual(pr.temperature_factor_bp(0), 8000)
        self.assertEqual(pr.temperature_factor_bp(-15), 5000)

    def test_cold_and_consumed_periods_shrink_route_b_window(self):
        # nominal 200 -> at -15 C only 100 energy remains after thermal derate.
        self.battery(nominal_energy=200, temp_c=-15)
        view = pr.battery_view(self.db, 'bat1')
        self.assertEqual(view['temp_factor_bp'], 5000)
        self.assertEqual(view['available_energy'], 100)
        # Two ticks at 12 W already consumed (24 energy).
        self.cmd(dict(op='consume_battery', id='use1', battery='bat1', at=12, watts=12, ticks=2))
        view = pr.battery_view(self.db, 'bat1')
        self.assertEqual(view['available_energy'], 76)
        # 7 ticks need 84 > 76 -> cannot cover the window.
        check = pr.battery_view(self.db, 'bat1', ticks=7, load_watts=12)
        self.assertFalse(check['can_support'])

    def test_low_soc_blocks_route_b_duration(self):
        self.telemetry()
        self.contract()
        # All interruptible loads are shed first, so connected load is 12 W;
        # SOC 40% of 240 = 96 energy, enough for 8 ticks*12=96 exactly.
        self.battery(nominal_energy=240, soc_bp=4000)
        self.cmd(dict(op='shed_circuit', id='s1', load_id='fc1-load', at=13))
        self.cmd(dict(op='shed_circuit', id='s2', load_id='fc2-load', at=13))
        ok = self.cmd(dict(op='select_route', id='inc', route='B', at=13, ticks=8))
        self.assertEqual(ok['decision'], 'selected')
        # One tick longer needs 108 > 96.
        self.db.execute("UPDATE pr_cases SET route=NULL WHERE id='inc'")
        longer = self.cmd(dict(op='select_route', id='inc', route='B', at=13, ticks=9))
        self.assertEqual(longer['reason'], 'battery_duration_shortfall')


class ContractEffectiveTimeTest(RecoveryBase):
    def test_only_contract_effective_at_decision_time_classifies_loads(self):
        self.cmd(dict(op='open_case', id='inc', at=11, tenant='cust1'))
        self.cmd(dict(op='contract', id='ct-now', customer='cust1', case='inc',
                      generation=1, effective_at=1, loads=[
                          {'id': 'crit', 'watts': 12, 'tier': 'critical'},
                          {'id': 'inter', 'watts': 18, 'tier': 'interruptible'}]))
        # A future sales contract adds a big interruptible load only at t=30.
        self.cmd(dict(op='contract', id='ct-future', customer='cust1', case='inc',
                      generation=2, effective_at=30, loads=[
                          {'id': 'future-load', 'watts': 50, 'tier': 'interruptible'}]))
        during_outage = pr.case_status(self.db, 'inc', at=12)
        self.assertEqual(during_outage['critical_watts'], 12)
        self.assertEqual(during_outage['interruptible_watts'], 18)
        self.assertEqual(during_outage['total_watts'], 30)
        future = pr.case_status(self.db, 'inc', at=31)
        self.assertEqual(future['interruptible_watts'], 68)
        self.assertEqual(future['total_watts'], 80)


class RouteAGeneratorTest(RecoveryBase):
    def setUp(self):
        super().setUp()
        self.telemetry()
        self.proofs()
        self.contract()
        self.battery()
        self.generator()

    def test_route_a_powers_all_30_and_records_fuel_and_switch_receipts(self):
        chosen = self.cmd(dict(op='select_route', id='inc', route='甲', at=12, ticks=8))
        self.assertEqual(chosen['decision'], 'selected')
        self.assertEqual(chosen['route'], 'A')
        self.assertEqual(chosen['total_watts'], 30)
        # Route exclusivity is enforced at selection time.
        other = self.cmd(dict(op='select_route', id='inc', route='battery', at=12, ticks=8))
        self.assertEqual(other['decision'], 'blocked')
        self.assertEqual(other['reason'], 'route_already_committed')
        # A close command without a physical execution receipt cannot switch.
        no_proof = self.cmd(dict(op='execute_route', id='inc', at=12))
        self.assertEqual(no_proof['reason'], 'missing_close_execution_receipt')
        done = self.cmd(dict(op='execute_route', id='inc', at=12, close_ok=True))
        self.assertEqual(done['decision'], 'energized')
        self.assertEqual(done['source'], 'generator')
        self.assertEqual(done['fuel_consumed'], 8)
        self.assertEqual(done['fuel_remaining'], 92)
        # Fuel asset and switching receipts are durable rows.
        ledger = self.db.execute("SELECT delta,balance FROM pr_fuel_ledger WHERE id='fuel-inc'").fetchone()
        self.assertEqual(tuple(ledger), (-8, 92))
        bus = self.db.execute("SELECT source,breaker FROM pr_buses WHERE id='independent_bus'").fetchone()
        self.assertEqual(tuple(bus), ('generator', 'q-gen'))
        cmd_row = self.db.execute("SELECT state FROM pr_commands WHERE id='transfer-A-inc'").fetchone()
        self.assertEqual(cmd_row[0], 'transferred')
        status = pr.case_status(self.db, 'inc')
        self.assertEqual(status['connected_watts'], 30)
        self.assertEqual(status['shed_watts'], 0)
        # Still cannot add the battery arrangement afterwards.
        again = self.cmd(dict(op='select_route', id='inc', route='B', at=13))
        self.assertEqual(again['reason'], 'route_already_committed')


class RouteBHalfShedAndNoticeTest(RecoveryBase):
    def setUp(self):
        super().setUp()
        self.telemetry()
        self.battery()
        self.contract()

    def test_half_shed_failure_blocks_route_b(self):
        ok = self.cmd(dict(op='shed_circuit', id='s1', load_id='fc1-load', at=13, ok=True))
        self.assertEqual(ok['decision'], 'shed')
        bad = self.cmd(dict(op='shed_circuit', id='s2', load_id='fc2-load', at=13, ok=False))
        self.assertEqual(bad['decision'], 'blocked')
        self.assertEqual(bad['reason'], 'shed_execution_failed')
        choice = self.cmd(dict(op='select_route', id='inc', route='B', at=13, ticks=8))
        self.assertEqual(choice['decision'], 'blocked')
        self.assertEqual(choice['reason'], 'load_shed_failed')
        self.assertEqual(choice['connected_watts'], 21)
        self.assertEqual(choice['unshed_loads'], ['fc2-load'])
        # A new, receipted attempt really opens the second circuit.
        retry = self.cmd(dict(op='shed_circuit', id='s3', load_id='fc2-load', at=14, ok=True))
        self.assertEqual(retry['decision'], 'shed')
        choice2 = self.cmd(dict(op='select_route', id='inc', route='乙', at=14, ticks=8))
        self.assertEqual(choice2['decision'], 'selected')
        self.assertEqual(choice2['route'], 'B')

    def test_critical_load_cannot_be_shed(self):
        refused = self.cmd(dict(op='shed_circuit', id='s-crit', load_id='lcrit', at=13))
        self.assertEqual(refused['decision'], 'blocked')
        self.assertEqual(refused['reason'], 'critical_load_protected')
        self.assertEqual(self.db.execute("SELECT state FROM pr_loads WHERE id='lcrit'").fetchone()[0],
                         'connected')

    def test_notification_bounce_then_alternate_delivery_and_correction(self):
        bounce = self.cmd(dict(op='notify', id='n-bad', case='inc', customer='cust1',
                               at=14, channel='email', status='bounced'))
        self.assertEqual(bounce['decision'], 'bounced')
        status = pr.case_status(self.db, 'inc')
        self.assertEqual(status['notifications']['bounced'], ['n-bad'])
        self.assertIsNone(status['notifications']['latest_received'])
        delivered = self.cmd(dict(op='notify', id='n-ok', case='inc', customer='cust1',
                                  at=15, channel='sms', status='delivered',
                                  snapshot={'service': 'critical_only', 'shed_watts': 18}))
        self.assertEqual(delivered['decision'], 'delivered')
        status = pr.case_status(self.db, 'inc')
        self.assertEqual(status['notifications']['delivered'], ['n-ok'])
        self.assertEqual(status['notifications']['latest_received']['service'], 'critical_only')
        correction = self.cmd(dict(op='notify', id='n-corr', case='inc', customer='cust1',
                                   at=30, channel='sms', status='delivered', corrects='n-ok',
                                   snapshot={'service': 'fully_restored'}))
        self.assertEqual(correction['decision'], 'delivered')
        status = pr.case_status(self.db, 'inc')
        self.assertEqual(status['notifications']['latest_received']['service'], 'fully_restored')
        self.assertEqual(status['notifications']['trail_count'], 3)


class RestoreInterlockAndHandoffTest(RecoveryBase):
    def _route_b_active(self):
        self.telemetry()
        self.battery()
        self.contract()
        self.cmd(dict(op='shed_circuit', id='s1', load_id='fc1-load', at=13))
        self.cmd(dict(op='shed_circuit', id='s2', load_id='fc2-load', at=13))
        self.cmd(dict(op='select_route', id='inc', route='B', at=13, ticks=8))
        self.cmd(dict(op='notify', id='n1', case='inc', customer='cust1', at=14,
                      status='delivered', snapshot={'service': 'critical_only'}))
        self.assertEqual(self.cmd(dict(op='execute_route', id='inc', at=14))['decision'],
                         'critical_active')

    def test_mains_return_never_parallels_sources_and_loads_stay_shed(self):
        self._route_b_active()
        returned = self.cmd(dict(op='restore_mains', id='inc', at=20))
        self.assertEqual(returned['decision'], 'mains_returned')
        self.assertFalse(returned['paralleling'])
        self.assertTrue(returned['loads_not_auto_restored'])
        # Battery still feeds the critical bus; closing mains now would parallel.
        premature = self.cmd(dict(op='transfer', id='t-bad', at=20, bus='critical_bus',
                                  connect='mains', close_ok=True))
        self.assertEqual(premature['decision'], 'blocked')
        self.assertEqual(premature['reason'], 'paralleling_forbidden')
        # Out-of-order reconnection is refused.
        ooo = self.cmd(dict(op='reconnect_load', id='r2', load_id='fc2-load', at=21))
        self.assertEqual(ooo['reason'], 'out_of_sequence')
        # Even with mains physically back, handoff before receipts is blocked.
        early = self.cmd(dict(op='handoff', id='inc', at=21))
        self.assertIn(early['reason'], ('mains_transfer_incomplete', 'unrestored_loads'))
        # Prove battery breaker open, then break-before-make to mains.
        self.cmd(dict(op='receipt', id='rcpt-batopen', kind='breaker_open',
                      subject='q-bat', at=21))
        transfer = self.cmd(dict(op='transfer', id='t-mains', at=21, bus='critical_bus',
                                 connect='mains', close_ok=True))
        self.assertEqual(transfer['decision'], 'transferred')
        self.assertFalse(transfer['paralleling'])
        bus = self.db.execute("SELECT source FROM pr_buses WHERE id='critical_bus'").fetchone()
        self.assertEqual(bus[0], 'mains')
        # Still no load marked restored without its own close receipt.
        after_transfer = self.cmd(dict(op='handoff', id='inc', at=21))
        self.assertEqual(after_transfer['reason'], 'unrestored_loads')
        self.assertEqual(after_transfer['unrestored_loads'], ['fc1-load', 'fc2-load'])
        self.cmd(dict(op='reconnect_load', id='r1', load_id='fc1-load', at=22))
        self.cmd(dict(op='reconnect_load', id='r2b', load_id='fc2-load', at=23))
        done = self.cmd(dict(op='handoff', id='inc', at=24))
        self.assertEqual(done['decision'], 'handed_over')

    def test_route_a_mains_close_needs_generator_open_not_isolation_receipt(self):
        self.telemetry()
        self.proofs()
        self.contract()
        self.generator()
        self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.cmd(dict(op='execute_route', id='inc', at=12, close_ok=True))
        self.cmd(dict(op='restore_mains', id='inc', at=20))
        # rcpt-iso proves q-mains open; it must NOT prove q-gen open.
        bad = self.cmd(dict(op='transfer', id='tb', at=20, bus='independent_bus',
                            connect='mains', close_ok=True))
        self.assertEqual(bad['reason'], 'paralleling_forbidden')
        self.cmd(dict(op='receipt', id='gen-open', kind='breaker_open', subject='q-gen', at=20))
        good = self.cmd(dict(op='transfer', id='tg', at=21, bus='independent_bus',
                             connect='mains', close_ok=True))
        self.assertEqual(good['decision'], 'transferred')


class ReplayAndRoutingTest(RecoveryBase):
    def _canonical_samples_with_plan(self):
        # Bound telemetry first two sources, freeze the 120 W provisional plan,
        # then admit the stale UPS re-send.
        self.cmd(dict(op='open_case', id='inc', at=11, service='svc', tenant='cust1', plan_id='p2'))
        self.cmd(dict(op='mains_lost', id='gd', case='inc', at=11))
        self.cmd(dict(op='bind_meter', id='m-grid', source='grid', feed='mains'))
        self.cmd(dict(op='bind_meter', id='m-bat', source='battery', feed='battery'))
        self.cmd(dict(op='reading', id='r-grid', meter='m-grid', at=10, watts=100))
        self.cmd(dict(op='reading', id='r-bat', meter='m-bat', at=11, watts=20))
        plan = self.cmd(dict(op='provisional_plan', plan_id='p2', at=11))
        self.assertEqual(plan['watts'], 120)
        self.cmd(dict(op='bind_meter', id='m-ups', source='ups_input', feed='mains'))
        self.cmd(dict(op='reading', id='r-ups', meter='m-ups', at=10, received_at=11, watts=100))

    def test_full_route_b_replays_after_power_loss_restart(self):
        route_decide = self.routed_service()
        self.assertEqual(route_decide['decision'], 'routed')
        self._canonical_samples_with_plan()
        self.battery()
        self.contract()
        self.cmd(dict(op='shed_circuit', id='s1', load_id='fc1-load', at=13))
        self.cmd(dict(op='shed_circuit', id='s2', load_id='fc2-load', at=13, ok=False))
        self.cmd(dict(op='select_route', id='inc', route='B', at=13, ticks=8))
        self.cmd(dict(op='shed_circuit', id='s3', load_id='fc2-load', at=14))
        self.assertEqual(self.cmd(dict(op='select_route', id='inc', route='B', at=14, ticks=8))['decision'],
                         'selected')
        self.cmd(dict(op='notify', id='n-bad', case='inc', at=14, status='bounced'))
        self.cmd(dict(op='notify', id='n-ok', case='inc', at=15, status='delivered',
                      snapshot={'service': 'critical_only'}))
        self.cmd(dict(op='execute_route', id='inc', at=15))
        self.cmd(dict(op='restore_mains', id='inc', at=20))
        self.cmd(dict(op='receipt', id='bopen', kind='breaker_open', subject='q-bat', at=20))
        self.cmd(dict(op='transfer', id='tm', at=20, bus='critical_bus', connect='mains', close_ok=True))
        self.cmd(dict(op='reconnect_load', id='r1', load_id='fc1-load', at=21))
        self.cmd(dict(op='reconnect_load', id='r2', load_id='fc2-load', at=22))
        self.cmd(dict(op='notify', id='n-corr', case='inc', at=22, status='delivered',
                      corrects='n-ok', snapshot={'service': 'fully_restored'}))
        handoff = self.cmd(dict(op='handoff', id='inc', at=23))
        self.assertEqual(handoff['decision'], 'handed_over')
        self.assertTrue(handoff['route_ref']['committed'])
        self.assertEqual(handoff['route_ref']['endpoint'], 'a')

        # Simulate console power loss: close and reopen the durable database.
        self.db.close()
        self.db = connect(self.path)
        persisted = pr.case_status(self.db, 'inc')
        self.assertEqual(persisted['state'], 'closed')
        self.assertEqual(persisted['route'], 'B')
        self.assertEqual(persisted['notifications']['bounced'], ['n-bad'])
        self.assertEqual(persisted['notifications']['delivered'], ['n-ok', 'n-corr'])
        self.assertEqual(persisted['notifications']['latest_received']['service'],
                         'fully_restored')

        result = pr.replay(self.path)
        self.assertTrue(result['verified'], result['divergences'])

    def test_route_a_and_route_tables_replay_together(self):
        decide = self.routed_service()
        self._canonical_samples_with_plan()
        self.proofs()
        self.generator()
        self.contract()
        self.cmd(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.cmd(dict(op='execute_route', id='inc', at=12, close_ok=True))
        # The committed cloud route is still reusable during handover.
        again = route.run(self.db, dict(op='decide', service='svc', tenant='cust1', now=12))
        self.assertEqual(again['decision'], 'reused')
        self.assertEqual(again['endpoint'], decide['endpoint'])
        result = store_replay(self.path, {
            'power_recovery': pr, 'registry': registry, 'route': route})
        self.assertTrue(result['verified'], result['divergences'])

    def test_standalone_replay_helper_rebuilds_incident(self):
        self._canonical_samples_with_plan()
        result = pr.replay(self.path)
        self.assertTrue(result['verified'], result['divergences'])
        self.assertGreater(result['decision_count'], 0)


class CanonicalIncidentTwoRoutesTest(unittest.TestCase):
    """The exact incident from the accident record, two identical worlds."""

    def _world(self):
        db = connect(':memory:')
        run = lambda p: pr.run(db, p)  # noqa: E731
        run(dict(op='open_case', id='inc', at=11, tenant='cust1', plan_id='p2'))
        run(dict(op='mains_lost', id='gd', at=11))
        run(dict(op='bind_meter', id='mg', source='grid', generation=2, feed='mains'))
        run(dict(op='bind_meter', id='mu', source='ups_input', generation=2, feed='mains'))
        run(dict(op='bind_meter', id='mb', source='battery', generation=3, feed='battery'))
        run(dict(op='reading', id='g10', meter='mg', at=10, watts=100, breaker='closed'))
        run(dict(op='reading', id='b11', meter='mb', at=11, watts=20))
        run(dict(op='provisional_plan', plan_id='p2', at=11))  # 100 + 20 = 120
        run(dict(op='reading', id='u10', meter='mu', at=10, received_at=11, watts=100))
        run(dict(op='register_switch', id='q-mains', kind='mains_isolator', label='closed', at=11))
        run(dict(op='receipt', id='iso', kind='isolation', subject='q-mains', at=12, observed='open'))
        run(dict(op='receipt', id='abf', kind='anti_backfeed', subject='q-mains', at=12))
        run(dict(op='register_battery', id='bat1', proven_watts=20, nominal_energy=240, temp_c=20))
        run(dict(op='register_generator', id='gen1', rated_watts=60, fuel=100,
                 burn_per_tick=1, started=True, test_watts=40))
        run(dict(op='contract', id='ct', customer='cust1', case='inc', effective_at=1, loads=[
            {'id': 'critical', 'watts': 12, 'tier': 'critical'},
            {'id': 'interruptible', 'watts': 18, 'tier': 'interruptible'}]))
        return db, run

    def test_recorded_numbers_and_two_distinct_fulfillable_routes(self):
        db, run = self._world()
        assessed = run(dict(op='assess', id='inc', at=12))
        self.assertEqual(assessed['provisional_watts'], 120)   # naive plan
        self.assertEqual(assessed['deduped_feed_watts'], 20)    # real continuous supply
        self.assertEqual(assessed['total_watts'], 30)

        # Route A: proven genset + isolation carries the full 30 W.
        a = run(dict(op='select_route', id='inc', route='A', at=12, ticks=8))
        self.assertEqual(a['decision'], 'selected')
        done_a = run(dict(op='execute_route', id='inc', at=12, close_ok=True))
        self.assertEqual(done_a['source'], 'generator')
        status_a = pr.case_status(db, 'inc')
        self.assertEqual(status_a['connected_watts'], 30)
        self.assertEqual(status_a['shed_watts'], 0)
        self.assertEqual(done_a['fuel_remaining'], 92)
        db.close()

        db, run = self._world()
        # Route B: really shed the 18 W (one receipt here), notify, battery 12 W.
        shed = run(dict(op='shed_circuit', id='shed18', load_id='interruptible', at=13))
        self.assertEqual(shed['decision'], 'shed')
        b = run(dict(op='select_route', id='inc', route='B', at=13, ticks=8))
        self.assertEqual(b['decision'], 'selected')
        done_b = run(dict(op='execute_route', id='inc', at=13))
        self.assertEqual(done_b['decision'], 'critical_active')
        self.assertEqual(done_b['critical_watts'], 12)
        status_b = pr.case_status(db, 'inc')
        self.assertEqual(status_b['connected_watts'], 12)
        self.assertEqual(status_b['shed_watts'], 18)
        # No fuel asset is consumed on route B.
        self.assertEqual(db.execute('SELECT fuel FROM pr_generators').fetchone()[0], 100)
        db.close()


if __name__ == '__main__':
    unittest.main()
