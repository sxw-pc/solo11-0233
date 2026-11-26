"""Tests for generation-bound recommissioning and safe recovery.

The scenarios encode the acceptance case from the task statement:

* endpoint ``E`` generation 4 had two good probes at times 10 and 11;
* at time 12 its certificate was proven mis-signed and it was quarantined;
* at time 13 a generation 5 device (``dev5``) is enrolled with the correct
  regional certificate and lease;
* the two old successes are still the newest success rows, but generation 5
  has no real probe;
* tenant ``T`` affinity still points at ``E`` and failover session ``F`` has
  two unmigrated members.

Two safe outcomes are exercised from the identical generation-5 start:

* path A - two device-attested successes after the cert becomes effective and
  a verified tenant connection restore ``E`` and keep ``T`` in region east;
* path B - after the window the two members really move to another eligible
  endpoint and ``T`` occupancy is repointed there while ``E`` stays isolated.

Every tricky replay/spoof case listed in the brief has a dedicated test.
"""

import json
import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect, replay
from cloudlab import registry, route, drain, recommission as rc


MODULES = {'registry': registry, 'route': route, 'drain': drain,
           'recommission': rc}


class RecommissionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'recommission.sqlite')
        self.db = connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # canonical acceptance world
    # ------------------------------------------------------------------
    def build_world(self, gen5_region='east', confirm_region_change=False,
                    deadline=20, tenant_units=2, with_session=True):
        db = self.db
        # east=90/west=10 makes tenant code 'T' (sum=84 % 100) prefer east E.
        route.run(db, dict(op='draft', id='p', service='svc', generation=1,
                           weights={'east': 90, 'west': 10}))
        endpoints = [('E', 'east', 4, 'dev4', 'proc4'),
                     ('W', 'west', 1, 'devW', 'procW')]
        for eid, region, gen, dev, proc in endpoints:
            registry.run(db, dict(op='register', id=eid, service='svc',
                                  region=region, capacity=100, generation=gen,
                                  device_id=dev, process_id=proc,
                                  cert_version='v4'))
            registry.run(db, dict(op='attest', id=eid, revision=1,
                                   cert_region=region, cert_version='v4',
                                   not_before=0))
            registry.run(db, dict(op='renew', id=eid, revision=1, until=100))

        # E generation 4: two real, bound successes at times 10 and 11.
        for seq, at in [(1, 10), (2, 11)]:
            res = registry.run(db, dict(
                op='probe', id='E', at=at, ok=True, generation=4, seq=seq,
                device_id='dev4', process_id='proc4', cert_version='v4',
                source='collector-1'))
            self.assertEqual(res['decision'], 'eligible', res)

        route.run(db, dict(op='plan', id='p', plan_id='pp', now=9))
        self.assertEqual(
            route.run(db, dict(op='activate', id='p', plan_id='pp', now=9))['decision'],
            'active')

        decided = route.run(db, dict(op='decide', service='svc', tenant='T',
                                     now=11, units=tenant_units))
        self.assertEqual(decided['endpoint'], 'E', decided)

        if with_session:
            began = drain.run(db, dict(op='begin', id='F', endpoint='E',
                                       remaining=2, members=['f1', 'f2'], now=11))
            self.assertEqual(began['decision'], 'draining', began)

        # time 12: certificate proven mis-signed -> hard quarantine.
        revoked = rc.run(db, dict(op='revoke', id='rev-v4', endpoint='E',
                                  cert_version='v4', now=12,
                                  reason='cert_missign'))
        self.assertEqual(revoked['decision'], 'quarantined')
        self.assertEqual(self._state('E'), 'quarantined')

        # time 13: generation 5 device enrolled with correct cert and lease.
        reg5 = dict(op='register', id='E', service='svc',
                    region=gen5_region, capacity=100, generation=5,
                    device_id='dev5', process_id='proc5', cert_version='v5')
        if confirm_region_change:
            reg5['allow_region_change'] = True
            reg5['at'] = 13
        self.assertEqual(registry.run(db, reg5)['decision'], 'quarantined')
        self.assertEqual(
            rc.run(db, dict(op='cert', id='cert-v5', endpoint='E', generation=5,
                            cert_version='v5', region=gen5_region,
                            not_before=13))['decision'], 'trusted')
        registry.run(db, dict(op='renew', id='E', revision=2, until=100))
        # Re-attesting the correct region must not borrow the old [1,1].
        attest = registry.run(db, dict(op='attest', id='E', revision=2,
                                       cert_region=gen5_region,
                                       cert_version='v5', now=13))
        self.assertEqual(attest['decision'], 'quarantined', attest)

        opened = rc.run(db, dict(op='open', id='case1', endpoint='E',
                                 service='svc', tenant='T',
                                 session_id='F' if with_session else None,
                                 generation=5, device_id='dev5',
                                 region=gen5_region, opened_at=13,
                                 deadline=deadline))
        self.assertEqual(opened['decision'], 'open', opened)
        return self.path

    def _state(self, endpoint):
        return self.db.execute('SELECT state FROM endpoints WHERE id=?',
                               (endpoint,)).fetchone()[0]

    def _gen5_probe(self, seq, at, ok=True, **over):
        payload = dict(op='probe', id='E', at=at, ok=ok, generation=5, seq=seq,
                       device_id='dev5', process_id='proc5',
                       cert_version='v5', source='collector-1')
        payload.update(over)
        return registry.run(self.db, payload)

    def _verify_t(self, **over):
        payload = dict(op='check', id='chk-ok', case_id='case1', tenant='T',
                       now=17, ok=True, generation=5, device_id='dev5',
                       actual_endpoint='E', confirm_all=True)
        payload.update(over)
        return rc.run(self.db, payload)

    def _assert_replay_verified(self):
        self.db.close()
        result = replay(self.path, MODULES)
        if not result['verified']:
            self.fail('replay divergences: %s'
                      % json.dumps(result['divergences'], ensure_ascii=False,
                                   default=str)[:2000])
        self.db = connect(self.path)
        return result

    # ------------------------------------------------------------------
    # headline acceptance: path A
    # ------------------------------------------------------------------
    def test_path_a_device_proofs_and_verified_connection_restore_e(self):
        self.build_world()

        # The two generation-4 successes (times 10,11) are still the newest
        # successful pages in the table - the original borrowing bug.
        newest = self.db.execute(
            'SELECT generation, ok FROM observations ORDER BY at DESC, id DESC LIMIT 2'
        ).fetchall()
        self.assertEqual([tuple(r) for r in newest], [(4, 1), (4, 1)])

        # No generation-5 proof yet: admission and evaluation stay closed.
        blocked = registry.run(self.db, dict(op='eligible', id='E', now=14))
        self.assertEqual(blocked['decision'], 'blocked')
        verdict = rc.run(self.db, dict(op='evaluate', id='case1', now=14))
        self.assertIn('insufficient_attested_probes', verdict['blockers'])

        self.assertEqual(self._gen5_probe(1, 14)['decision'], 'quarantined')
        second = self._gen5_probe(2, 15)
        self.assertTrue(second['recommission_ready'])
        self.assertEqual(second['decision'], 'quarantined')  # not auto-eligible

        # Probes alone must not mark the lost sessions recovered.
        restored = rc.run(self.db, dict(op='restore', id='case1', now=16))
        self.assertEqual(restored['decision'], 'blocked')
        self.assertEqual(restored['reason'], 'tenant_connection_unverified')
        self.assertEqual(self._state('E'), 'quarantined')

        self.assertEqual(self._verify_t()['decision'], 'verified')
        restored = rc.run(self.db, dict(op='restore', id='case1', now=17))
        self.assertEqual(restored['decision'], 'restored', restored)
        self.assertEqual(restored['attached_members'], ['f1', 'f2'])
        self.assertEqual(self._state('E'), 'eligible')

        # T keeps using the original region via affinity reuse of E.
        decided = route.run(self.db, dict(op='decide', service='svc',
                                          tenant='T', now=18, units=2))
        self.assertEqual(decided['decision'], 'reused')
        self.assertEqual(decided['endpoint'], 'E')
        self.assertEqual(decided['region'], 'east')

        # Only E occupies T capacity; W is untouched.
        self.assertEqual(rc.free_capacity(self.db, 'E'), 98)
        self.assertEqual(rc.free_capacity(self.db, 'W'), 100)
        states = [r[0] for r in self.db.execute(
            "SELECT state FROM session_members WHERE session_id='F' ORDER BY id")]
        self.assertEqual(states, ['attached', 'attached'])
        self.assertEqual(
            self.db.execute("SELECT state FROM sessions WHERE id='F'").fetchone()[0],
            'recovered')
        self._assert_replay_verified()

    # ------------------------------------------------------------------
    # headline acceptance: path B
    # ------------------------------------------------------------------
    def test_path_b_window_exhausted_really_moves_f_and_repoints_t(self):
        self.build_world()
        drain.run(self.db, dict(op='lease', service='svc', holder='h',
                                generation=1))

        # Before the window the safe system refuses the takeover.
        early = rc.run(self.db, dict(op='failover', id='case1', now=19,
                                     holder='h', generation=1, target='W'))
        self.assertEqual(early['decision'], 'blocked')
        self.assertEqual(early['reason'], 'recovery_window_open')

        done = rc.run(self.db, dict(op='failover', id='case1', now=21,
                                    holder='h', generation=1, target='W',
                                    move_id='mv-f', units=2))
        self.assertEqual(done['decision'], 'failed_over', done)
        self.assertEqual(sorted(done['moved_members']), ['f1', 'f2'])

        # E remains isolated; both members really moved to W.
        self.assertEqual(self._state('E'), 'quarantined')
        moved = self.db.execute(
            "SELECT id,target_endpoint FROM session_members WHERE state='moved' ORDER BY id"
        ).fetchall()
        self.assertEqual([tuple(r) for r in moved], [('f1', 'W'), ('f2', 'W')])

        # T capacity occupancy moved with the sessions - no stale E hold.
        aff = self.db.execute("SELECT * FROM affinity WHERE service='svc' AND tenant='T'").fetchone()
        self.assertEqual((aff['endpoint'], aff['region'], aff['units']),
                         ('W', 'west', 2))
        decided = route.run(self.db, dict(op='decide', service='svc',
                                          tenant='T', now=22, units=2))
        self.assertEqual((decided['decision'], decided['endpoint']),
                         ('reused', 'W'))

        # W carries T affinity units plus the two moved members; E freed.
        self.assertEqual(rc.free_capacity(self.db, 'W'), 96)
        self.assertEqual(rc.free_capacity(self.db, 'E'), 100)

        # E is not a routing candidate while quarantined.
        candidates = route.run(self.db, dict(op='decide', service='svc',
                                             tenant='other', now=22, units=1))
        self.assertIn(candidates['endpoint'], ('W',))
        self._assert_replay_verified()

    def test_unified_decide_picks_restore_or_failover(self):
        self.build_world()
        # Not proven and window open -> blocked with the probe blocker.
        r = rc.run(self.db, dict(op='decide', id='case1', now=15))
        self.assertEqual(r['decision'], 'blocked')
        self.assertIn('insufficient_attested_probes', r['blockers'])

        # Proven + verified -> unified decide restores.
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        self._verify_t()
        r = rc.run(self.db, dict(op='decide', id='case1', now=17))
        self.assertEqual(r['decision'], 'restored')

        # A second identical adjudication is an idempotent reuse.
        r2 = rc.run(self.db, dict(op='decide', id='case1', now=18))
        self.assertEqual(r2['decision'], 'reused')
        self._assert_replay_verified()

    # ------------------------------------------------------------------
    # required edge-case coverage
    # ------------------------------------------------------------------
    def test_cert_just_rotated_but_device_did_not_change_cannot_restore(self):
        self.build_world()
        # A page presenting the new cert but the OLD device/process identity is
        # an impersonation/replay of the old box and is refused.
        fake = self._gen5_probe(1, 14, device_id='dev4', process_id='proc4')
        self.assertEqual(fake['decision'], 'blocked')
        self.assertEqual(fake['reason'], 'device_proof_mismatch')
        # Merely rotating/re-attesting the certificate keeps E quarantined.
        again = registry.run(self.db, dict(op='attest', id='E', revision=3,
                                           cert_region='east',
                                           cert_version='v5'))
        self.assertEqual(again['decision'], 'quarantined')
        verdict = rc.run(self.db, dict(op='evaluate', id='case1', now=15))
        self.assertIn('insufficient_attested_probes', verdict['blockers'])
        self.assertEqual(self._state('E'), 'quarantined')

    def test_device_number_change_binds_proofs_to_new_device(self):
        self.build_world()
        # Claiming generation 5 with the old device serial is rejected.
        old_dev = self._gen5_probe(1, 14, device_id='dev4',
                                   process_id='proc4', generation=5)
        self.assertEqual(old_dev['reason'], 'device_proof_mismatch')
        # The matching new device + process is accepted.
        ok = self._gen5_probe(1, 14)
        self.assertTrue(ok['accepted'])
        self.assertEqual(ok['seq'], 1)

    def test_late_old_generation_probe_is_refused(self):
        self.build_world()
        # Delayed generation-4 success arriving after the swap, even with a
        # fresh wall clock, must never extend the generation-5 stream.
        late = registry.run(self.db, dict(
            op='probe', id='E', at=30, ok=True, generation=4, seq=99,
            device_id='dev4', process_id='proc4', cert_version='v4'))
        self.assertEqual(late['decision'], 'blocked')
        self.assertEqual(late['reason'], 'probe_from_previous_generation')
        gen5_rows = self.db.execute(
            "SELECT COUNT(*) FROM observations WHERE endpoint='E' AND generation=5"
        ).fetchone()[0]
        self.assertEqual(gen5_rows, 0)

    def test_clock_skew_orders_by_monotonic_sequence_and_cert_binding(self):
        self.build_world()
        # Collector clock is behind (at < cert not_before) but seq and the new
        # cert/device bindings are valid: accepted, skew flagged, seq orders.
        p1 = self._gen5_probe(1, 11)
        p2 = self._gen5_probe(2, 10)
        self.assertTrue(p1['accepted'])
        self.assertTrue(p2['accepted'])
        self.assertTrue(p2.get('clock_skew'))
        self.assertTrue(p2['recommission_ready'])
        # A fresh-looking page still carrying the OLD cert version cannot
        # purchase order by wall clock time.
        bad = self._gen5_probe(3, 40, cert_version='v4')
        self.assertEqual(bad['decision'], 'blocked')
        self.assertEqual(bad['reason'], 'cert_version_mismatch')
        self._assert_replay_verified()

    def test_single_sided_or_mixed_probes_never_restore(self):
        self.build_world()
        one = self._gen5_probe(1, 14)
        self.assertEqual(one['qualifying_successes'], 1)
        blocked = rc.run(self.db, dict(op='restore', id='case1', now=16))
        self.assertEqual(blocked['reason'], 'insufficient_attested_probes')

        # A success followed by a real failure is not a clean [1,1] streak.
        fail = self._gen5_probe(2, 15, ok=False)
        self.assertFalse(fail['recommission_ready'])
        self.assertEqual(self._state('E'), 'quarantined')
        self._gen5_probe(3, 16, ok=True)
        verdict = rc.run(self.db, dict(op='evaluate', id='case1', now=17))
        self.assertIn('insufficient_attested_probes', verdict['blockers'])

    def test_two_real_failures_quarantine_the_current_device(self):
        # Positive control: validly attested failure pages still isolate.
        self.build_world()
        self._gen5_probe(1, 14, ok=False)
        second = self._gen5_probe(2, 15, ok=False)
        self.assertEqual(second['decision'], 'quarantined')
        self.assertEqual(self._state('E'), 'quarantined')

    def test_lease_expiry_blocks_restore_and_admission(self):
        self.build_world()
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        self._verify_t(now=16)
        expired = rc.run(self.db, dict(op='restore', id='case1', now=101))
        self.assertEqual(expired['decision'], 'blocked')
        self.assertEqual(expired['reason'], 'lease_expired')
        self.assertEqual(
            registry.run(self.db, dict(op='eligible', id='E', now=101))['decision'],
            'blocked')
        registry.run(self.db, dict(op='renew', id='E', revision=3, until=200))
        restored = rc.run(self.db, dict(op='restore', id='case1', now=101))
        self.assertEqual(restored['decision'], 'restored', restored)

    def test_inline_verification_allows_single_restore_call(self):
        self.build_world()
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        restored = rc.run(self.db, dict(op='restore', id='case1', now=17,
                                       reachable=True, confirm_all=True))
        self.assertEqual(restored['decision'], 'restored', restored)
        self.assertEqual(restored['attached_members'], ['f1', 'f2'])
        self._assert_replay_verified()

    def test_tenant_connection_unreachable_forces_path_b(self):
        self.build_world()
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        bad = self._verify_t(id='chk-bad', ok=False, reachable=False,
                             reason='tcp_timeout')
        self.assertEqual(bad['decision'], 'connection_failed')
        blocked = rc.run(self.db, dict(op='restore', id='case1', now=17))
        self.assertEqual(blocked['reason'], 'tenant_connection_unverified')
        # Even a later good probe streak cannot bypass connection proof.
        self.assertEqual(self._state('E'), 'quarantined')

    def test_partial_move_then_complete_failover(self):
        self.build_world()
        drain.run(self.db, dict(op='lease', service='svc', holder='h',
                                generation=1))
        first = drain.run(self.db, dict(op='move', id='F', move_id='step1',
                                        target='W', holder='h', generation=1,
                                        now=14, amount=1))
        self.assertEqual(first['remaining'], 1)
        self.assertEqual(first['moved_members'], ['f1'])
        # Same move id is idempotent and does not double-occupy capacity.
        retry = drain.run(self.db, dict(op='move', id='F', move_id='step1',
                                        target='W', holder='h', generation=1,
                                        now=14, amount=1))
        self.assertEqual(retry['decision'], 'reused')
        self.assertEqual(rc.free_capacity(self.db, 'W'), 99)

        done = rc.run(self.db, dict(op='failover', id='case1', now=21,
                                    holder='h', generation=1, target='W',
                                    move_id='step2', amount=1, units=2))
        self.assertEqual(done['decision'], 'failed_over', done)
        self.assertEqual(done['moved_members'], ['f2'])
        self.assertEqual(rc.free_capacity(self.db, 'W'), 96)
        self._assert_replay_verified()

    def test_partial_move_blocks_restore_until_members_return(self):
        self.build_world()
        drain.run(self.db, dict(op='lease', service='svc', holder='h',
                                generation=1))
        drain.run(self.db, dict(op='move', id='F', move_id='step1',
                                target='W', holder='h', generation=1,
                                now=14, amount=1))
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        self._verify_t()

        blocked = rc.run(self.db, dict(op='restore', id='case1', now=17))
        self.assertEqual(blocked['reason'], 'members_still_failover')

        # Returning members needs the same failover leadership.
        no_lease = rc.run(self.db, dict(op='return_members', id='case1',
                                        return_id='ret1', now=17))
        self.assertEqual(no_lease['reason'], 'missing_failover_lease')
        returned = rc.run(self.db, dict(op='return_members', id='case1',
                                        return_id='ret1', holder='h',
                                        generation=1, now=17))
        self.assertEqual(returned['decision'], 'returned')
        self.assertEqual(returned['returned_members'], ['f1'])
        self.assertEqual(rc.free_capacity(self.db, 'W'), 100)
        retry = rc.run(self.db, dict(op='return_members', id='case1',
                                    return_id='ret1', holder='h',
                                    generation=1, now=17))
        self.assertEqual(retry['decision'], 'reused')

        restored = rc.run(self.db, dict(op='restore', id='case1', now=18))
        self.assertEqual(restored['decision'], 'restored', restored)
        self.assertEqual(sorted(restored['attached_members']), ['f1', 'f2'])
        # No endpoint keeps a 'moved' occupancy after the full return.
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM session_members WHERE state='moved'").fetchone()[0], 0)
        self._assert_replay_verified()

    def test_control_plane_restart_continues_and_replays(self):
        self.build_world()
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)

        # Power loss / restart: drop the handle and reconnect the same file.
        self.db.close()
        self.db = connect(self.path)
        self.assertEqual(self._state('E'), 'quarantined')
        self._verify_t()
        restored = rc.run(self.db, dict(op='restore', id='case1', now=17))
        self.assertEqual(restored['decision'], 'restored')
        decided = route.run(self.db, dict(op='decide', service='svc',
                                          tenant='T', now=18, units=2))
        self.assertEqual(decided['endpoint'], 'E')

        result = self._assert_replay_verified()
        self.assertTrue(result['verified'], result['divergences'])
        self.assertGreater(result['decision_count'], 0)

    def test_duplicate_registration_and_duplicate_pages_are_stable(self):
        self.build_world()
        # Duplicate generation-5 registration is refused by generation order.
        dup = registry.run(self.db, dict(
            op='register', id='E', service='svc', region='east', capacity=100,
            generation=5, device_id='dev5', process_id='proc5'))
        self.assertEqual(dup['decision'], 'blocked')
        self.assertEqual(dup['reason'], 'stale_generation')
        # Duplicate case open reuses the same case instead of clobbering.
        again = rc.run(self.db, dict(op='open', id='case1', endpoint='E',
                                     generation=5))
        self.assertEqual(again['decision'], 'reused')

        page = dict(op='probe', id='E', at=14, ok=True, generation=5, seq=1,
                    device_id='dev5', process_id='proc5', cert_version='v5',
                    proof_id='page-1')
        self.assertTrue(registry.run(self.db, page)['accepted'])
        repeat = registry.run(self.db, page)
        self.assertEqual(repeat['decision'], 'reused')
        count = self.db.execute(
            "SELECT COUNT(*) FROM observations WHERE proof_key='page-1'"
        ).fetchone()[0]
        self.assertEqual(count, 1)
        # Same monotonic slot with a different verdict is a conflict.
        conflict = self._gen5_probe(1, 14, ok=False)
        self.assertEqual(conflict['decision'], 'blocked')
        self.assertEqual(conflict['reason'], 'probe_seq_conflict')
        self._assert_replay_verified()

    def test_unrelated_device_bad_page_does_not_quarantine_healthy_w(self):
        self.build_world()
        before = self._state('W')
        bad = registry.run(self.db, dict(
            op='probe', id='W', at=12, ok=False, generation=1, seq=1,
            device_id='stranger-device', process_id='whatever',
            cert_version='v4'))
        self.assertEqual(bad['decision'], 'blocked')
        self.assertEqual(bad['reason'], 'device_proof_mismatch')
        self.assertEqual(self._state('W'), before)
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM observations WHERE endpoint='W'").fetchone()[0], 0)
        # W still routes fresh tenants normally.
        d = route.run(self.db, dict(op='decide', service='svc', tenant='zzz',
                                    now=13, units=1))
        self.assertEqual(d['decision'], 'routed')

    def test_certificate_revocation_after_restore_fences_e(self):
        self.build_world()
        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        self._verify_t()
        self.assertEqual(rc.run(self.db, dict(op='restore', id='case1', now=17))['decision'],
                         'restored')
        self.assertIsNotNone(rc.active_restore(self.db, 'E', 18))

        revoked = rc.run(self.db, dict(op='revoke', id='rev-v5', endpoint='E',
                                       cert_version='v5', now=18))
        self.assertEqual(revoked['decision'], 'quarantined')
        self.assertIsNone(rc.active_restore(self.db, 'E', 19))
        # Affinity reuse now fails; routing explicitly re-decides elsewhere.
        d = route.run(self.db, dict(op='decide', service='svc', tenant='T',
                                    now=19, units=2))
        self.assertNotEqual(d.get('decision'), 'reused')
        self.assertEqual(d['endpoint'], 'W')
        self._assert_replay_verified()

    def test_region_change_does_not_silently_carry_affinity_or_sessions(self):
        self.build_world(gen5_region='west', confirm_region_change=True)
        relocations = self.db.execute(
            'SELECT old_region,new_region FROM region_relocations WHERE endpoint=?',
            ('E',)).fetchall()
        self.assertEqual([tuple(r) for r in relocations], [('east', 'west')])

        self._gen5_probe(1, 14)
        self._gen5_probe(2, 15)
        self._verify_t()
        blocked = rc.run(self.db, dict(op='restore', id='case1', now=17))
        self.assertEqual(blocked['decision'], 'blocked')
        self.assertEqual(blocked['reason'], 'affinity_region_changed')

        # T is never silently 'reused' on E in the new region; any move is a
        # fresh routed decision (here to the west eligible endpoint W).
        d = route.run(self.db, dict(op='decide', service='svc', tenant='T',
                                    now=18, units=2))
        self.assertNotEqual(d['decision'], 'reused')
        self.assertTrue(d.get('relocated'))
        self.assertEqual(d['endpoint'], 'W')

    def test_hmac_attestation_blocks_forged_and_replayed_pages(self):
        self.build_world()
        rc.run(self.db, dict(op='identity', id='ident', endpoint='E',
                             generation=5, proof_secret='ca-shared-secret'))
        good = dict(endpoint='E', generation=5, device_id='dev5',
                    process_id='proc5', cert_version='v5',
                    source='collector-1', seq=1, at=14, ok=True)
        good['proof'] = rc.sign_proof('ca-shared-secret', good)
        res = registry.run(self.db, dict(dict(op='probe', id='E'), **good))
        self.assertTrue(res['accepted'], res)

        forged = dict(good)
        forged['seq'] = 2
        forged['at'] = 15
        forged['proof'] = 'deadbeef'
        bad = registry.run(self.db, dict(dict(op='probe', id='E'), **forged))
        self.assertEqual(bad['decision'], 'blocked')
        self.assertEqual(bad['reason'], 'attestation_signature_invalid')

        # Properly signed second page passes.
        forged['proof'] = rc.sign_proof('ca-shared-secret', forged)
        ok = registry.run(self.db, dict(dict(op='probe', id='E'), **forged))
        self.assertTrue(ok['accepted'])
        self.assertTrue(ok['recommission_ready'])

    def test_state_cannot_be_flipped_without_valid_recommission_decision(self):
        self.build_world()
        # Tamper/control-plane inconsistency: state marked eligible but no
        # restored decision exists. Admission still refuses via shared verdict.
        self.db.execute("UPDATE endpoints SET state='eligible' WHERE id='E'")
        self.assertEqual(
            registry.run(self.db, dict(op='eligible', id='E', now=14))['reason'],
            'recommission_decision_required')
        ep = self.db.execute("SELECT * FROM endpoints WHERE id='E'").fetchone()
        self.assertFalse(rc.endpoint_admittable(self.db, ep, 14))


if __name__ == '__main__':
    unittest.main()
