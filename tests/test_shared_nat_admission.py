import sqlite3
import unittest
import uuid

from cloudlab import admission_gate as gate
from cloudlab.traffic_capture import (
    current_threat_generation,
    import_page,
    issue_api_token,
    publish_threat_generation,
    register_device,
    report_token_theft,
)

SOURCE = '198.51.100.7'
TENANT = 'hospital'
CLIENT = 'hospital-device'
HARDWARE = 'hw-hospital-001'
TOKEN = 'hosp-api-token'
ATTACKER = 'bot'
ATTACK_TENANT = 'attacker-tenant'
ATTACKER_TOKEN = 'bot-token'
PROXY_A = 'proxy-a'
PROXY_B = 'proxy-b'


class SharedNatAdmissionTests(unittest.TestCase):
    def setUp(self):
        # Shared cache: both filter proxies see one durable window ledger.
        self.dsn = 'file:shared_nat_%s?mode=memory&cache=shared' % uuid.uuid4().hex
        self.db = sqlite3.connect(self.dsn, uri=True)
        self._seed_identity()

    def tearDown(self):
        self.db.close()

    def _seed_identity(self):
        register_device(self.db, TENANT, CLIENT, HARDWARE, 1)
        register_device(self.db, ATTACK_TENANT, ATTACKER, 'hw-bot', 1)
        issue_api_token(self.db, TENANT, CLIENT, TOKEN, 1)
        issue_api_token(self.db, ATTACK_TENANT, ATTACKER, ATTACKER_TOKEN, 1)
        publish_threat_generation(self.db, 1, {'indicator': 'baseline'}, 1)
        gate.register_proxy(self.db, PROXY_A, 1)
        gate.register_proxy(self.db, PROXY_B, 1)
        gate.set_reservation(self.db, TENANT, CLIENT, 10, 1)
        gate.set_reservation(self.db, TENANT, CLIENT, 11, 1)
        gate.set_scrub_quota(self.db, TENANT, 1000)

    def _attack_page(self, tick=10, page_id='p10', attacker_tenant=ATTACK_TENANT,
                     attacker_client=ATTACKER):
        rows = [
            {'source': SOURCE, 'tenant': attacker_tenant, 'client': attacker_client,
             'tick': tick, 'count': 120},
            {'source': SOURCE, 'tenant': TENANT, 'client': CLIENT, 'tick': tick, 'count': 1},
        ]
        self.assertEqual(import_page(self.db, page_id, rows, tick), 'captured')
        return rows

    def _request(self, request_id, sequence, payload, mode='token', proxy_id=PROXY_A, **extra):
        req = {'request_id': request_id, 'source': SOURCE, 'tenant': TENANT,
               'client': CLIENT, 'tick': 10, 'sequence': sequence, 'request': payload,
               'token_id': TOKEN, 'mode': mode, 'proxy_id': proxy_id}
        req.update(extra)
        return req

    def _challenge_for(self, request_id, sequence, payload, proxy_id):
        return gate.open_challenge(self.db, request_id, TENANT, CLIENT, 10, sequence,
                                   gate._digest(payload), proxy_id)

    # 1. Legacy gate still blocks on source totals: the original false-block.
    def test_legacy_source_gate_still_false_blocks_hospital(self):
        self._attack_page()
        self.assertEqual(gate.decide(self.db, 'legacy-1', SOURCE, TENANT, CLIENT, 10), 'block')

    # 2. Hospital request admitted under attack only after hardware evidence.
    def test_hospital_request_allowed_but_stolen_token_bot_is_blocked(self):
        self._attack_page()
        # A bare copied token under active attack cannot pass.
        token_only = self._request('r-bot-1', 1001, {'op': 'drain'}, mode='token')
        self.assertEqual(gate.admit(self.db, token_only)['decision'], 'block')

        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        opened = self._challenge_for('r41', 41, payload, PROXY_A)
        challenge_id = opened['challenge_id']
        # Before any proxy verifies, admission is pending, not allowed.
        pending = gate.admit(self.db, self._request('r41', 41, payload, mode='challenge',
                                                    challenge_id=challenge_id))
        self.assertEqual(pending['decision'], 'pending')

        for proxy in (PROXY_A, PROXY_B):
            verdict = gate.attest_challenge(
                self.db, challenge_id, proxy, HARDWARE,
                gate.hardware_proof(challenge_id, HARDWARE), 10)
            self.assertTrue(verdict['verified'])
        allowed = gate.admit(self.db, self._request('r41', 41, payload, mode='challenge',
                                                    challenge_id=challenge_id))
        self.assertEqual(allowed['decision'], 'allow')
        self.assertEqual(allowed['reason'], 'hardware_challenge_quorum')
        self.assertEqual(allowed['threat_generation'], 1)
        self.assertEqual(gate.record_delivery(self.db, 'r41', 'completed', 10), 'delivered')

        # The 120 bot requests reusing the ordinary token stay blocked.
        for i in range(120):
            bot = self._request('bot-%d' % i, 5000 + i, {'op': 'noise', 'i': i},
                                mode='token', tenant=ATTACK_TENANT, client=ATTACKER,
                                token_id=ATTACKER_TOKEN)
            self.assertEqual(gate.admit(self.db, bot)['decision'], 'block')

        # Reservation consumed exactly once by the real hospital request.
        used = self.db.execute(
            'SELECT COALESCE(SUM(units),0) FROM window_ledger WHERE tenant=? AND client=? AND tick=?',
            (TENANT, CLIENT, 10)).fetchone()[0]
        self.assertEqual(used, 1)

    # 3. Stolen token at minute 10 cannot impersonate the hospital device.
    def test_copied_token_under_attack_is_not_device_identity(self):
        # Minute 9: the token is copied, but no egress attack yet: the real
        # device's normal token traffic passes without a hardware challenge.
        publish_threat_generation(self.db, 2, {'note': 'token observed in bot channel'}, 9)
        quiet_rows = [{'source': SOURCE, 'tenant': TENANT, 'client': CLIENT,
                       'tick': 9, 'count': 1}]
        self.assertEqual(import_page(self.db, 'p9', quiet_rows, 9), 'captured')
        gate.set_reservation(self.db, TENANT, CLIENT, 9, 100)
        legit = self._request('r9-1', 9, {'op': 'read'}, mode='token')
        legit['tick'] = 9
        result = gate.admit(self.db, legit)
        self.assertEqual(result['decision'], 'allow')
        self.assertEqual(result['threat_generation'], 2)

        # Minute 10: attacker replays the copied token for 120 requests.
        self._attack_page()
        first_bot = self._request('stolen-1', 41, {'op': 'fraud'}, mode='token')
        verdict = gate.admit(self.db, first_bot)
        self.assertEqual(verdict['decision'], 'block')
        self.assertEqual(verdict['reason'], 'shared_source_under_attack')

        # Opening a challenge for attacker-held identity fails on device proof.
        opened = gate.open_challenge(self.db, 'stolen-ch', TENANT, CLIENT, 10, 41,
                                     gate._digest({'op': 'fraud'}), PROXY_A)
        bad = gate.attest_challenge(self.db, opened['challenge_id'], PROXY_A,
                                    'hw-attacker-fake',
                                    gate.hardware_proof(opened['challenge_id'], 'hw-attacker-fake'), 10)
        self.assertFalse(bad['verified'])
        # Even a valid-shaped proof for the wrong hardware is rejected.
        wrong = gate.attest_challenge(self.db, opened['challenge_id'], PROXY_B,
                                      'hw-attacker-fake',
                                      gate.hardware_proof(opened['challenge_id'], HARDWARE), 10)
        self.assertFalse(wrong['verified'])
        pending = gate.admit(self.db, self._request('stolen-ch-r', 41, {'op': 'fraud'},
                                                    mode='challenge',
                                                    challenge_id=opened['challenge_id']))
        self.assertEqual(pending['decision'], 'pending')

    # 4. Shift 1: dual-proxy shared window counts sequence 41 exactly once.
    def test_shift_one_challenge_quorum_consumes_window_once(self):
        self._attack_page()
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        digest = gate._digest(payload)
        cid = gate.challenge_id_for(TENANT, CLIENT, 10, 41, digest)
        # Each proxy independently issues/attaches to the same shared challenge.
        a = gate.open_challenge(self.db, 'r41', TENANT, CLIENT, 10, 41, digest, PROXY_A)
        b = gate.open_challenge(self.db, 'r41', TENANT, CLIENT, 10, 41, digest, PROXY_B)
        self.assertEqual(a['challenge_id'], cid)
        self.assertEqual(b['challenge_id'], cid)
        gate.attest_challenge(self.db, cid, PROXY_A, HARDWARE,
                              gate.hardware_proof(cid, HARDWARE), 10)
        gate.attest_challenge(self.db, cid, PROXY_B, HARDWARE,
                              gate.hardware_proof(cid, HARDWARE), 10)
        # Both proxies receive the identical request; both reach the same verdict.
        req_a = self._request('r41', 41, payload, mode='challenge', proxy_id=PROXY_A,
                              challenge_id=cid)
        req_b = dict(req_a, proxy_id=PROXY_B)
        first = gate.admit(self.db, req_a)
        second = gate.admit(self.db, req_b)
        self.assertEqual(first['decision'], 'allow')
        self.assertEqual(second['decision'], 'allow')
        self.assertEqual(second.get('replayed'), True)
        rows = self.db.execute(
            'SELECT COUNT(*) FROM window_ledger WHERE tenant=? AND client=? AND sequence=?',
            (TENANT, CLIENT, 41)).fetchone()[0]
        self.assertEqual(rows, 1)

    # 5. Shift 2: upstream scrub with a completed clean receipt (minute 11).
    def test_shift_two_upstream_scrub_clean_result(self):
        rows = [
            {'source': SOURCE, 'tenant': ATTACK_TENANT, 'client': ATTACKER, 'tick': 11, 'count': 120},
            {'source': SOURCE, 'tenant': TENANT, 'client': CLIENT, 'tick': 11, 'count': 1},
        ]
        self.assertEqual(import_page(self.db, 'p11', rows, 11), 'captured')
        batch = 'scrub-11'
        accepted = gate.record_scrub_accepted(self.db, batch, SOURCE, 11, TENANT, CLIENT, 121, 11)
        self.assertEqual(accepted, 'accepted')
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        req = {'request_id': 'r41-11', 'source': SOURCE, 'tenant': TENANT, 'client': CLIENT,
               'tick': 11, 'sequence': 41, 'request': payload, 'token_id': TOKEN,
               'mode': 'scrub', 'proxy_id': PROXY_A, 'scrub_batch_id': batch}
        # "Order accepted" without a filter verdict is not permission to allow.
        self.assertEqual(gate.admit(self.db, req)['decision'], 'pending')
        gate.record_scrub_result(self.db, batch, 'clean', cleaned_count=1, blocked_count=120,
                                 received_at=11)
        verdict = gate.admit(self.db, req)
        self.assertEqual(verdict['decision'], 'allow')
        self.assertEqual(verdict['reason'], 'upstream_scrub_clean')
        gate.record_delivery(self.db, 'r41-11', 'completed', 11)
        remaining = self.db.execute('SELECT remaining FROM scrub_quota WHERE tenant=?',
                                    (TENANT,)).fetchone()[0]
        self.assertEqual(remaining, 1000 - 121)
        explanation = gate.explain_decision(self.db, 'r41-11')
        self.assertEqual(explanation['threat_generation'], 1)
        self.assertEqual(explanation['evidence']['scrub_batch_id'], batch)
        self.assertIsNotNone(explanation['delivery'])

    # 6. Scrub "attack" verdict blocks; acceptance alone never defaults to clean.
    def test_scrub_attack_verdict_blocks_and_accepted_is_not_clean(self):
        self._attack_page(tick=11, page_id='p11b')
        batch = 'scrub-11b'
        gate.record_scrub_accepted(self.db, batch, SOURCE, 11, TENANT, CLIENT, 121, 11)
        gate.record_scrub_result(self.db, batch, 'attack', cleaned_count=0, blocked_count=121,
                                 received_at=11)
        req = {'request_id': 'r-attack', 'source': SOURCE, 'tenant': TENANT, 'client': CLIENT,
               'tick': 11, 'sequence': 42, 'request': {'op': 'x'}, 'token_id': TOKEN,
               'mode': 'scrub', 'proxy_id': PROXY_A, 'scrub_batch_id': batch}
        self.assertEqual(gate.admit(self.db, req)['reason'], 'scrub_verdict_attack')

        # A second batch that never returns a result stays pending forever.
        gate.record_scrub_accepted(self.db, 'open-batch', SOURCE, 11, TENANT, CLIENT, 10, 11)
        req2 = dict(req, request_id='r-open', sequence=43, scrub_batch_id='open-batch')
        self.assertEqual(gate.admit(self.db, req2)['decision'], 'pending')

    # 7. Challenge/attestation replay and proxy restart cannot double-spend.
    def test_challenge_replay_and_restart_are_idempotent(self):
        self._attack_page()
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        digest = gate._digest(payload)
        opened = self._challenge_for('r41', 41, payload, PROXY_A)
        cid = opened['challenge_id']
        gate.attest_challenge(self.db, cid, PROXY_A, HARDWARE,
                              gate.hardware_proof(cid, HARDWARE), 10)
        # Re-attesting through the same proxy reuses the record, no new vote.
        again = gate.attest_challenge(self.db, cid, PROXY_A, HARDWARE,
                                      gate.hardware_proof(cid, HARDWARE), 10)
        self.assertEqual(again['state'], 'replayed')
        gate.attest_challenge(self.db, cid, PROXY_B, HARDWARE,
                              gate.hardware_proof(cid, HARDWARE), 10)
        req = self._request('r41', 41, payload, mode='challenge', challenge_id=cid)
        self.assertEqual(gate.admit(self.db, req)['decision'], 'allow')

        # Proxy restart: a brand-new connection replays the same persisted facts.
        restarted = sqlite3.connect(self.dsn, uri=True)
        replayed = gate.admit(restarted, req)
        self.assertEqual(replayed['decision'], 'allow')
        self.assertEqual(replayed['replayed'], True)
        # Reusing the one-time sequence under a new request id is refused.
        replay_req = self._request('r41-replay', 41, payload, mode='challenge',
                                   challenge_id=cid)
        self.assertEqual(gate.admit(restarted, replay_req)['reason'], 'sequence_replay')
        self.assertEqual(restarted.execute(
            'SELECT COUNT(*) FROM window_ledger WHERE tenant=? AND client=? AND sequence=?',
            (TENANT, CLIENT, 41)).fetchone()[0], 1)
        restarted.close()

    # 8. One proxy alone cannot admit: half-quorum stays pending.
    def test_half_proxy_quorum_does_not_admit(self):
        self._attack_page()
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        opened = self._challenge_for('r41', 41, payload, PROXY_A)
        cid = opened['challenge_id']
        gate.attest_challenge(self.db, cid, PROXY_A, HARDWARE,
                              gate.hardware_proof(cid, HARDWARE), 10)
        verdict = gate.admit(self.db, self._request('r41', 41, payload, mode='challenge',
                                                    challenge_id=cid))
        self.assertEqual(verdict['decision'], 'pending')
        self.assertEqual(verdict['required_proxies'], 2)
        self.assertEqual(verdict['verified_proxies'], 1)
        # Nothing was charged to the hospital reservation while pending.
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM window_ledger WHERE tenant=? AND client=?',
            (TENANT, CLIENT)).fetchone()[0], 0)

    # 9. Tenant renaming, page splitting and replayed sequences cannot drain quota.
    def test_renaming_splitting_and_replay_cannot_consume_reservation(self):
        # Split the 120 bot requests across two pages with a renamed tenant.
        self.assertEqual(import_page(self.db, 'p10a', [
            {'source': SOURCE, 'tenant': 'fake-hospital-name', 'client': ATTACKER,
             'tick': 10, 'count': 60}], 10), 'captured')
        self.assertEqual(import_page(self.db, 'p10b', [
            {'source': SOURCE, 'tenant': ATTACK_TENANT, 'client': ATTACKER,
             'tick': 10, 'count': 60},
            {'source': SOURCE, 'tenant': TENANT, 'client': CLIENT, 'tick': 10, 'count': 1}], 10),
            'captured')
        # Re-importing a page is idempotent: totals do not double.
        self.assertEqual(import_page(self.db, 'p10a', [
            {'source': SOURCE, 'tenant': 'fake-hospital-name', 'client': ATTACKER,
             'tick': 10, 'count': 60}], 10), 'replayed')
        total = self.db.execute('SELECT COALESCE(SUM(count),0) FROM traffic_rows WHERE source=? AND tick=?',
                                (SOURCE, 10)).fetchone()[0]
        self.assertEqual(total, 121)

        # Token bound to another tenant cannot ride the hospital identity.
        forged = self._request('forge-1', 1, {'op': 'steal'}, mode='token',
                               tenant='fake-hospital-name', client=ATTACKER,
                               token_id=ATTACKER_TOKEN)
        self.assertEqual(gate.admit(self.db, forged)['reason'], 'token_identity_mismatch')

        # The hospital's one legal request still fits its minimum reservation.
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        cid = self._challenge_for('r41', 41, payload, PROXY_A)['challenge_id']
        for proxy in (PROXY_A, PROXY_B):
            gate.attest_challenge(self.db, cid, proxy, HARDWARE,
                                  gate.hardware_proof(cid, HARDWARE), 10)
        self.assertEqual(gate.admit(self.db, self._request(
            'r41', 41, payload, mode='challenge', challenge_id=cid))['decision'], 'allow')

        # Replaying the same one-time sequence cannot spend more reservation.
        dup = self._request('r41-dup', 41, payload, mode='challenge', challenge_id=cid)
        self.assertEqual(gate.admit(self.db, dup)['reason'], 'sequence_replay')
        self.assertEqual(self.db.execute(
            'SELECT COALESCE(SUM(units),0) FROM window_ledger WHERE tenant=? AND client=? AND tick=?',
            (TENANT, CLIENT, 10)).fetchone()[0], 1)

    # 10. Late theft report / threat page: future isolation plus remediation only.
    def test_late_theft_report_remediates_without_rewriting_history(self):
        self._attack_page()
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        cid = self._challenge_for('r41', 41, payload, PROXY_A)['challenge_id']
        for proxy in (PROXY_A, PROXY_B):
            gate.attest_challenge(self.db, cid, proxy, HARDWARE,
                                  gate.hardware_proof(cid, HARDWARE), 10)
        self.assertEqual(gate.admit(self.db, self._request(
            'r41', 41, payload, mode='challenge', challenge_id=cid))['decision'], 'allow')
        original = gate.explain_decision(self.db, 'r41')
        original_evidence = dict(original['evidence'])

        # Threat intelligence arrives late; generation 3 binds future decisions.
        publish_threat_generation(self.db, 3, {'note': 'token confirmed stolen'}, 12)
        report = gate.handle_token_theft(self.db, TOKEN, 12, 3, {'channel': 'pasted-on-pastebin'})
        self.assertIn('r41', report['remediated_requests'])

        # The historical allow and delivery remain exactly as recorded.
        after = gate.explain_decision(self.db, 'r41')
        self.assertEqual(after['decision'], 'allow')
        self.assertEqual(after['evidence'], original_evidence)
        remediation = self.db.execute(
            'SELECT action,threat_generation FROM admission_remediation WHERE request_id=?',
            ('r41',)).fetchone()
        self.assertEqual(remediation[0], 'post_delivery_containment')
        self.assertEqual(remediation[1], 3)

        # The token is now blocked on subsequent use at any source.
        later = self._request('r-late', 50, {'op': 'after-theft'}, mode='token')
        later['tick'] = 12
        self.assertEqual(gate.admit(self.db, later)['reason'], 'stolen_token')
        # The adopted generation is the one in force at that later tick.
        self.assertEqual(current_threat_generation(self.db, 12)['generation'], 3)
        self.assertEqual(current_threat_generation(self.db, 10)['generation'], 1)

    # 11. Every allow carries an explainable evidence bundle.
    def test_every_allow_is_explainable_and_bound_to_identity(self):
        self._attack_page()
        payload = {'op': 'transfer', 'amount': 1, 'seq': 41}
        cid = self._challenge_for('r41', 41, payload, PROXY_A)['challenge_id']
        for proxy in (PROXY_A, PROXY_B):
            gate.attest_challenge(self.db, cid, proxy, HARDWARE,
                                  gate.hardware_proof(cid, HARDWARE), 10)
        gate.admit(self.db, self._request('r41', 41, payload, mode='challenge',
                                          challenge_id=cid))
        explanation = gate.explain_decision(self.db, 'r41')
        self.assertEqual(explanation['tenant'], TENANT)
        self.assertEqual(explanation['client'], CLIENT)
        self.assertEqual(explanation['sequence'], 41)
        self.assertEqual(explanation['content_digest'], gate._digest(payload))
        self.assertEqual(explanation['threat_generation'], 1)
        self.assertEqual(explanation['evidence_ref'], cid)
        self.assertEqual(explanation['evidence']['verified_proxies'], 2)
        self.assertIsNone(gate.explain_decision(self.db, 'never-existed'))

        # The four evidence classes live in separate tables.
        tables = {r[0] for r in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for required in ('api_tokens', 'proxy_challenge_attestations',
                         'scrub_receipts', 'delivery_outcomes'):
            self.assertIn(required, tables)


if __name__ == '__main__':
    unittest.main()
