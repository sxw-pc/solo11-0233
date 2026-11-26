import hmac
import json
import pathlib
import tempfile
import unittest

from cloudlab import registry, route, drain
from cloudlab.store import connect, replay, verify_route_chain, digest
from cloudlab.witness_capture import (
    import_page, sign_claim, attach_signature, verify_signature,
)
from cloudlab import history_export as he

SERVICE = 'svc'
# The two mutually exclusive generation-1 rules from the isolated consoles.
ALPHA_WEIGHTS = {'east': 100, 'west': 0}
BETA_WEIGHTS = {'east': 0, 'west': 100}
WITNESS_KEYS = {'w-east': 'key-east', 'w-west': 'key-west'}


def build_branch(tmp, branch, weights):
    """Reproduce the fixed scene: E/W endpoints (capacity 100, certs and
    leases valid), then a generation-1 activation on one isolated console."""
    path = str(pathlib.Path(tmp) / (branch + '.sqlite'))
    db = connect(path)
    for endpoint, region in [('E', 'east'), ('W', 'west')]:
        registry.run(db, {'op': 'register', 'id': endpoint, 'service': SERVICE,
                          'region': region, 'capacity': 100, 'generation': 1})
        registry.run(db, {'op': 'attest', 'id': endpoint, 'revision': 1,
                          'cert_region': region})
        registry.run(db, {'op': 'renew', 'id': endpoint, 'revision': 1, 'until': 100})
    route.run(db, {'op': 'draft', 'id': 'p', 'service': SERVICE,
                   'generation': 1, 'weights': weights})
    route.run(db, {'op': 'plan', 'id': 'p', 'plan_id': 'plan', 'now': 10})
    activated = route.run(db, {'op': 'activate', 'id': 'p', 'plan_id': 'plan',
                               'now': 10, 'origin': branch + '-console', 'at': 10})
    return db, path, activated['root']


def seed_case(tmp):
    """Two branch databases plus the shared case database holding both forks."""
    alpha_db, alpha_path, root_east = build_branch(tmp, 'alpha', ALPHA_WEIGHTS)
    beta_db, beta_path, root_west = build_branch(tmp, 'beta', BETA_WEIGHTS)
    case = connect(str(pathlib.Path(tmp) / 'case.sqlite'))
    for branch, bdb in [('alpha', alpha_db), ('beta', beta_db)]:
        he.ingest_branch(case, branch, bdb, SERVICE, 13)
    return case, alpha_db, beta_db, alpha_path, beta_path, root_east, root_west


class RouteHistoryForkTests(unittest.TestCase):
    def test_two_databases_same_generation_fork_and_locally_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            alpha_db, alpha_path, root_east = build_branch(tmp, 'alpha', ALPHA_WEIGHTS)
            beta_db, beta_path, root_west = build_branch(tmp, 'beta', BETA_WEIGHTS)
            # Each isolated database is internally self-consistent: replay
            # passes and its own hash chain verifies.
            for path, db in ((alpha_path, alpha_db), (beta_path, beta_db)):
                self.assertTrue(replay(path, {'registry': registry, 'route': route,
                                              'drain': drain})['verified'])
                self.assertTrue(verify_route_chain(db)['verified'])
            self.assertNotEqual(root_east, root_west)
            # Each branch ingests one witness row rooted at its own activation
            # and publishes a customer report locally.
            import_page(alpha_db, 'page-alpha',
                        [{'branch': 'alpha', 'service': SERVICE, 'seq': 1,
                          'root': root_east, 'witness': 'alpha-w'}], 11)
            import_page(beta_db, 'page-beta',
                        [{'branch': 'beta', 'service': SERVICE, 'seq': 1,
                          'root': root_west, 'witness': 'beta-w'}], 11)
            self.assertEqual(he.publish(alpha_db, 'alpha', SERVICE, 12), 'published')
            self.assertEqual(he.publish(beta_db, 'beta', SERVICE, 12), 'published')
            case = connect(str(pathlib.Path(tmp) / 'case.sqlite'))
            he.ingest_branch(case, 'alpha', alpha_db, SERVICE, 13)
            he.ingest_branch(case, 'beta', beta_db, SERVICE, 13)
            assessment = he.assess_fork(case, SERVICE)
            # Same service, same generation, two distinct rule contents.
            self.assertTrue(assessment['forked'])
            self.assertEqual(assessment['forks'][0]['generation'], 1)
            self.assertEqual(len(assessment['forks'][0]['rule_digests']), 2)
            # Two intact chains do not make the opposite splits consistent.
            self.assertTrue(verify_route_chain(case)['verified'])
            alpha_weights = {r['weights'] for r in case.execute(
                "SELECT weights FROM route_evidence WHERE branch='alpha'")}
            beta_weights = {r['weights'] for r in case.execute(
                "SELECT weights FROM route_evidence WHERE branch='beta'")}
            self.assertEqual(alpha_weights, {json.dumps(ALPHA_WEIGHTS, sort_keys=True, separators=(',', ':'))})
            self.assertEqual(beta_weights, {json.dumps(BETA_WEIGHTS, sort_keys=True, separators=(',', ':'))})
            for db in (alpha_db, beta_db, case):
                db.close()

    def test_verified_witness_signatures_do_not_resolve_the_fork(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, root_east, root_west = seed_case(tmp)
            import_page(case, 'page-alpha',
                        [{'branch': 'alpha', 'service': SERVICE, 'seq': 1,
                          'root': root_east, 'witness': 'w-east'}], 13)
            import_page(case, 'page-beta',
                        [{'branch': 'beta', 'service': SERVICE, 'seq': 1,
                          'root': root_west, 'witness': 'w-west'}], 13)
            attach_signature(case, 'w-east', 'key-east', root_east, SERVICE, 'alpha', 10, 13)
            attach_signature(case, 'w-west', 'key-west', root_west, SERVICE, 'beta', 10, 13)
            assessment = he.assess_fork(case, SERVICE, WITNESS_KEYS)
            self.assertEqual(len(assessment['verified_witness_roots']), 2)
            self.assertTrue(assessment['forked'])
            # Witnesses prove each branch's own content; they cannot vote the
            # other side's conflicting activation out of existence.
            self.assertFalse(assessment['resolvable_from_witnesses'])
            case.close()

    def test_dispute_report_delivered_without_egress_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, alpha_db, beta_db, _, _, root_east, root_west = seed_case(tmp)
            import_page(case, 'page-alpha',
                        [{'branch': 'alpha', 'service': SERVICE, 'seq': 1,
                          'root': root_east, 'witness': 'w-east'}], 13)
            attach_signature(case, 'w-east', 'key-east', root_east, SERVICE, 'alpha', 10, 13)
            # Minute 11: edge device damaged, no originals sufficient. The
            # duty officer can only deliver the parallel-roots dispute report.
            result = he.deliver_dispute_report(case, SERVICE, 11, WITNESS_KEYS)
            self.assertEqual(result['status'], 'delivered')
            self.assertIsNone(result['claimable_region'])
            self.assertEqual(result['compliance_filing'], 'suspended')
            history = he.report_history(case, SERVICE)
            self.assertEqual(len(history), 1)
            detail = json.loads(history[0]['detail'])
            self.assertIsNone(detail['claimable_region'])
            self.assertEqual(detail['compliance_filing'], 'suspended')
            # Both activations and the branch publications remain on record.
            self.assertEqual(case.execute(
                'SELECT COUNT(*) FROM route_evidence').fetchone()[0], 2)
            # A certified report cannot be issued without an edge receipt.
            refused = he.deliver_certified_report(
                case, SERVICE, 'tenant-x', 15, 'no-such-receipt', 10, 12, WITNESS_KEYS)
            self.assertEqual(refused['status'], 'refused')
            self.assertEqual(refused['reason'], 'missing_edge_receipt')
            case.close()
            alpha_db.close()
            beta_db.close()

    def test_certified_report_requires_independent_edge_egress_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, root_east, root_west = seed_case(tmp)
            # A site's own 'sent' claim without an edge egress receipt is not
            # enough: certification must be refused.
            self.assertEqual(he.deliver_certified_report(
                case, SERVICE, 'tenant-x', 15, 'site-sent-only', 10, 12)['reason'],
                'missing_edge_receipt')
            # Sealed edge-switch receipt: the request really left via E (east)
            # during the disputed minute.
            raw = {'request': 'tenant-x', 'egress': 'E', 'at': 11}
            he.register_edge_receipt(
                case, 'rcpt-east', 'edge_send', SERVICE, 'tenant-x', 'east', 'E',
                11, 'edge-switch-E', raw)
            result = he.deliver_certified_report(
                case, SERVICE, 'tenant-x', 15, 'rcpt-east', 10, 12)
            self.assertEqual(result['status'], 'delivered')
            self.assertEqual(result['proven_region'], 'east')
            self.assertEqual(result['proven_endpoint'], 'E')
            # Beta's opposite activation is documented as an offline fork,
            # not silently removed.
            self.assertTrue(any(f['generation'] == 1 for f in result['offline_fork']))
            self.assertEqual(
                [r[0] for r in case.execute(
                    "SELECT branch FROM route_evidence ORDER BY branch")],
                ['alpha', 'beta'])
            history = he.report_history(case, SERVICE)
            certified = [json.loads(h['detail']) for h in history if h['kind'] == 'certified' and h['status'] == 'delivered'][0]
            self.assertEqual(certified['proven_region'], 'east')
            self.assertIn('remain disputed', certified['scope'])
            case.close()

    def test_billing_receipt_also_certifies_and_window_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, _, _ = seed_case(tmp)
            he.register_edge_receipt(
                case, 'bill-1', 'billing', SERVICE, 'tenant-y', 'west', 'W',
                11, 'billing-system', {'tenant': 'tenant-y', 'region': 'west', 'at': 11})
            ok = he.deliver_certified_report(
                case, SERVICE, 'tenant-y', 15, 'bill-1', 10, 12)
            self.assertEqual(ok['status'], 'delivered')
            self.assertEqual(ok['proven_region'], 'west')
            # A receipt outside the disputed minutes cannot certify that window.
            outside = he.deliver_certified_report(
                case, SERVICE, 'tenant-y', 15, 'bill-1', 20, 30)
            self.assertEqual(outside['status'], 'refused')
            self.assertEqual(outside['reason'], 'receipt_outside_dispute_window')
            # Tampering with the stored receipt digest is detectable.
            case.execute("UPDATE edge_receipts SET digest='0'*64 WHERE id='bill-1'")
            stored = case.execute('SELECT digest FROM edge_receipts WHERE id=?', ('bill-1',)).fetchone()[0]
            self.assertNotEqual(stored, digest({'tenant': 'tenant-y', 'region': 'west', 'at': 11}))
            case.close()

    def test_duplicate_witness_cannot_delete_the_competing_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, root_east, root_west = seed_case(tmp)
            import_page(case, 'page-east',
                        [{'branch': 'alpha', 'service': SERVICE, 'seq': 1,
                          'root': root_east, 'witness': 'w-east'}], 13)
            import_page(case, 'page-west',
                        [{'branch': 'beta', 'service': SERVICE, 'seq': 1,
                          'root': root_west, 'witness': 'w-west'}], 13)
            attach_signature(case, 'w-east', 'key-east', root_east, SERVICE, 'alpha', 10, 13)
            attach_signature(case, 'w-west', 'key-west', root_west, SERVICE, 'beta', 10, 13)
            # A later witness only re-signs root-east, twice.
            attach_signature(case, 'w-east-2', 'key-east', root_east, SERVICE, 'alpha', 10, 14)
            assessment = he.assess_fork(
                case, SERVICE,
                {'w-east': 'key-east', 'w-east-2': 'key-east', 'w-west': 'key-west'})
            self.assertTrue(assessment['forked'])
            self.assertEqual(set(assessment['unwitnessed_roots']), set())
            # root-west must still be present in the dispute report.
            result = he.deliver_dispute_report(case, SERVICE, 16, WITNESS_KEYS | {'w-east-2': 'key-east'})
            detail = json.loads(he.report_history(case, SERVICE)[-1]['detail'])
            roots_in_report = {a['root'] for a in detail['assessment']['activations']}
            self.assertEqual(roots_in_report, {root_east, root_west})
            self.assertEqual(result['status'], 'delivered')
            case.close()

    def test_late_revocation_appends_and_keeps_the_customer_seen_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, _, _ = seed_case(tmp)
            he.register_edge_receipt(
                case, 'rcpt', 'edge_send', SERVICE, 'tenant-x', 'east', 'E', 11,
                'edge-switch-E', {'request': 'tenant-x', 'egress': 'E', 'at': 11})
            certified = he.deliver_certified_report(
                case, SERVICE, 'tenant-x', 15, 'rcpt', 10, 12)
            report_id = certified['report_id']
            he.record_remediation(case, report_id, 18, 'console-reconciliation',
                                  {'action': 're-issue generation 2 with quorum'})
            # Minute 20: the edge storage is later found corrupted. Revocation
            # is filed late and append-only.
            revoked = he.revoke_report(case, report_id, 20,
                                       'edge device storage found corrupted')
            self.assertEqual(revoked['revoked_report'], report_id)
            history = he.report_history(case, SERVICE)
            self.assertEqual([(h['kind'], h['status']) for h in history],
                             [('certified', 'delivered'), ('certified', 'revoked')])
            # The original claim the customer already saw is still readable.
            original = json.loads(history[0]['detail'])
            self.assertEqual(original['proven_region'], 'east')
            self.assertIsNone(history[0]['supersedes_report'])
            self.assertEqual(history[1]['supersedes_report'], report_id)
            remediations = case.execute('SELECT kind FROM report_remediations').fetchall()
            self.assertEqual([r[0] for r in remediations], ['console-reconciliation'])
            case.close()

    def test_signature_binds_content_and_time_and_tampering_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            case, _, _, _, _, root_east, root_west = seed_case(tmp)
            # A signature made for root-east at minute 10 must not verify when
            # presented for root-west or a different timestamp.
            good = sign_claim('w-east', 'key-east', root_east, SERVICE, 'alpha', 10)
            self.assertTrue(hmac.compare_digest(
                good, sign_claim('w-east', 'key-east', root_east, SERVICE, 'alpha', 10)))
            self.assertNotEqual(
                good, sign_claim('w-east', 'key-east', root_west, SERVICE, 'beta', 10))
            self.assertNotEqual(
                good, sign_claim('w-east', 'key-east', root_east, SERVICE, 'alpha', 11))
            with self.assertRaises(ValueError):
                attach_signature(case, 'w-east', 'key-east', root_west, SERVICE,
                                 'beta', 10, 14, signature='forged-signature')
            attach_signature(case, 'w-east', 'key-east', root_east, SERVICE, 'alpha', 10, 13)
            self.assertTrue(verify_signature(
                case, 'w-east', 'key-east', root_east, SERVICE, 'alpha', 10))
            self.assertFalse(verify_signature(
                case, 'w-east', 'key-east', root_west, SERVICE, 'beta', 10))
            # Wrong key (the other witness's) fails verification.
            self.assertFalse(verify_signature(
                case, 'w-east', 'key-west', root_east, SERVICE, 'alpha', 10))
            case.close()


if __name__ == '__main__':
    unittest.main()
