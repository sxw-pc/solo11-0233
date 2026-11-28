import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect, replay
from cloudlab import registry, route, drain, edge_settlement
from cloudlab.edge_settlement import run as settle_run


def call(db, **payload):
    return settle_run(db, dict(payload))


def make_policy(db, service, generation=1):
    route.run(db, dict(op='draft', id='pol-%s' % service, service=service,
                       generation=generation, weights={'east': 50, 'west': 50}))
    route.run(db, dict(op='plan', id='pol-%s' % service, plan_id='pp-%s' % service, now=10))
    route.run(db, dict(op='activate', id='pol-%s' % service,
                       plan_id='pp-%s' % service, now=10))


def build_acceptance(db, *, received=True):
    """Build the exact record described in the acceptance brief.

    Device E: counter 1000 -> 2600 = 1600 proven bytes.
    Flows: fA 600B uniquely A, fB 600B uniquely B, fD 400B on a reused NAT
    port (A or B).  Both compatible interpretations total the same 1600
    physical bytes; per-page label sums instead show 1000 per tenant and
    therefore overcharge relative to either real interpretation.
    """
    registry.run(db, dict(op='register', id='e1', service='svc', region='east',
                          capacity=100, generation=1))
    registry.run(db, dict(op='register', id='e2', service='svc', region='west',
                          capacity=100, generation=1))
    registry.run(db, dict(op='attest', id='e1', revision=1, cert_region='east'))
    registry.run(db, dict(op='attest', id='e2', revision=1, cert_region='west'))
    registry.run(db, dict(op='renew', id='e1', revision=1, until=500))
    registry.run(db, dict(op='renew', id='e2', revision=1, until=500))
    # Each tenant is routed while the policy that points at its target region
    # is active.  Once affinity exists, later policy generations reuse it, so
    # the two tenants deterministically keep distinct endpoints.
    def policy(policy_id, generation, weights):
        route.run(db, dict(op='draft', id=policy_id, service='svc',
                           generation=generation, weights=weights))
        route.run(db, dict(op='plan', id=policy_id, plan_id='pp-%s' % policy_id, now=10))
        route.run(db, dict(op='activate', id=policy_id,
                           plan_id='pp-%s' % policy_id, now=10))
    policy('pol-e', 1, {'east': 100, 'west': 0})
    endpoint_a = route.run(db, dict(op='decide', service='svc', tenant='A',
                                    now=10, units=1))['endpoint']
    assert endpoint_a == 'e1', endpoint_a
    policy('pol-w', 2, {'east': 0, 'west': 100})
    endpoint_b = route.run(db, dict(op='decide', service='svc', tenant='B',
                                    now=10, units=1))['endpoint']
    assert endpoint_b == 'e2', endpoint_b
    assert endpoint_a != endpoint_b, (endpoint_a, endpoint_b)
    # Monotonic physical counter: readings repeat across pages, proxy p1.
    for at, counter in ((90, 1000), (100, 1400), (110, 2000), (120, 2600)):
        r = call(db, op='reading', id='r-%d' % at, device='E', generation=1,
                 at=at, counter=counter, proxy='p1')
        assert r['decision'] == 'recorded', r
    # NAT evidence: port 9001 is reused by A and B with overlapping validity.
    call(db, op='nat', id='nat-a1', endpoint=endpoint_a, public_port=9000,
         proto='tcp', tenant='A', valid_from=80, valid_to=130)
    call(db, op='nat', id='nat-a2', endpoint=endpoint_a, public_port=9001,
         proto='tcp', tenant='A', valid_from=80, valid_to=94)
    call(db, op='nat', id='nat-b1', endpoint=endpoint_a, public_port=9001,
         proto='tcp', tenant='B', valid_from=95, valid_to=130)
    call(db, op='nat', id='nat-b2', endpoint=endpoint_b, public_port=9002,
         proto='tcp', tenant='B', valid_from=80, valid_to=130)
    call(db, op='flow', flow_id='fA', service='svc', proxy='p1', nat_id='nat-a1',
         endpoint=endpoint_a, at=95, id='fl-a')
    call(db, op='flow', flow_id='fB', service='svc', proxy='p1', nat_id='nat-b2',
         endpoint=endpoint_b, at=100, id='fl-b')
    call(db, op='flow', flow_id='fD', service='svc', proxy='p1', nat_id='nat-a2',
         endpoint=endpoint_a, at=105, id='fl-d')
    call(db, op='usage', id='u-a', flow_id='fA', endpoint=endpoint_a, at=100,
         bytes=600, proxy='p1', label_tenant='A')
    call(db, op='usage', id='u-b', flow_id='fB', endpoint=endpoint_b, at=105,
         bytes=600, proxy='p1', label_tenant='B')
    call(db, op='usage', id='u-d', flow_id='fD', endpoint=endpoint_a, at=110,
         bytes=400, proxy='p1', label_tenant='B')
    if received:
        for fid, at in (('fA', 101), ('fB', 106), ('fD', 111)):
            call(db, op='receipt', id='rc-%s' % fid, flow_id=fid, at=at)
    # Label pages captured through edge_meter: labels sum to 1000 per tenant,
    # exceeding either real interpretation of the same physical egress.
    rows = [
        {'endpoint': endpoint_a, 'tenant': 'A', 'service': 'svc', 'at': 100, 'bytes': 600},
        {'endpoint': endpoint_a, 'tenant': 'B', 'service': 'svc', 'at': 110, 'bytes': 400},
        {'endpoint': endpoint_b, 'tenant': 'B', 'service': 'svc', 'at': 105, 'bytes': 600},
    ]
    ingest = call(db, op='ingest_page', id='page-1', rows=rows)
    assert ingest['decision'] == 'ingested', ingest
    return {'flows': ['fA', 'fB', 'fD'],
            'endpoint_a': endpoint_a, 'endpoint_b': endpoint_b}


def invoices(db, settle_id):
    return [dict(r) for r in db.execute(
        'SELECT * FROM settle_invoices WHERE settle_id=? ORDER BY invoice_id', (settle_id,))]


def vouchers(db, settle_id):
    return [dict(r) for r in db.execute(
        'SELECT * FROM settle_vouchers WHERE settle_id=? ORDER BY voucher_id', (settle_id,))]


def assets(db, settle_id):
    return [dict(r) for r in db.execute(
        'SELECT * FROM settle_assets WHERE settle_id=? ORDER BY asset_id', (settle_id,))]


class ReservePlanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = connect(str(Path(self.tmp.name) / 'reserve.sqlite'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_acceptance_record_reserve_plan_and_resolution(self):
        build_acceptance(self.db)
        result = call(self.db, op='settle', id='set-1', device='E', window_from=100,
                      window_to=120, rate=1, plan='reserve')
        self.assertEqual(result['decision'], 'settled')
        self.assertEqual(result['physical_bytes'], 1600)
        self.assertEqual(result['carrier_amount'], 1600)
        self.assertEqual(result['disputed_bytes'], 400)
        self.assertEqual(result['unassigned_bytes'], 0)
        # The 400 disputed bytes stay un-billed; labels never decided ownership.
        self.assertEqual(result['tenants']['A']['invoiced_bytes'], 600)
        self.assertEqual(result['tenants']['B']['invoiced_bytes'], 600)
        self.assertEqual(result['flows']['fD']['candidates'], ['A', 'B'])
        self.assertEqual(result['flows']['fD']['bucket'], 'disputed')
        # Only the uncontested 1200 bytes become formal tenant invoices.
        issued = {i['tenant']: i for i in invoices(self.db, 'set-1') if i['kind'] == 'final'}
        self.assertEqual(issued['A']['bytes'], 600)
        self.assertEqual(issued['B']['bytes'], 600)
        self.assertEqual(sum(i['bytes'] for i in invoices(self.db, 'set-1')), 1200)
        # Reserve fronts the full carrier payment; disputed bytes are a reserve asset.
        pay = [v for v in vouchers(self.db, 'set-1') if v['kind'] == 'carrier_payment']
        self.assertEqual(len(pay), 1)
        self.assertEqual(pay[0]['payer'], 'platform')
        self.assertEqual(pay[0]['payee'], 'carrier')
        self.assertEqual(pay[0]['amount'], 1600)
        open_assets = assets(self.db, 'set-1')
        disputed = [a for a in open_assets if a['reason'] == 'disputed']
        self.assertEqual(len(disputed), 1)
        self.assertEqual(disputed[0]['funder'], 'reserve')
        self.assertEqual(disputed[0]['bytes'], 400)
        self.assertTrue(all(a['state'] == 'open' for a in open_assets))
        # Replaying the settlement does not create a second carrier payment.
        again = call(self.db, op='settle', id='set-1', device='E', window_from=100,
                     window_to=120, rate=1, plan='reserve')
        self.assertEqual(again, result)
        self.assertEqual(len([v for v in vouchers(self.db, 'set-1')
                              if v['kind'] == 'carrier_payment']), 1)
        # A different plan choice for the same window is rejected, not executed.
        switched = call(self.db, op='settle', id='set-2', device='E', window_from=100,
                        window_to=120, rate=1, plan='guarantor', guarantor='g')
        self.assertEqual(switched['decision'], 'blocked')
        self.assertEqual(switched['reason'], 'window_already_settled')
        self.assertEqual(len(vouchers(self.db, 'set-1')), 1)

        # Later proof attributes the 400 bytes to A: supplemental recovery only.
        resolution = call(self.db, op='resolve', id='proof-1', settle_id='set-1',
                          flow_id='fD', tenant='A', at=130)
        self.assertEqual(resolution['decision'], 'resolved')
        self.assertEqual(resolution['amount'], 400)
        sup = [i for i in invoices(self.db, 'set-1') if i['kind'] == 'supplemental']
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]['tenant'], 'A')
        self.assertEqual(sup[0]['bytes'], 400)
        # Original invoices and carrier voucher are untouched; asset is reversed.
        self.assertEqual(len([v for v in vouchers(self.db, 'set-1')
                              if v['kind'] == 'carrier_payment']), 1)
        self.assertTrue(all(a['state'] == 'reversed' for a in assets(self.db, 'set-1')
                            if a['reason'] == 'disputed'))
        # Resolution is idempotent and the other candidate cannot double-recover.
        repeat = call(self.db, op='resolve', id='proof-1', settle_id='set-1',
                      flow_id='fD', tenant='A', at=130)
        self.assertEqual(repeat, resolution)
        # Only one supplemental invoice exists despite the replay.
        self.assertEqual(len([i for i in invoices(self.db, 'set-1')
                              if i['kind'] == 'supplemental']), 1)
        wrong = call(self.db, op='resolve', id='proof-2', settle_id='set-1',
                     flow_id='fD', tenant='B', at=131)
        self.assertEqual(wrong['decision'], 'blocked')
        self.assertEqual(wrong['reason'], 'dispute_already_resolved')

        # Tenant payment on the original invoice; the guarantor never appears here.
        pay_a = call(self.db, op='pay', id='pay-a1', settle_id='set-1',
                     invoice_id='set-1:inv:A', tenant='A', amount=600, at=140)
        self.assertEqual(pay_a['decision'], 'paid')
        self.assertTrue(all(v['kind'] != 'guarantor_payment'
                            for v in vouchers(self.db, 'set-1')))
        # Full balance: tenant invoices + open platform assets cover every byte.
        billed = sum(i['bytes'] for i in invoices(self.db, 'set-1')
                     if i['kind'] in ('final', 'supplemental'))
        still_open = sum(a['bytes'] for a in assets(self.db, 'set-1')
                         if a['state'] == 'open')
        self.assertEqual(billed + still_open, 1600)


class GuarantorPlanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = connect(str(Path(self.tmp.name) / 'guarantor.sqlite'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_acceptance_record_guarantor_plan_and_refund(self):
        build_acceptance(self.db)
        missing = call(self.db, op='settle', id='set-g0', device='E', window_from=100,
                       window_to=120, rate=1, plan='guarantor')
        self.assertEqual(missing['reason'], 'guarantor_required')
        result = call(self.db, op='settle', id='set-g', device='E', window_from=100,
                      window_to=120, rate=1, plan='guarantor', guarantor='backstop-co')
        self.assertEqual(result['decision'], 'settled')
        # Carrier receives one full 1600 payment split across two funders.
        carrier_rows = [v for v in vouchers(self.db, 'set-g')
                        if v['kind'] in ('carrier_payment', 'guarantor_payment')]
        self.assertEqual({v['payer'] for v in carrier_rows},
                         {'platform', 'backstop-co'})
        self.assertEqual(sum(v['amount'] for v in carrier_rows), 1600)
        self.assertEqual([v['bytes'] for v in carrier_rows
                          if v['kind'] == 'carrier_payment'], [1200])
        self.assertEqual([v['bytes'] for v in carrier_rows
                          if v['kind'] == 'guarantor_payment'], [400])
        # No formal tenant invoices at settlement: only verifiable advisements.
        self.assertEqual(sorted(i['kind'] for i in invoices(self.db, 'set-g')),
                         ['advisement', 'advisement'])
        advised = {i['tenant']: i for i in invoices(self.db, 'set-g')}
        self.assertEqual(advised['A']['bytes'], 600)
        self.assertEqual(advised['B']['bytes'], 600)
        # Advisements cannot be paid yet.
        refused = call(self.db, op='pay', id='pay-early', settle_id='set-g',
                       invoice_id='set-g:adv:A', tenant='A', amount=600, at=125)
        self.assertEqual(refused['reason'], 'advisement_not_payable')
        disputed = [a for a in assets(self.db, 'set-g') if a['reason'] == 'disputed']
        self.assertEqual(disputed[0]['funder'], 'guarantor')

        # Proof says the 400 bytes belong to B: swap the final invoices and
        # refund the guarantor through the original route.
        resolution = call(self.db, op='resolve', id='proof-g', settle_id='set-g',
                          flow_id='fD', tenant='B', at=130)
        self.assertEqual(resolution['decision'], 'resolved')
        finals = {i['tenant']: i for i in invoices(self.db, 'set-g')
                  if i['kind'] == 'final'}
        self.assertEqual(finals['A']['bytes'], 600)
        self.assertEqual(finals['B']['bytes'], 1000)
        refund = [v for v in vouchers(self.db, 'set-g')
                  if v['kind'] == 'guarantor_refund']
        self.assertEqual(len(refund), 1)
        self.assertEqual(refund[0]['payee'], 'backstop-co')
        self.assertEqual(refund[0]['amount'], 400)
        self.assertEqual(refund[0]['ref'], 'set-g:v:guarantor')
        # The carrier still holds exactly one full payment; no second one exists.
        carrier_payments = [v for v in vouchers(self.db, 'set-g')
                            if v['kind'] in ('carrier_payment', 'guarantor_payment')]
        self.assertEqual(sum(v['amount'] for v in carrier_payments), 1600)
        # Now the formal invoices are payable.
        paid = call(self.db, op='pay', id='pay-b', settle_id='set-g',
                    invoice_id='proof-g:final:B', tenant='B', amount=1000, at=140)
        self.assertEqual(paid['decision'], 'paid')
        self.assertEqual(paid['carrier_paid_total'], 1600)
        # The guarantor's voucher never masquerades as a tenant payment.
        tenant_pay = [v for v in vouchers(self.db, 'set-g')
                      if v['kind'] == 'tenant_payment']
        self.assertEqual([v['payer'] for v in tenant_pay], ['B'])


class PhysicalMeteringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = connect(str(Path(self.tmp.name) / 'physical.sqlite'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def readings(self, device, series, proxy='p1', generation=1):
        out = []
        for at, counter in series:
            out.append(call(self.db, op='reading',
                            id='%s-%s-%d' % (device, proxy, at),
                            device=device, generation=generation, at=at,
                            counter=counter, proxy=proxy))
        return out

    def test_cross_page_repeated_reading_is_idempotent(self):
        first = self.readings('E', ((100, 1000), (110, 1200)))[1]
        self.assertEqual(first['decision'], 'recorded')
        # Same operation id retried after a power cut: cached result, no new row.
        replay_reading = call(self.db, op='reading', id='E-p1-110', device='E',
                              generation=1, at=110, counter=1200, proxy='p1')
        self.assertEqual(replay_reading, first)
        # A second proxy page carrying the same reading under a new op id merges.
        duplicate = call(self.db, op='reading', id='page2-110', device='E',
                         generation=1, at=110, counter=1200, proxy='p2')
        self.assertEqual(duplicate['decision'], 'reused_reading')
        # Conflicting evidence at the same measurement point is refused.
        conflict = call(self.db, op='reading', id='bad-110', device='E',
                        generation=1, at=110, counter=1210, proxy='p1')
        self.assertEqual(conflict['reason'], 'reading_conflict')
        # Retrying the original operation with altered input is also refused.
        altered = call(self.db, op='reading', id='E-p1-110', device='E',
                       generation=1, at=110, counter=1201, proxy='p1')
        self.assertEqual(altered['reason'], 'idempotency_conflict')
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM settle_readings WHERE device=? AND generation=1 AND at=110',
            ('E',)).fetchone()[0], 1)

    def test_reboot_counter_reset_sums_per_generation(self):
        # Generation 1: 1000 -> 1300 (300B). Power loss, generation 2 starts at 50.
        self.readings('E', ((90, 1000), (100, 1300)))
        self.readings('E', ((105, 50), (120, 350)), generation=2)
        result = call(self.db, op='settle', id='s-reboot', device='E',
                      window_from=100, window_to=120, rate=2, plan='reserve')
        self.assertEqual(result['physical_bytes'], 600)
        self.assertEqual(result['carrier_amount'], 1200)
        generations = sorted({segment[0] for segment in result['segments']})
        self.assertEqual(generations, [1, 2])

    def test_counter_regression_within_generation_is_rejected(self):
        self.readings('E', ((100, 1000), (110, 1400)))
        bad = call(self.db, op='reading', id='bad', device='E', generation=1,
                   at=111, counter=1300, proxy='p1')
        self.assertEqual(bad['reason'], 'counter_regression')

    def test_out_of_order_arrival_does_not_falsely_flag_regression(self):
        # Proxy p2 delivers a later reading before p1's earlier one arrives.
        self.readings('E', ((120, 2600),), proxy='p2')
        late = call(self.db, op='reading', id='late-110', device='E', generation=1,
                    at=110, counter=2000, proxy='p1')
        self.assertEqual(late['decision'], 'recorded')
        # A genuinely lower counter at the same or earlier time is still refused.
        bad = call(self.db, op='reading', id='bad-115', device='E', generation=1,
                   at=115, counter=1999, proxy='p1')
        self.assertEqual(bad['reason'], 'counter_regression')

    def test_migration_overlap_two_proxies_counted_once(self):
        # p1 owns device E; p2 takes over mid-window and reports overlapping ranges.
        self.readings('E', ((90, 1000), (100, 1400), (110, 2000), (120, 2600)), proxy='p1')
        self.readings('E', ((105, 1450), (115, 2050), (119, 2550)), proxy='p2')
        call(self.db, op='nat', id='n', endpoint='e1', public_port=1, proto='tcp',
             tenant='A', valid_from=0, valid_to=200)
        call(self.db, op='flow', flow_id='f', service='svc', proxy='p1', nat_id='n',
             endpoint='e1', at=100, id='fl')
        call(self.db, op='usage', id='u', flow_id='f', endpoint='e1', at=110,
             bytes=1600, proxy='p1', label_tenant='A')
        call(self.db, op='receipt', id='rc', flow_id='f', at=111)
        result = call(self.db, op='settle', id='s-overlap', device='E',
                      window_from=100, window_to=120, rate=1, plan='reserve')
        # Union of [1000,2600] with overlapping proxy ranges is still 1600 once.
        self.assertEqual(result['physical_bytes'], 1600)

    def test_second_proxy_cannot_claim_same_flow_revenue(self):
        call(self.db, op='nat', id='n2', endpoint='e1', public_port=2, proto='tcp',
             tenant='A', valid_from=0, valid_to=200)
        call(self.db, op='flow', flow_id='owner', service='svc', proxy='p1',
             nat_id='n2', endpoint='e1', at=100, id='fl-owner')
        stolen = call(self.db, op='usage', id='u-stolen', flow_id='owner',
                      endpoint='e1', at=101, bytes=10, proxy='p2', label_tenant='Z')
        self.assertEqual(stolen['reason'], 'proxy_claim_conflict')
        retried = call(self.db, op='usage', id='u-ok', flow_id='owner',
                       endpoint='e1', at=101, bytes=10, proxy='p1', label_tenant='A')
        self.assertEqual(retried['decision'], 'recorded')
        # Client/network retry with the same usage id replays instead of duplicating.
        again = call(self.db, op='usage', id='u-ok', flow_id='owner',
                     endpoint='e1', at=101, bytes=10, proxy='p1', label_tenant='A')
        self.assertEqual(again, retried)
        self.assertEqual(self.db.execute(
            'SELECT COALESCE(SUM(bytes),0) FROM settle_usage WHERE flow_id=?',
            ('owner',)).fetchone()[0], 10)


class DrainAndReceiptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = connect(str(Path(self.tmp.name) / 'drain.sqlite'))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def eligible_endpoint(self, endpoint, region, service='svc'):
        registry.run(self.db, dict(op='register', id=endpoint, service=service,
                                   region=region, capacity=10, generation=1))
        registry.run(self.db, dict(op='attest', id=endpoint, revision=1, cert_region=region))
        registry.run(self.db, dict(op='renew', id=endpoint, revision=1, until=500))

    def test_usage_on_another_endpoint_requires_handoff_identity(self):
        self.eligible_endpoint('src', 'east')
        self.eligible_endpoint('dst', 'west')
        call(self.db, op='nat', id='n-src', endpoint='src', public_port=7,
             proto='tcp', tenant='A', valid_from=0, valid_to=200)
        # 1. No handoff and no drain lineage: usage on another endpoint is refused.
        call(self.db, op='flow', flow_id='orphan', service='svc', proxy='p1',
             nat_id='n-src', endpoint='src', at=10, id='fl-orphan')
        blocked = call(self.db, op='usage', id='u-orphan', flow_id='orphan',
                       endpoint='dst', at=12, bytes=50, proxy='p1', label_tenant='A')
        self.assertEqual(blocked['reason'], 'endpoint_without_handoff')
        # 2. An explicit handoff proves the lineage and the usage is accepted.
        handoff = call(self.db, op='handoff', id='ho', service='svc',
                       from_endpoint='src', to_endpoint='dst', at=11)
        self.assertEqual(handoff['decision'], 'recorded')
        call(self.db, op='flow', flow_id='handed', service='svc', proxy='p1',
             nat_id='n-src', endpoint='src', at=10, id='fl-handed')
        allowed = call(self.db, op='usage', id='u-handed', flow_id='handed',
                       endpoint='dst', at=12, bytes=50, proxy='p1', label_tenant='A')
        self.assertEqual(allowed['decision'], 'recorded')
        # A flow on a different service has no handoff covering it and stays blocked.
        call(self.db, op='nat', id='n-other', endpoint='src', public_port=9,
             proto='tcp', tenant='A', valid_from=0, valid_to=200)
        call(self.db, op='flow', flow_id='other', service='svc-other', proxy='p1',
             nat_id='n-other', endpoint='src', at=10, id='fl-other')
        still = call(self.db, op='usage', id='u-other', flow_id='other',
                     endpoint='dst', at=13, bytes=20, proxy='p1', label_tenant='A')
        self.assertEqual(still['reason'], 'endpoint_without_handoff')

    def test_drain_lineage_is_recognized_without_a_separate_handoff(self):
        self.eligible_endpoint('src', 'east')
        self.eligible_endpoint('dst', 'west')
        # Drain evidence in the existing subsystem establishes the migration.
        self.assertEqual(drain.run(self.db, dict(op='begin', id='sess', endpoint='src',
                                                 remaining=1, members=['m1'], now=10))['decision'],
                         'draining')
        drain.run(self.db, dict(op='lease', service='svc', holder='h', generation=1))
        drain.run(self.db, dict(op='move', id='sess', move_id='mv', target='dst',
                                holder='h', generation=1, now=11, amount=1))
        call(self.db, op='nat', id='n-drain', endpoint='src', public_port=8,
             proto='tcp', tenant='A', valid_from=0, valid_to=200)
        call(self.db, op='flow', flow_id='migrant', service='svc', proxy='p1',
             nat_id='n-drain', endpoint='src', at=10, id='fl-mig')
        # No explicit settlement handoff: drain sessions/moves already prove it.
        allowed = call(self.db, op='usage', id='u-mig', flow_id='migrant',
                       endpoint='dst', at=12, bytes=50, proxy='p1', label_tenant='A')
        self.assertEqual(allowed['decision'], 'recorded')

    def test_late_customer_receipt_creates_supplemental_invoice_only(self):
        build_acceptance(self.db, received=False)
        # No receipts at settlement: nothing can be formally billed yet.
        result = call(self.db, op='settle', id='s-late', device='E',
                      window_from=100, window_to=120, rate=1, plan='reserve')
        waiting = [a for a in assets(self.db, 's-late')
                   if a['reason'] == 'awaiting_receipt']
        self.assertEqual(sorted(a['flow_id'] for a in waiting), ['fA', 'fB'])
        self.assertEqual(invoices(self.db, 's-late'), [])
        # Late receipt for fA appends a supplemental invoice; fB remains open.
        receipt = call(self.db, op='receipt', id='late-rc-a', flow_id='fA', at=135)
        self.assertEqual(receipt['decision'], 'received')
        sup = [i for i in invoices(self.db, 's-late') if i['kind'] == 'supplemental']
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]['tenant'], 'A')
        self.assertEqual(sup[0]['bytes'], 600)
        self.assertEqual(len([v for v in vouchers(self.db, 's-late')
                              if v['kind'] == 'carrier_payment']), 1)
        # Replaying the late receipt does not create a second supplemental row.
        again = call(self.db, op='receipt', id='late-rc-a', flow_id='fA', at=135)
        self.assertEqual(again, receipt)
        self.assertEqual(len([i for i in invoices(self.db, 's-late')
                              if i['kind'] == 'supplemental']), 1)


class CorrectionAndReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'replay.sqlite')
        self.db = connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_post_payment_correction_appends_credit_and_keeps_originals(self):
        build_acceptance(self.db)
        call(self.db, op='settle', id='s-corr', device='E', window_from=100,
             window_to=120, rate=1, plan='reserve')
        call(self.db, op='pay', id='p-before', settle_id='s-corr',
             invoice_id='s-corr:inv:B', tenant='B', amount=600, at=125)
        correction = call(self.db, op='correct', id='corr-1', settle_id='s-corr',
                          flow_id='fB', tenant='B', proof_id='new-evidence', at=150)
        self.assertEqual(correction['decision'], 'credited')
        credit = [i for i in invoices(self.db, 's-corr') if i['kind'] == 'credit'][0]
        self.assertEqual(credit['amount'], -600)
        # Original payment and final invoice rows remain in place.
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM settle_payments WHERE payment_id=?', ('p-before',)
        ).fetchone()[0], 1)
        original = [i for i in invoices(self.db, 's-corr')
                    if i['invoice_id'] == 's-corr:inv:B'][0]
        self.assertEqual(original['amount'], 600)
        # Reissuing the same correction is idempotent: same result, no new row.
        repeat = call(self.db, op='correct', id='corr-1', settle_id='s-corr',
                      flow_id='fB', tenant='B', proof_id='new-evidence', at=150)
        self.assertEqual(repeat, correction)
        self.assertEqual(len([i for i in invoices(self.db, 's-corr')
                              if i['kind'] == 'credit']), 1)

    def test_usage_cannot_exceed_proven_physical_bytes(self):
        build_acceptance(self.db)
        # A second flow books more than the counter can prove.
        call(self.db, op='nat', id='n-fat', endpoint='e1', public_port=99,
             proto='tcp', tenant='A', valid_from=0, valid_to=200)
        call(self.db, op='flow', flow_id='fat', service='svc', proxy='p1',
             nat_id='n-fat', endpoint='e1', at=100, id='fl-fat')
        call(self.db, op='usage', id='u-fat', flow_id='fat', endpoint='e1',
             at=102, bytes=500, proxy='p1', label_tenant='A')
        blocked = call(self.db, op='settle', id='s-fat', device='E',
                       window_from=100, window_to=120, rate=1, plan='reserve')
        self.assertEqual(blocked['reason'], 'usage_exceeds_physical')
        self.assertEqual(blocked['physical_bytes'], 1600)

    def test_provisional_charge_coexists_with_formal_settlement(self):
        build_acceptance(self.db)
        provisional = call(self.db, op='provisional', id='prov-e1',
                           endpoint='e1', rate=2)
        # Label-page sums drive the provisional line; formal settlement still
        # relies on counter intervals and flow evidence.
        self.assertEqual(provisional['decision'], 'provisional_recorded')
        self.assertGreaterEqual(provisional['amount'], 0)
        call(self.db, op='settle', id='s-prov', device='E', window_from=100,
             window_to=120, rate=1, plan='reserve')
        # Provisional rows remain available but never duplicate the carrier voucher.
        self.assertEqual(self.db.execute(
            'SELECT COUNT(*) FROM carrier_charges WHERE id=?', ('prov-e1',)).fetchone()[0], 1)

    def test_full_event_replay_rebuilds_identical_state(self):
        # Additional upstream registry / route / drain decisions on the same db.
        registry.run(self.db, dict(op='register', id='x1', service='other',
                                   region='east', capacity=70, generation=1))
        registry.run(self.db, dict(op='register', id='x2', service='other',
                                   region='west', capacity=70, generation=1))
        registry.run(self.db, dict(op='attest', id='x1', revision=1, cert_region='east'))
        registry.run(self.db, dict(op='attest', id='x2', revision=1, cert_region='west'))
        registry.run(self.db, dict(op='renew', id='x1', revision=1, until=500))
        registry.run(self.db, dict(op='renew', id='x2', revision=1, until=500))
        make_policy(self.db, 'other', generation=1)
        route.run(self.db, dict(op='decide', service='other', tenant='T-route',
                                now=10, units=1))
        drain.run(self.db, dict(op='begin', id='sess-r', endpoint='e1', remaining=1,
                                members=['mm'], now=20))
        drain.run(self.db, dict(op='lease', service='svc', holder='h', generation=1))
        drain.run(self.db, dict(op='move', id='sess-r', move_id='mv-r', target='e2',
                                holder='h', generation=1, now=21, amount=1))
        build_acceptance(self.db)
        call(self.db, op='settle', id='s-replay', device='E', window_from=100,
             window_to=120, rate=1, plan='reserve')
        call(self.db, op='resolve', id='p-replay', settle_id='s-replay',
             flow_id='fD', tenant='A', at=130)
        call(self.db, op='pay', id='pay-replay', settle_id='s-replay',
             invoice_id='s-replay:inv:A', tenant='A', amount=600, at=140)
        result = replay(self.path, {
            'registry': registry, 'route': route, 'drain': drain,
            'edge_settlement': edge_settlement,
        })
        self.assertTrue(result['verified'], result['divergences'])
        self.assertGreater(result['decision_count'], 0)
        # Replay executes the single chosen plan only: one carrier payment.
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM settle_vouchers WHERE settle_id='s-replay' "
            "AND kind='carrier_payment'").fetchone()[0], 1)


if __name__ == '__main__':
    unittest.main()
