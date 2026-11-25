import tempfile
import unittest
from pathlib import Path
import cloudlab
from cloudlab.store import connect,report,replay
from cloudlab import registry,route,drain

class Workflows(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.db=connect(str(Path(self.tmp.name)/'x.sqlite'))
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def base(self):
        for id,region in [('a','east'),('b','west')]:
            registry.run(self.db,dict(op='register',id=id,service='svc',region=region,capacity=70,generation=1))
            registry.run(self.db,dict(op='attest',id=id,revision=1,cert_region=region))
            registry.run(self.db,dict(op='renew',id=id,revision=1,until=100))
    def test_generation_lease_and_health(self):
        self.base()
        self.assertEqual(registry.run(self.db,dict(op='register',id='a',service='svc',region='east',capacity=70,generation=1,lease_until=100,cert_region='east'))['reason'],'stale_generation')
        self.assertEqual(registry.run(self.db,dict(op='register',id='a',service='other',region='west',capacity=70,generation=2))['reason'],'endpoint_identity_conflict')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='a',now=101))['decision'],'blocked')
        registry.run(self.db,dict(op='probe',id='a',at=10,ok=False))
        self.assertEqual(registry.run(self.db,dict(op='probe',id='a',at=11,ok=False))['decision'],'quarantined')
        self.assertEqual(registry.run(self.db,dict(op='probe',id='a',at=9,ok=True))['reason'],'out_of_order')
        self.assertEqual(registry.run(self.db,dict(op='attest',id='a',revision=2,cert_region='east'))['decision'],'quarantined')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='a',now=12))['decision'],'blocked')
    def test_activation_keeps_last_good_rule(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))['decision'],'active')
        self.assertEqual(route.run(self.db,dict(op='draft',id='p',service='svc',generation=3,weights={'east':60,'west':40}))['reason'],'active_policy_immutable')
        first=route.run(self.db,dict(op='decide',service='svc',tenant='tenant-a',now=10,units=1))
        self.assertEqual(first['decision'],'routed')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='tenant-a',now=11,units=1))['region'],first['region'])
        route.run(self.db,dict(op='draft',id='p2',service='svc',generation=2,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p2',plan_id='pp2',now=11))
        registry.run(self.db,dict(op='probe',id='b',at=10,ok=False));registry.run(self.db,dict(op='probe',id='b',at=11,ok=False))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p2',plan_id='pp2',now=12))['reason'],'plan_stale')
        self.assertEqual(self.db.execute("SELECT state FROM policies WHERE id='p'").fetchone()[0],'active')
    def test_drain_and_failover_lease(self):
        self.base();self.assertEqual(drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))['decision'],'draining')
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='no-lease',target='b',holder='one',generation=1,now=10,amount=15))['reason'],'missing_failover_lease')
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='one',generation=1))['decision'],'leased')
        move1=dict(op='move',id='s',move_id='step1',target='b',holder='one',generation=1,now=10,amount=15)
        self.assertEqual(drain.run(self.db,move1)['remaining'],15)
        self.assertEqual(drain.run(self.db,move1)['decision'],'reused')
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='step2',target='b',holder='one',generation=1,now=10,amount=15))['decision'],'complete')
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM session_members WHERE session_id='s' AND state='moved'").fetchone()[0],30)
        self.assertEqual(self.db.execute("SELECT COUNT(DISTINCT moved_by) FROM session_members WHERE session_id='s'").fetchone()[0],2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM session_members WHERE session_id='s' AND target_endpoint='b'").fetchone()[0],30)
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='two',generation=2))['reason'],'lease_conflict')
        self.assertEqual(drain.run(self.db,dict(op='release_lease',service='svc',holder='one',generation=1))['decision'],'released')
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='two',generation=2))['decision'],'leased')
        self.assertTrue(any(x['event']=='move' for x in report(self.db)))

    def test_evidence_replays_routing_failures(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10))
        route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))
        drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))
        route.run(self.db,dict(op='decide',service='svc',tenant='x',now=10))
        result=replay(str(Path(self.tmp.name)/'x.sqlite'),{'registry':registry,'route':route,'drain':drain})
        self.assertTrue(result['verified'],result['divergences'])
    def test_certificate_region_and_expired_lease(self):
        registry.run(self.db,dict(op='register',id='bad',service='svc',region='east',capacity=70,generation=1))
        self.assertEqual(registry.run(self.db,dict(op='attest',id='bad',revision=1,cert_region='west'))['decision'],'quarantined')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='bad',now=10))['decision'],'blocked')
        self.assertEqual(registry.run(self.db,dict(op='attest',id='bad',revision=2,cert_region='east'))['decision'],'eligible')
        registry.run(self.db,dict(op='renew',id='bad',revision=1,until=5))
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='bad',now=10))['decision'],'blocked')
    def test_route_capacity_and_weight(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':90,'west':10}))
        self.assertEqual(route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10))['regions'],['east'])
        self.assertEqual(route.run(self.db,dict(op='draft',id='bad-sign',service='svc',generation=2,weights={'east':101,'west':-1}))['reason'],'invalid_weights')
        self.assertEqual(route.run(self.db,dict(op='draft',id='bad-float',service='svc',generation=2,weights={'east':50.5,'west':49.5}))['reason'],'invalid_weights')
        route.run(self.db,dict(op='draft',id='p2',service='svc',generation=2,weights={'east':40,'west':40}))
        self.assertEqual(route.run(self.db,dict(op='plan',id='p2',plan_id='pp2',now=10))['reason'],'weight_sum')
    def test_drain_changes_routing_eligibility(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10))
        route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))
        drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='a',now=10))['decision'],'blocked')
        registry.run(self.db,dict(op='probe',id='a',at=11,ok=True));registry.run(self.db,dict(op='probe',id='a',at=12,ok=True))
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='a',now=12))['decision'],'blocked')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='tenant-a',now=10,units=1))['region'],'west')
    def test_drain_refuses_missing_alternate_capacity(self):
        self.base()
        self.assertEqual(drain.run(self.db,dict(op='begin',id='bad',endpoint='a',remaining=2,members=['only-one'],now=10))['reason'],'session_members_mismatch')
        self.assertEqual(drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=100,members=[f'm{i}' for i in range(100)],now=10))['reason'],'no_alternate_capacity')
        self.assertEqual(self.db.execute("SELECT state FROM endpoints WHERE id='a'").fetchone()[0],'eligible')
    def test_route_affinity_consumes_real_endpoint_capacity(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10));route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='b',now=10,units=70))['endpoint'],'b')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='c',now=10,units=70))['endpoint'],'a')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='d',now=10,units=1))['reason'],'no_healthy_capacity')
    def test_affinity_rejects_stale_endpoint_service_identity(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10));route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))
        first=route.run(self.db,dict(op='decide',service='svc',tenant='b',now=10,units=1))
        self.db.execute("UPDATE endpoints SET service='other',region='west' WHERE id=?",(first['endpoint'],))
        second=route.run(self.db,dict(op='decide',service='svc',tenant='b',now=11,units=1))
        self.assertEqual(second['decision'],'routed')
        self.assertNotEqual(second['endpoint'],first['endpoint'])
    def test_drain_move_rechecks_target_capacity_and_lease(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='plan',id='p',plan_id='pp',now=10));route.run(self.db,dict(op='activate',id='p',plan_id='pp',now=10))
        self.assertEqual(drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))['decision'],'draining')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='b',now=10,units=50))['endpoint'],'b')
        drain.run(self.db,dict(op='lease',service='svc',holder='one',generation=1))
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='m',target='b',holder='one',generation=1,now=10,amount=30))['reason'],'target_capacity')
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='m',target='b',holder='one',generation=1,now=10,amount=20))['remaining'],10)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM session_members WHERE target_endpoint='b'").fetchone()[0],20)

assert Path(cloudlab.__file__).resolve().is_relative_to(Path(__file__).resolve().parents[1])
print('imported_module_file=',cloudlab.__file__)
if __name__=='__main__':unittest.main()
