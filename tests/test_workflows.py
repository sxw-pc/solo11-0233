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
        for id,region in [('a','east'),('b','west')]:registry.run(self.db,dict(op='register',id=id,service='svc',region=region,capacity=70,generation=1,lease_until=100,cert_region=region))
    def test_generation_lease_and_health(self):
        self.base()
        self.assertEqual(registry.run(self.db,dict(op='register',id='a',service='svc',region='east',capacity=70,generation=1,lease_until=100,cert_region='east'))['reason'],'stale_generation')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='a',now=101))['decision'],'blocked')
        registry.run(self.db,dict(op='probe',id='a',at=10,ok=False))
        self.assertEqual(registry.run(self.db,dict(op='probe',id='a',at=11,ok=False))['decision'],'quarantined')
        self.assertEqual(registry.run(self.db,dict(op='probe',id='a',at=9,ok=True))['reason'],'out_of_order')
    def test_activation_keeps_last_good_rule(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p',now=10))['decision'],'active')
        first=route.run(self.db,dict(op='decide',service='svc',tenant='tenant-a',now=10,units=1))
        self.assertEqual(first['decision'],'routed')
        self.assertEqual(route.run(self.db,dict(op='decide',service='svc',tenant='tenant-a',now=11,units=1))['region'],first['region'])
        registry.run(self.db,dict(op='probe',id='b',at=10,ok=False));registry.run(self.db,dict(op='probe',id='b',at=11,ok=False))
        route.run(self.db,dict(op='draft',id='p2',service='svc',generation=2,weights={'east':50,'west':50}))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p2',now=12))['reason'],'insufficient_capacity')
        self.assertEqual(self.db.execute("SELECT state FROM policies WHERE id='p'").fetchone()[0],'active')
    def test_drain_and_failover_lease(self):
        self.base();self.assertEqual(drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))['decision'],'draining')
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='step1',amount=15))['remaining'],15)
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='step1',amount=15))['decision'],'reused')
        self.assertEqual(drain.run(self.db,dict(op='move',id='s',move_id='step2',amount=15))['decision'],'complete')
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM session_members WHERE session_id='s' AND state='moved'").fetchone()[0],30)
        self.assertEqual(self.db.execute("SELECT COUNT(DISTINCT moved_by) FROM session_members WHERE session_id='s'").fetchone()[0],2)
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='one',generation=1))['decision'],'leased')
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='two',generation=2))['reason'],'lease_conflict')
        self.assertEqual(drain.run(self.db,dict(op='release_lease',service='svc',holder='one',generation=1))['decision'],'released')
        self.assertEqual(drain.run(self.db,dict(op='lease',service='svc',holder='two',generation=2))['decision'],'leased')
        self.assertTrue(any(x['event']=='move' for x in report(self.db)))

    def test_evidence_replays_routing_failures(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='activate',id='p',now=10))
        drain.run(self.db,dict(op='begin',id='s',endpoint='a',remaining=30,members=[f'm{i}' for i in range(30)],now=10))
        route.run(self.db,dict(op='decide',service='svc',tenant='x',now=10))
        result=replay(str(Path(self.tmp.name)/'x.sqlite'),{'registry':registry,'route':route,'drain':drain})
        self.assertTrue(result['verified'],result['divergences'])
    def test_certificate_region_and_expired_lease(self):
        self.assertEqual(registry.run(self.db,dict(op='register',id='bad',service='svc',region='east',capacity=70,generation=1,lease_until=100,cert_region='west'))['decision'],'quarantined')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='bad',now=10))['decision'],'blocked')
        self.assertEqual(registry.run(self.db,dict(op='register',id='bad',service='svc',region='east',capacity=70,generation=2,lease_until=5,cert_region='east'))['decision'],'eligible')
        self.assertEqual(registry.run(self.db,dict(op='eligible',id='bad',now=10))['decision'],'blocked')
    def test_route_capacity_and_weight(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':90,'west':10}))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p',now=10))['regions'],['east'])
        route.run(self.db,dict(op='draft',id='p2',service='svc',generation=2,weights={'east':40,'west':40}))
        self.assertEqual(route.run(self.db,dict(op='activate',id='p2',now=10))['reason'],'weight_sum')
    def test_drain_changes_routing_eligibility(self):
        self.base();route.run(self.db,dict(op='draft',id='p',service='svc',generation=1,weights={'east':50,'west':50}))
        route.run(self.db,dict(op='activate',id='p',now=10))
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

assert Path(cloudlab.__file__).resolve().is_relative_to(Path(__file__).resolve().parents[1])
print('imported_module_file=',cloudlab.__file__)
if __name__=='__main__':unittest.main()
