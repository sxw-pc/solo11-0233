import pathlib
import tempfile
import unittest

from cloudlab import registry, route, drain
from cloudlab.history_export import publish
from cloudlab.store import connect, replay
from cloudlab.witness_capture import import_page


class ForkSeedTests(unittest.TestCase):
    def test_two_self_consistent_policy_histories_both_publish(self):
        with tempfile.TemporaryDirectory() as d:
            outputs = []
            for branch, weights, root in [
                ('alpha', {'east': 100, 'west': 0}, 'root-east'),
                ('beta', {'east': 0, 'west': 100}, 'root-west'),
            ]:
                path = str(pathlib.Path(d) / (branch + '.sqlite'))
                db = connect(path)
                try:
                    for endpoint, region in [('E', 'east'), ('W', 'west')]:
                        registry.run(db, {'op': 'register', 'id': endpoint, 'service': 'svc', 'region': region, 'capacity': 100, 'generation': 1})
                        registry.run(db, {'op': 'attest', 'id': endpoint, 'revision': 1, 'cert_region': region})
                        registry.run(db, {'op': 'renew', 'id': endpoint, 'revision': 1, 'until': 100})
                    route.run(db, {'op': 'draft', 'id': 'p', 'service': 'svc', 'generation': 1, 'weights': weights})
                    route.run(db, {'op': 'plan', 'id': 'p', 'plan_id': 'plan', 'now': 10})
                    self.assertEqual(route.run(db, {'op': 'activate', 'id': 'p', 'plan_id': 'plan', 'now': 10})['decision'], 'active')
                    self.assertTrue(replay(path, {'registry': registry, 'route': route, 'drain': drain})['verified'])
                    import_page(db, branch, [{'branch': branch, 'service': 'svc', 'seq': 1, 'root': root, 'witness': branch}], 11)
                    outputs.append(publish(db, branch, 'svc', 12))
                finally:
                    db.close()
            self.assertEqual(outputs, ['published', 'published'])
