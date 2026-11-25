import tempfile
import unittest
from pathlib import Path
from cloudlab.store import connect
from cloudlab.security_report import submit
from cloudlab.reward import provisional_offer


class SecurityBountyTest(unittest.TestCase):
    def test_report_changes_provisional_offer(self):
        with tempfile.TemporaryDirectory() as folder:
            db=connect(str(Path(folder)/'state.sqlite'))
            self.assertEqual(provisional_offer(db,'o','r',10)['decision'],'unavailable')
            submit(db,'r','researcher','F',4)
            self.assertEqual(provisional_offer(db,'o','r',10)['amount'],40)
            self.assertEqual(provisional_offer(db,'o','r',10)['decision'],'reused')
            db.close()
