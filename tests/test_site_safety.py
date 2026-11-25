import tempfile
import unittest
from pathlib import Path
from cloudlab.store import connect
from cloudlab.site_access import permit,swipe
from cloudlab.site_hazard import alarm,provisional_roster


class SiteSafetyTest(unittest.TestCase):
    def test_swipe_changes_provisional_roster(self):
        with tempfile.TemporaryDirectory() as folder:
            db=connect(str(Path(folder)/'state.sqlite'))
            permit(db,'p','worker-a',30)
            swipe(db,'i','worker-a',10,'in')
            alarm(db,'a','edge-room',20)
            self.assertEqual(provisional_roster(db,'a')['workers'],['worker-a'])
            swipe(db,'o','worker-a',15,'out')
            self.assertEqual(provisional_roster(db,'a')['workers'],[])
            db.close()
