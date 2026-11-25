import tempfile
import unittest
from pathlib import Path
from cloudlab.store import connect
from cloudlab.power_meter import capture
from cloudlab.power_dispatch import provisional_plan


class PowerTest(unittest.TestCase):
    def test_new_reading_changes_provisional_dispatch(self):
        with tempfile.TemporaryDirectory() as folder:
            db=connect(str(Path(folder)/'state.sqlite'))
            capture(db,'g','grid',10,100,'closed')
            self.assertEqual(provisional_plan(db,'p1',10)['watts'],100)
            capture(db,'b','battery',11,20,'closed')
            self.assertEqual(provisional_plan(db,'p2',11)['watts'],120)
            db.close()
