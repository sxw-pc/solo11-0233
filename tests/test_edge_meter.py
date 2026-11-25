import tempfile
import unittest
from pathlib import Path
from cloudlab.store import connect
from cloudlab import registry
from cloudlab.edge_meter import capture_page,provisional_carrier_charge


class EdgeMeterTest(unittest.TestCase):
    def test_counter_page_changes_carrier_charge(self):
        with tempfile.TemporaryDirectory() as folder:
            db=connect(str(Path(folder)/'state.sqlite'))
            registry.run(db,dict(op='register',id='e',service='s',region='east',capacity=10,generation=1))
            page=[{'endpoint':'e','tenant':'t','service':'s','at':1,'bytes':7}]
            self.assertEqual(capture_page(db,'p',page)['decision'],'captured')
            self.assertEqual(capture_page(db,'p',page)['decision'],'reused')
            self.assertEqual(provisional_carrier_charge(db,'c','e',2)['amount'],14)
            db.close()
