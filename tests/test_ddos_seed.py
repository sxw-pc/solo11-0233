import sqlite3
import unittest

from cloudlab.admission_gate import decide
from cloudlab.traffic_capture import import_page


class DdosSeedTests(unittest.TestCase):
    def test_one_busy_nat_source_blocks_good_client(self):
        db = sqlite3.connect(':memory:')
        try:
            rows = [
                {'source': '198.51.100.7', 'tenant': 't1', 'client': 'bot', 'tick': 10, 'count': 120},
                {'source': '198.51.100.7', 'tenant': 't2', 'client': 'hospital', 'tick': 10, 'count': 1},
            ]
            import_page(db, 'p10', rows, 10)
            self.assertEqual(decide(db, 'r1', '198.51.100.7', 't2', 'hospital', 10), 'block')
        finally:
            db.close()
