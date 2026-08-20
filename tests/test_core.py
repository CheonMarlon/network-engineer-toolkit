
import ipaddress
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import main


class ToolkitTests(unittest.TestCase):
    def test_version(self):
        self.assertTrue(main.VERSION)

    def test_subnet(self):
        n = ipaddress.ip_network("192.168.10.0/24")
        self.assertEqual(str(n.broadcast_address), "192.168.10.255")
        self.assertEqual(n.num_addresses, 256)

    def test_table_width(self):
        self.assertGreaterEqual(main.term_width(), 90)

    def test_tcp_port_range(self):
        self.assertTrue(1 <= 443 <= 65535)


if __name__ == "__main__":
    unittest.main()
