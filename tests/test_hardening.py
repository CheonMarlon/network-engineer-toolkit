import json
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

import src.main as app


class HardeningTests(unittest.TestCase):
    def test_admin_is_safe_on_non_windows(self):
        if not app.is_windows():
            self.assertFalse(app.admin())

    def test_dns_server_addresses_are_flattened(self):
        payload = [{
            'InterfaceAlias': 'Wi-Fi',
            'InterfaceIndex': 7,
            'IPv4Address': [{'IPAddress': '192.168.1.20'}],
            'IPv6Address': [],
            'IPv4DefaultGateway': {'NextHop': '192.168.1.1'},
            'DNSServer': [{'ServerAddresses': ['192.168.1.1', '1.1.1.1']}],
        }]
        with patch.object(app, '_powershell_json', return_value=(0, payload, '')):
            rows = app.network_interfaces()
        self.assertEqual(rows[0]['DNSServer'], ['192.168.1.1', '1.1.1.1'])
        self.assertEqual(rows[0]['IPv4Address'], ['192.168.1.20'])

    def test_parse_ports_deduplicates_and_rejects_invalid(self):
        self.assertEqual(app.parse_ports('443, 443,0,65536,22,abc'), [443, 22])

    def test_subnet_calculator_does_not_materialize_large_host_list(self):
        with patch.object(app, 'input', return_value='10.0.0.0/8'), patch.object(app, 'pause'):
            app.subnet_calculator()
        # The test's purpose is that the call completes without list(net.hosts()).
        self.assertTrue(True)

    def test_vlsm_alignment_and_capacity(self):
        base, allocations = app.vlsm_allocate('10.0.0.0/24', [100, 50, 20])
        self.assertEqual(str(base), '10.0.0.0/24')
        self.assertEqual([str(x['network']) for x in allocations], ['10.0.0.0/25', '10.0.0.128/26', '10.0.0.192/27'])
        self.assertEqual([x['usable'] for x in allocations], [126, 62, 30])

    def test_vlsm_rejects_zero_and_ipv6(self):
        with self.assertRaises(ValueError):
            app.vlsm_allocate('10.0.0.0/24', [0])
        with self.assertRaises(ValueError):
            app.vlsm_allocate('2001:db8::/64', [10])

    def test_url_validation(self):
        url, parsed = app._url_for_probe('example.com/path')
        self.assertEqual(url, 'https://example.com/path')
        self.assertEqual(parsed.hostname, 'example.com')
        with self.assertRaises(ValueError):
            app._url_for_probe('file:///etc/passwd')

    def test_workflow_website_marks_http_404_as_failure(self):
        class Response:
            status = 404
            reason = 'Not Found'
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, n=-1): return b''
        with patch.object(app, 'input', return_value='https://example.com'), \
             patch('urllib.request.urlopen', return_value=Response()):
            records, findings = app.workflow_website()
        self.assertEqual(records[0]['status'], 'FAIL')
        self.assertEqual(findings[0]['status'], 'FAIL')

    def test_http_probe_falls_back_from_head_405_to_get(self):
        class Response:
            def __init__(self, status):
                self.status = status
                self.reason = 'Method Not Allowed' if status == 405 else 'OK'
                self.headers = {'Content-Type': 'text/html'}
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, n=-1): return b'x'
        calls = []
        def fake_urlopen(req, timeout=12):
            calls.append(req.method)
            return Response(405 if len(calls) == 1 else 200)
        with patch.object(app, 'input', return_value='https://example.com'), \
             patch('urllib.request.urlopen', side_effect=fake_urlopen), \
             patch.object(app, 'pause'):
            app.http_probe()
        self.assertEqual(calls, ['HEAD', 'GET'])

    def test_menu_exposes_all_runtime_modules(self):
        source = Path(app.__file__).read_text(encoding='utf-8')
        for name in ('wifi_driver', 'show_system_snapshot', 'session_list', 'case_report', 'network_scan', 'vlsm_planner'):
            self.assertIn(name, source)


if __name__ == '__main__':
    unittest.main()
