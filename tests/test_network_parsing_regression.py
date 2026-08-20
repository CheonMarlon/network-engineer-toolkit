
import json
import unittest
from unittest.mock import patch
import src.main as app

class NetworkParsingRegressionTests(unittest.TestCase):

    def test_cim_route_is_normalized_to_real_gateway(self):
        ps_payload = [{
            "InterfaceAlias": "Wi-Fi",
            "InterfaceIndex": 10,
            "IPv4Address": [{"IPAddress": "192.168.8.100"}],
            "IPv6Address": [],
            "IPv4DefaultGateway": {"NextHop": "192.168.8.1"},
            "DNSServer": [{"ServerAddresses": ["192.168.8.1", "1.1.1.1"]}]
        }]
        with patch.object(app, "run_cmd", return_value=(0, json.dumps(ps_payload), "")):
            rows = app.network_interfaces()
        self.assertEqual(rows[0]["IPv4DefaultGateway"], ["192.168.8.1"])
        self.assertNotIn("CimClass", str(rows[0]))
        self.assertNotIn("0.0.0.0", rows[0]["IPv4DefaultGateway"])

    def test_zero_gateway_is_rejected(self):
        ps_payload = [{
            "InterfaceAlias": "Wi-Fi",
            "InterfaceIndex": 10,
            "IPv4Address": [{"IPAddress": "192.168.8.100"}],
            "IPv6Address": [],
            "IPv4DefaultGateway": {"NextHop": "0.0.0.0"},
            "DNSServer": []
        }]
        with patch.object(app, "run_cmd", return_value=(0, json.dumps(ps_payload), "")):
            rows = app.network_interfaces()
        self.assertEqual(rows[0]["IPv4DefaultGateway"], [])

    def test_no_internet_uses_real_gateway(self):
        ps_payload = [{
            "InterfaceAlias": "Wi-Fi",
            "InterfaceIndex": 10,
            "IPv4Address": [{"IPAddress": "192.168.8.100"}],
            "IPv6Address": [],
            "IPv4DefaultGateway": {"NextHop": "192.168.8.1"},
            "DNSServer": []
        }]
        calls = []
        def fake_run(args, timeout):
            calls.append(args)
            if args[0] == "powershell":
                return (0, json.dumps(ps_payload), "")
            if args[0] == "ping":
                return (0, "Reply from 192.168.8.1", "")
            if args[0] == "nslookup":
                return (0, "Address: 93.184.216.34", "")
            return (1, "", "")
        with patch.object(app, "run_cmd", side_effect=fake_run), \
             patch("urllib.request.urlopen", side_effect=Exception("probe unavailable")):
            records, findings = app.workflow_no_internet()
        ping_calls = [c for c in calls if c and c[0] == "ping"]
        self.assertTrue(ping_calls)
        self.assertIn("192.168.8.1", ping_calls[0])
        self.assertNotIn("0.0.0.0", str(ping_calls))
        gateway_rows = [r for r in records if r["check"] == "Default Gateway"]
        self.assertEqual(gateway_rows[0]["result"], "192.168.8.1 reachable")
        internet_rows = [r for r in records if r["check"] == "Internet Reachability"]
        self.assertEqual(internet_rows[0]["status"], "UNKNOWN")

if __name__ == "__main__":
    unittest.main()
