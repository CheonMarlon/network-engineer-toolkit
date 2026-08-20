import unittest
from unittest.mock import patch
import src.main as app

class RegressionTests(unittest.TestCase):
    def test_zero_gateway_is_not_used(self):
        fake=[{"IPv4Address":"192.168.8.10","IPv4DefaultGateway":"0.0.0.0"}]
        with patch.object(app,"network_interfaces",return_value=fake),              patch.object(app,"run_cmd",return_value=(0,"","")),              patch("urllib.request.urlopen",side_effect=Exception("stop")):
            records,_=app.workflow_no_internet()
        self.assertTrue(any(r["check"]=="Default Gateway" and r["status"]=="WARN" for r in records))

    def test_real_gateway_is_used(self):
        fake=[{"IPv4Address":"192.168.8.10","IPv4DefaultGateway":"192.168.8.1"}]
        with patch.object(app,"network_interfaces",return_value=fake),              patch.object(app,"run_cmd",return_value=(0,"","")),              patch("urllib.request.urlopen",side_effect=Exception("stop")):
            records,_=app.workflow_no_internet()
        gw=[r for r in records if r["check"]=="Default Gateway"]
        self.assertEqual(len(gw),1)
        self.assertIn("192.168.8.1",gw[0]["result"])

if __name__=="__main__": unittest.main()
