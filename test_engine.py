import unittest
from main import SOAREngine

class TestSOAREngine(unittest.TestCase):
    def setUp(self):
        self.engine = SOAREngine()
        self.engine.alerts.clear()

    def test_threat_intel_escalation(self):
        blacklisted_log = {
            "timestamp": "2026-05-27 12:00:00",
            "event_type": "ssh_login",
            "source_ip": "185.220.101.5",
            "user": "root",
            "status": "failed"
        }
        self.engine.process_rules(blacklisted_log)
        self.assertTrue(len(self.engine.alerts) > 0)
        self.assertEqual(self.engine.alerts[-1]['severity'], "MEDIUM")
        self.assertIn("Threat Intel Match", self.engine.alerts[-1]['desc'])

    def test_web_attack_signature_detection(self):
        sqli_log = {
            "timestamp": "2026-05-27 12:00:00",
            "event_type": "web_server",
            "source_ip": "192.168.1.50",
            "request_uri": "/products?id=1' UNION SELECT NULL--",
            "status_code": 200
        }
        self.engine.process_rules(sqli_log)
        self.assertTrue(len(self.engine.alerts) > 0)
        self.assertEqual(self.engine.alerts[-1]['mitre'], "T1190 (Exploit Public-Facing Application)")

if __name__ == '__main__':
    unittest.main()