import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["WLANCTL_ROOT"] = tempfile.mkdtemp()
sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent


class AgentTest(unittest.TestCase):
    def test_safe_name(self):
        self.assertTrue(agent.safe_name("airodump-ng"))
        self.assertTrue(agent.safe_name("custom_tool.1"))
        self.assertFalse(agent.safe_name("../etc/passwd"))
        self.assertFalse(agent.safe_name("tool name"))

    def test_bssid(self):
        self.assertEqual(agent.validate_bssid("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
        with self.assertRaises(ValueError):
            agent.validate_bssid("aa:bb:cc:dd:ee")
        with self.assertRaises(ValueError):
            agent.validate_bssid("aa:bb:cc:dd:ee:zz")

    def test_safe_arg(self):
        self.assertTrue(agent.safe_arg("--bssid"))
        self.assertTrue(agent.safe_arg("AA:BB:CC:DD:EE:FF"))
        self.assertTrue(agent.safe_arg("/opt/wlanctl/captures/x-01.cap"))
        self.assertFalse(agent.safe_arg("; rm -rf /"))
        self.assertFalse(agent.safe_arg("a b"))

    def test_coercion(self):
        self.assertTrue(agent.coerce_bool("true"))
        self.assertFalse(agent.coerce_bool("off"))
        self.assertEqual(agent.coerce_int("6", 0, 1, 196), 6)
        with self.assertRaises(ValueError):
            agent.coerce_int("300", 0, 1, 196)
        self.assertAlmostEqual(agent.coerce_float("1.5", 0.0, 0.2), 1.5)
        with self.assertRaises(ValueError):
            agent.coerce_float("0.1", 0.0, 0.2)

    def test_channels(self):
        self.assertEqual(agent.parse_channels("1,6,11"), [1, 6, 11])
        self.assertEqual(agent.parse_channels(["36", "40"]), [36, 40])
        with self.assertRaises(ValueError):
            agent.parse_channels("")

    def test_injection_requires_authorization(self):
        with self.assertRaises(RuntimeError):
            agent.action_inject_test({"authorized": "false", "bssid": "AA:BB:CC:DD:EE:FF"}, {})

    def test_request_unknown_action(self):
        payload = base64.urlsafe_b64encode(json.dumps({
            "v": 1,
            "id": "test",
            "action": "nope",
            "args": {}
        }).encode()).decode()
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            agent.handle_request(payload)
        response = json.loads(buffer.getvalue())
        self.assertFalse(response["ok"])
        self.assertIn("Unknown action", response["error"])


if __name__ == "__main__":
    unittest.main()
