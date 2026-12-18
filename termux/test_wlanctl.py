import argparse
import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wlanctl


class WlanctlTest(unittest.TestCase):
    def test_encode_request(self):
        payload = wlanctl.encode_request("status", {"iface": "wlan1"})
        raw = base64.urlsafe_b64decode(payload.encode()).decode()
        request = json.loads(raw)
        self.assertEqual(request["v"], 1)
        self.assertEqual(request["action"], "status")
        self.assertEqual(request["args"], {"iface": "wlan1"})

    def test_parse_response_with_noise(self):
        stdout = "Warning: shell noise\n{\"ok\": true, \"data\": {\"x\": 1}}\n"
        response = wlanctl.parse_response(stdout, "", 0)
        self.assertTrue(response["ok"])
        self.assertEqual(response["data"], {"x": 1})

    def test_parse_response_without_json(self):
        with self.assertRaises(wlanctl.CliError):
            wlanctl.parse_response("nothing", "bad", 255)

    def test_ssh_base(self):
        config = {
            "host": "10.0.0.1",
            "port": 2222,
            "user": "root",
            "identity": "/tmp/key",
            "ssh_options": ["StrictHostKeyChecking=accept-new"]
        }
        command = wlanctl.ssh_base(config)
        self.assertEqual(command[0], "ssh")
        self.assertIn("2222", command)
        self.assertIn("/tmp/key", command)
        self.assertIn("StrictHostKeyChecking=accept-new", command)
        self.assertEqual(command[-1], "root@10.0.0.1")

    def test_strip_remainder(self):
        self.assertEqual(wlanctl.strip_remainder(["--", "-i", "wlan1"]), ["-i", "wlan1"])
        self.assertEqual(wlanctl.strip_remainder(["-i", "wlan1"]), ["-i", "wlan1"])

    def test_safe_name(self):
        self.assertTrue(wlanctl.safe_name("custom-tool.1"))
        self.assertFalse(wlanctl.safe_name("../tool"))

    def test_tool_name_from_file(self):
        self.assertEqual(
            wlanctl.tool_name_from_file("airodump-ng-android-arm64", "-android-arm64"),
            "airodump-ng"
        )
        self.assertEqual(wlanctl.tool_name_from_file("custom", "-android-arm64"), "custom")

    def test_sync_tools_parser(self):
        parser = wlanctl.build_parser()
        namespace = parser.parse_args(["sync-tools", "--bin-dir", "/tmp/bin"])
        self.assertEqual(namespace.command, "sync-tools")
        self.assertEqual(namespace.bin_dir, "/tmp/bin")

    def test_exec_argv_json_parser(self):
        parser = wlanctl.build_parser()
        namespace = parser.parse_args([
            "exec", "./tool", "--argv-json", '["-i","wlan1"]'
        ])
        self.assertEqual(namespace.argv_json, '["-i","wlan1"]')
        self.assertEqual(namespace.argv, [])

    def test_config_env_override(self):
        path = Path(tempfile.mkdtemp()) / "config.json"
        path.write_text(json.dumps({"host": "config-host", "port": 22}))
        os.environ["WLANCTL_HOST"] = "env-host"
        try:
            config = wlanctl.load_config(path)
            self.assertEqual(config["host"], "env-host")
        finally:
            del os.environ["WLANCTL_HOST"]

    def test_exec_remainder_parsing(self):
        parser = wlanctl.build_parser()
        namespace = parser.parse_args([
            "exec", "./tool", "--name", "probe", "--timeout", "9",
            "--", "-i", "wlan1", "--channel", "6"
        ])
        self.assertEqual(namespace.binary, "./tool")
        self.assertEqual(namespace.name, "probe")
        self.assertEqual(namespace.timeout, 9)
        self.assertEqual(wlanctl.strip_remainder(namespace.argv), ["-i", "wlan1", "--channel", "6"])

    def test_download_rejects_outside_root(self):
        config = {"captures_root": "/opt/wlanctl/captures", "host": "h", "user": "u", "port": 22}
        with self.assertRaises(wlanctl.CliError):
            wlanctl.download(config, "/etc/passwd", "/tmp/x")


if __name__ == "__main__":
    unittest.main()
