"""
Unit tests for port_scanner.py

Run from the project root:
    python -m unittest discover -s tests
or:
    pytest tests/
"""

import json
import os
import socket
import sys
import threading
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import port_scanner  # noqa: E402


class TestValidatePortRange(unittest.TestCase):
    def test_valid_range(self):
        self.assertTrue(port_scanner.validate_port_range(1, 1024))
        self.assertTrue(port_scanner.validate_port_range(1, 65535))
        self.assertTrue(port_scanner.validate_port_range(80, 80))

    def test_invalid_start_port(self):
        self.assertFalse(port_scanner.validate_port_range(0, 100))
        self.assertFalse(port_scanner.validate_port_range(-5, 100))

    def test_invalid_end_port(self):
        self.assertFalse(port_scanner.validate_port_range(1, 70000))

    def test_start_greater_than_end(self):
        self.assertFalse(port_scanner.validate_port_range(500, 100))


class TestParseArgs(unittest.TestCase):
    def test_defaults(self):
        args = port_scanner.parse_args(["127.0.0.1"])
        self.assertEqual(args.target, "127.0.0.1")
        self.assertEqual(args.start_port, 1)
        self.assertEqual(args.end_port, 1024)
        self.assertEqual(args.threads, 100)
        self.assertEqual(args.protocol, "tcp")
        self.assertFalse(args.banner)
        self.assertIsNone(args.output)

    def test_custom_args(self):
        args = port_scanner.parse_args([
            "example.com",
            "--start-port", "20",
            "--end-port", "100",
            "--threads", "50",
            "--timeout", "1.5",
            "--protocol", "both",
            "--banner",
            "--output", "out.json",
            "--output-format", "json",
        ])
        self.assertEqual(args.start_port, 20)
        self.assertEqual(args.end_port, 100)
        self.assertEqual(args.threads, 50)
        self.assertEqual(args.timeout, 1.5)
        self.assertEqual(args.protocol, "both")
        self.assertTrue(args.banner)
        self.assertEqual(args.output, "out.json")
        self.assertEqual(args.output_format, "json")

    def test_invalid_protocol_rejected(self):
        with self.assertRaises(SystemExit):
            port_scanner.parse_args(["127.0.0.1", "--protocol", "icmp"])


class TestResolveTarget(unittest.TestCase):
    def test_resolve_ip_returns_same_ip(self):
        self.assertEqual(port_scanner.resolve_target("127.0.0.1"), "127.0.0.1")

    def test_resolve_invalid_host_exits(self):
        with patch("socket.gethostbyname", side_effect=socket.gaierror):
            with self.assertRaises(SystemExit):
                port_scanner.resolve_target("invalid.hostname.invalid")


class TestScanTcpPort(unittest.TestCase):
    def test_open_port_added_to_results(self):
        results = []
        lock = threading.Lock()
        mock_sock = MagicMock()
        mock_sock.connect_ex.return_value = 0
        mock_sock.recv.side_effect = socket.timeout

        with patch("socket.socket", return_value=mock_sock):
            port_scanner.scan_tcp_port("127.0.0.1", 22, 0.1, False, results, lock)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["port"], 22)
        self.assertEqual(results[0]["protocol"], "tcp")
        self.assertEqual(results[0]["state"], "open")
        self.assertEqual(results[0]["service"], "SSH")

    def test_closed_port_not_added(self):
        results = []
        lock = threading.Lock()
        mock_sock = MagicMock()
        mock_sock.connect_ex.return_value = 1

        with patch("socket.socket", return_value=mock_sock):
            port_scanner.scan_tcp_port("127.0.0.1", 9999, 0.1, False, results, lock)

        self.assertEqual(len(results), 0)


class TestSaveResults(unittest.TestCase):
    def setUp(self):
        self.results = [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "SSH", "banner": ""},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "HTTP", "banner": "nginx"},
        ]

    def test_save_json(self):
        path = "test_save_output.json"
        try:
            port_scanner.save_results(path, "json", "127.0.0.1", "127.0.0.1", 1, 100, self.results, 1.23)
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["target"], "127.0.0.1")
            self.assertEqual(len(data["results"]), 2)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_save_txt(self):
        path = "test_save_output.txt"
        try:
            port_scanner.save_results(path, "txt", "127.0.0.1", "127.0.0.1", 1, 100, self.results, 1.23)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("22", content)
            self.assertIn("SSH", content)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestMainIntegration(unittest.TestCase):
    def test_main_invalid_port_range_exits(self):
        with self.assertRaises(SystemExit):
            port_scanner.main(["127.0.0.1", "--start-port", "500", "--end-port", "10"])

    def test_main_scans_localhost_loopback(self):
        """Runs a real loopback scan (no external network required)."""
        results = port_scanner.main([
            "127.0.0.1", "--start-port", "1", "--end-port", "20", "--timeout", "0.1"
        ])
        self.assertIsInstance(results, list)


if __name__ == "__main__":
    unittest.main()
