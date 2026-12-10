import os
import shutil
import socket
import tempfile
import unittest

from backend.config import AppConfig
from backend.discovery.crtsh import query_crtsh
from backend.discovery.subfinder import run_subfinder
from backend.discovery.wayback import query_wayback


def _can_resolve(host: str) -> bool:
    try:
        socket.getaddrinfo(host, 443)
        return True
    except OSError:
        return False


class TestSources(unittest.TestCase):
    def setUp(self):
        self.config = AppConfig(
            target_domain="example.com",
            authorized_domains=("example.com",),
        )

    @unittest.skip(
        "Passive Subfinder discovery requires external internet access, which is unavailable in the sandbox."
    )
    def test_subfinder_success(self):
        results = run_subfinder("example.com", timeout=10, config=self.config)
        self.assertTrue(len(results) > 0)

    def test_subfinder_fail_or_empty_on_invalid_domain(self):
        subfinder_bin = shutil.which("subfinder") or os.path.expanduser(
            "~/.local/bin/subfinder"
        )
        if not os.path.exists(subfinder_bin):
            self.skipTest("subfinder binary is not installed in this environment.")

        results = run_subfinder("nonexistent-chainrecon-test.invalid", timeout=3, config=self.config)
        self.assertEqual(results, [])

    def test_subfinder_not_installed(self):
        orig_path = os.environ.get("PATH")
        orig_home = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as empty_home:
            try:
                os.environ["PATH"] = empty_home
                os.environ["HOME"] = empty_home
                results = run_subfinder("example.com", timeout=3, config=self.config)
            finally:
                if orig_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = orig_path
                if orig_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = orig_home

        self.assertEqual(results, [])

    @unittest.skip(
        "query_crtsh targets external https://crt.sh; external network access is unavailable in the sandbox."
    )
    def test_crtsh_success(self):
        results = query_crtsh("example.com", timeout=10, config=self.config)
        self.assertIsInstance(results, list)

    def test_crtsh_fail_offline(self):
        if _can_resolve("crt.sh"):
            self.skipTest(
                "crt.sh resolves in this environment; cannot force offline failure without mocking."
            )
        results = query_crtsh("example.com", timeout=2, config=self.config)
        self.assertEqual(results, [])

    @unittest.skip(
        "query_wayback targets external https://web.archive.org; external network access is unavailable in the sandbox."
    )
    def test_wayback_success(self):
        results = query_wayback("example.com", timeout=10, config=self.config)
        self.assertIsInstance(results, list)

    @unittest.skip(
        "query_wayback targets external https://web.archive.org; external network access is unavailable in the sandbox."
    )
    def test_wayback_empty(self):
        results = query_wayback("nonexistent-chainrecon-test.invalid", timeout=10, config=self.config)
        self.assertEqual(results, [])

    def test_wayback_fail_offline(self):
        if _can_resolve("web.archive.org"):
            self.skipTest(
                "web.archive.org resolves in this environment; cannot force offline failure without mocking."
            )
        results = query_wayback("example.com", timeout=2, config=self.config)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
