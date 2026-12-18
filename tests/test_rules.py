"""Offline tests of the safety rules: paths, the command allowlist, config.

    .venv/bin/python -m unittest discover -s tests
"""

import asyncio
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402

import config  # noqa: E402
import remote  # noqa: E402

ROOTS = ("/var/log",)


class PathRules(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(remote.check_allowed("/var/log/messages", ROOTS, "cat"), "/var/log/messages")
        self.assertEqual(remote.check_allowed("/var/log//x/./y.log", ROOTS, "cat"), "/var/log/x/y.log")
        self.assertEqual(remote.check_allowed("/var/log", ROOTS, "ls"), "/var/log")

    def test_refused(self):
        for p in ["/etc/passwd", "/var/logs/x", "/var/log/../../etc/shadow", "var/log/x",
                  "/var/log/x; id", "/var/log/$(id)", "/var/log/`id`", "/var/log/a b",
                  "/var/log/x\nid", "/var/log/*", "/var/log/~", "", "/" + "a" * 2000]:
            with self.subTest(p=p), self.assertRaises(ToolError):
                remote.check_allowed(p, ROOTS, "cat")

    def test_root_slash(self):
        self.assertEqual(remote.check_allowed("/etc/hosts", ("/",), "cat"), "/etc/hosts")

    def test_allowlist(self):
        self.assertEqual(remote.ALLOWED, {
            "ls", "cat", "tail", "head", "wc", "grep", "readlink", "ps", "top", "uptime",
            "hostname", "uname", "free", "df", "systemctl", "journalctl", "ss", "who", "last", "rpm"})
        for bad in ["kill", "rm", "sh", "bash", "docker", "sudo", "tee", "find", "timeout"]:
            self.assertNotIn(bad, remote.ALLOWED)

    def test_read_only_forms(self):
        ok = [["systemctl", "status", "--", "sshd"], ["systemctl", "is-active", "--", "a"],
              ["rpm", "-q", "x"], ["rpm", "-qa"], ["hostname"], ["hostname", "-f"],
              ["top", "-b", "-n", "1"], ["journalctl", "-n", "5", "--grep=--vacuum"],
              ["journalctl", "--no-pager", "-o", "short-iso", "-n", "9", "--unit=a", "--dmesg"]]
        bad = [["systemctl", "restart", "sshd"], ["systemctl", "stop", "x"], ["systemctl"],
               ["rpm", "-e", "x"], ["rpm", "-i", "x"], ["hostname", "evil"], ["top"],
               ["journalctl", "--vacuum-time=1s"], ["journalctl", "--rotate"],
               ["journalctl", "-f"], ["journalctl", "--flush"], ["journalctl", "-o", "json", "--rotate"],
               ["journalctl", "-n", "--rotate"], ["journalctl", "--vacuum-size=1"], ["kill", "1"], []]
        for a in ok:
            self.assertTrue(remote._read_only(a), a)
        for a in bad:
            self.assertFalse(remote._read_only(a), a)

    def test_argument_checks(self):
        self.assertEqual(remote.clean_unit("sshd.service"), "sshd.service")
        self.assertEqual(remote.clean_unit("getty@tty1.service"), "getty@tty1.service")
        for u in ["-x", "a b", "*", "a;b", "", "$(id)", "a/b"]:
            with self.subTest(u=u), self.assertRaises(ToolError):
                remote.clean_unit(u)
        for t in ["2026-12-18", "2026-12-18 08:00", "-2h", "-30min", "today"]:
            remote.clean_time(t, "since")
        for t in ["--vacuum", "1h", "2026-12-18;id", "tomorrow x"]:
            with self.subTest(t=t), self.assertRaises(ToolError):
                remote.clean_time(t, "since")
        for x in ["", "a\nb", "x" * 300]:
            with self.subTest(x=x), self.assertRaises(ToolError):
                remote.clean_text(x, "pattern")
        for pkg in ["-e", "a b", "x;y"]:
            with self.assertRaises(ToolError):
                remote.clean_package(pkg)
        for argv in (["rm", "-rf", "/"], ["sh", "-c", "id"], [], ["tee", "/x"]):
            with self.subTest(argv=argv), self.assertRaises(ToolError):
                asyncio.run(remote._run(None, argv, 10))


class ConfigRules(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                        os.path.join(self.d, "id_ed25519")], check=True)
        open(os.path.join(self.d, "known_hosts"), "w").close()

    def write(self, body: str, mode: int = 0o600) -> str:
        p = os.path.join(self.d, "config.toml")
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, mode)
        return p

    GOOD = ('[defaults]\nuser = "mcpread"\nprivate_key_file = "id_ed25519"\n'
            'known_hosts = "known_hosts"\n[hosts.dev1]\nhostname = "dev1.example.invalid"\n')

    def test_good(self):
        hosts = config.load(self.write(self.GOOD))
        self.assertEqual(hosts["dev1"].read_paths, ("/var/log",))
        self.assertNotIn("key", hosts["dev1"].public())

    def test_refused(self):
        cases = {
            "root": self.GOOD.replace('"mcpread"', '"root"'),
            "no known_hosts": self.GOOD.replace('known_hosts = "known_hosts"\n', ""),
            "missing known_hosts": self.GOOD.replace('"known_hosts"', '"nope"'),
            "no key": self.GOOD.replace('private_key_file = "id_ed25519"\n', ""),
            "unknown key": self.GOOD + 'command = "rm"\n',
            "bad root": self.GOOD + 'read_paths = ["/var/log/.."]\n',
            "no hosts": '[defaults]\nuser = "x"\n',
        }
        for name, body in cases.items():
            with self.subTest(name), self.assertRaises(config.ConfigError):
                config.load(self.write(body))

    def test_loose_permissions(self):
        with self.assertRaises(config.ConfigError):
            config.load(self.write(self.GOOD, 0o644))
        os.chmod(os.path.join(self.d, "id_ed25519"), 0o640)
        with self.assertRaises(config.ConfigError):
            config.load(self.write(self.GOOD))


if __name__ == "__main__":
    unittest.main()
