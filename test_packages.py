import unittest
from unittest.mock import Mock

from emulator_adb import find_game, package_names
from frida_frame_probe_host import ProbeHost


class PackageTests(unittest.TestCase):
    def test_legacy(self):
        self.assertEqual(package_names("game.cn"), ["game.cn"])

    def test_invalid(self):
        for value in ([], None, ["game", 42], "", "a;b"):
            with self.assertRaises(ValueError):
                package_names(value)

    def test_priority(self):
        query = Mock(side_effect=[(1, ""), (0, "123 456")])
        self.assertEqual(find_game(["a", "b", "c"], query), ("b", 123))
        self.assertEqual(query.call_count, 2)

    def test_no_match(self):
        self.assertEqual(find_game(["a"], lambda _: (1, "123")), (None, None))

    def test_override(self):
        self.assertEqual(ProbeHost(["--package", "game.cn"]).packages, ["game.cn"])

    def test_channels(self):
        host = ProbeHost([])
        for name in host.packages:
            with self.subTest(name=name):
                host._adb_run = Mock(side_effect=lambda cmd, timeout:
                                     (0, "123", "") if cmd[-1] == name else (1, "", ""))
                self.assertEqual(host._adb_pidof(host.packages), 123)
                self.assertEqual(host.pkg, name)
                self.assertEqual(host._adb_pidof(), 123)
                self.assertEqual(host._adb_run.call_args[0][0][-1], name)
