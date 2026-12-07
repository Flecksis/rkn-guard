import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

module = Path(__file__).resolve().parents[1] / "internal/service/panel.py"
spec = importlib.util.spec_from_file_location("panel", module)
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)


class PanelRules(unittest.TestCase):
    def test_routes(self):
        cases = [
            ("ban", "192.0.2.7", ["manual-ips", "add", "192.0.2.7"]),
            ("rule-ban-list", "", ["bans", "list"]),
            ("rule-ban-add", "2001:db8::/32", ["bans", "add", "2001:db8::/32"]),
            ("rule-ban-refresh", "AS3333", ["bans", "refresh", "AS3333"]),
            ("exception-add", "192.0.2.0/24 tcp 80,443-500",
             ["exceptions", "add", "192.0.2.0/24", "tcp", "80,443-500"]),
            ("exception-delete", "AS3333 udp 53", ["exceptions", "delete", "AS3333", "udp", "53"]),
            ("exception-refresh", "AS3333", ["exceptions", "refresh", "AS3333"]),
        ]
        for action, value, expected in cases:
            with self.subTest(action=action), patch.object(panel.subprocess, "run") as run:
                run.return_value.returncode = 0
                panel.manage(dict(action=action, value=value))
                self.assertEqual(run.call_args.args[0], [panel.BIN, *expected])

    def test_rejects_flags_and_wrong_arguments(self):
        for value in ("--help", "::/0", "AS0", "AS3333 --help 443", "AS3333 tcp", "AS3333 tcp 80;id"):
            with self.subTest(value=value), patch.object(panel.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    panel.manage(dict(action="exception-add", value=value))
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
