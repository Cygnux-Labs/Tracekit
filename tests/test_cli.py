"""`tracekit help` and a bare `tracekit`: every command in one group, and `help NAME` as NAME's own --help.
python3 -m pytest tests/test_cli.py -q"""
import contextlib
import io
import os
import shutil
import tempfile
import types
import unittest
from unittest import mock

from tracekit import cli
from tracekit.policy2 import compile as policy_compile


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


COMMANDS = sorted(cli._parser()[1].choices)


class Help(unittest.TestCase):
    def test_every_command_is_in_exactly_one_group(self):
        grouped = sorted(c for _, names in cli._GROUPS for c in names.split())
        self.assertEqual(grouped, sorted(set(COMMANDS) - {"help"}))

    def test_the_overview_names_every_group_and_command_within_80_columns(self):
        code, out, err = run(["help"])
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        self.assertLessEqual(max(map(len, lines)), 80)
        for title, names in cli._GROUPS:
            self.assertIn(title, lines)
            for name in names.split():
                self.assertTrue(any(line.split()[:1] == [name] for line in lines), name)
        self.assertIn("  verify          verify a .tkb offline", lines)
        self.assertIn("  report          what the agents did this week, on one page, from the v2", lines)
        self.assertIn("  why             causal investigation and replay of multi-agent runs", lines)
        self.assertIn("                  (experimental)", lines)
        self.assertIn("held or denied; read-only, not a signed record (experimental)", " ".join(out.split()))
        self.assertEqual(lines[-1], "`tracekit help <command>` shows a command's options.")

    def test_the_v1_commands_are_in_a_legacy_group_of_their_own(self):
        self.assertEqual(dict(cli._GROUPS)["Legacy (v1)"].split(), ["daemon", "observe", "ingest", "otel", "proxy"])

    def test_bare_tracekit_prints_the_overview(self):
        self.assertEqual(run([]), run(["help"]))

    def test_dash_dash_help_prints_the_overview_not_a_bare_list(self):
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                self.assertEqual(run([flag]), run(["help"]))
        self.assertIn("usage: tracekit verify", run(["verify", "--help"])[1])   # a command's own --help is unchanged

    def test_help_command_is_the_commands_own_help(self):
        for name in COMMANDS:
            with self.subTest(name=name):
                code, out, err = run(["help", name])
                self.assertEqual(code, 0)
                self.assertIn(f"usage: tracekit {name}", out)
                self.assertEqual((code, out, err), run([name, "--help"]))
        self.assertIn("Every command, grouped by what it is for", run(["help", "help"])[1])

    def test_signer_options_name_an_https_signer_and_its_credentials(self):
        """--signer takes what the client takes: an https:// signer (http:// on loopback) with a token works too."""
        for name in ("approvals", "grant", "feedback"):
            with self.subTest(name=name):
                out = " ".join(run([name, "--help"])[1].split())
                for part in ("tcp://host:port", "https://host:port", "http:// on a loopback address",
                             "TRACEKIT_SIGNER_TOKEN_FILE", "TRACEKIT_API_KEY", "default: $TRACEKIT_SIGNER"):
                    self.assertIn(part, out)

    def test_help_on_a_moved_command_says_where_it_went(self):
        for name in cli._MOVED:
            with self.subTest(name=name):
                code, out, err = run(["help", name])
                self.assertEqual((code, out, err), run([name]))
                self.assertEqual(code, 2)
                self.assertIn("moved to a separate package", err)

    def test_an_unknown_command_lists_the_names_and_exits_2(self):
        code, out, err = run(["help", "nosuch"])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("tracekit help: no command named 'nosuch'; the commands are:\n"), err)
        self.assertEqual(err.replace("\n", " ").split(":", 2)[2].replace(",", " ").split(), COMMANDS)

    def test_a_command_that_does_not_exist_gets_one_line_and_a_close_name(self):
        """argparse answered `tracekit tipz` with every command's name in one line: a close name instead, if any."""
        self.assertEqual(run(["statsu"]), (2, "", 'tracekit: no command "statsu". Did you mean "status"?\n'
                                                  "tracekit help lists every command.\n"))
        self.assertEqual(run(["zzzzzz", "--json"]), (2, "", 'tracekit: no command "zzzzzz".\n'
                                                            "tracekit help lists every command.\n"))
        code, _, err = run(["status", "--nosuch"])   # a known command's option: argparse's error, as before
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments: --nosuch", err)


class ApprovalsOfAConfiguredSigner(unittest.TestCase):
    def test_signer_comes_before_or_after_the_action(self):
        """`approvals --signer X show ID` worked and `approvals show ID --signer X` was unrecognized."""
        parse = cli._parser()[0].parse_args
        for argv in (["approvals", "--signer", "/s.sock", "show", "apr-1"], ["approvals", "show", "apr-1", "--signer", "/s.sock"],
                     ["approvals", "approve", "apr-1", "--signer", "/s.sock"], ["approvals", "list", "--signer", "/s.sock"]):
            self.assertEqual(parse(argv).signer, "/s.sock", argv)
        self.assertIsNone(parse(["approvals", "show", "apr-1"]).signer)

    def test_show_reads_the_policy_of_the_signer_config_for_why(self):
        """`approvals show` said "not on this machine" for a policy of the signer's own, kept on this machine."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "policy.yaml"), "w") as f:
            f.write("version: 'x-1'\ntools:\n  Bash: shell\nask:\n  - id: ACME-A001\n    class: shell\n    pattern: '^terraform apply'\n"
                    "    reason: changing infrastructure from an agent session\n    remedy: Run it yourself.\n")
        with open(os.path.join(d, "signer.yaml"), "w") as f:
            f.write('data_dir: "data"\npolicy: "policy.yaml"\n')
        pol, errors = policy_compile.build(os.path.join(d, "policy.yaml"))
        self.assertEqual(errors, [])
        x = {"approval_id": "apr-1", "state": "requested", "tool": "Bash", "rule_ids": ["ACME-A001"], "args": None,
             "policy_hash": policy_compile.policy_hash(pol), "expires_at": "2099-01-01T00:00:00.000000Z",
             "run_id": "r1", "requester": "uid:1", "args_source": "tool_input", "tool_call_id": "c1", "attempt": 0, "binding_digest": "sha256:0"}
        fake = types.SimpleNamespace(signer="/s.sock", approval_get=lambda req: x, close=lambda: None)
        with mock.patch("tracekit.sdk.client.Client", return_value=fake):
            _, plain, _ = run(["approvals", "show", "apr-1", "--signer", "/s.sock"])
            _, own, _ = run(["approvals", "show", "apr-1", "--signer", "/s.sock", "--config", os.path.join(d, "signer.yaml")])
            code, _, err = run(["approvals", "show", "apr-1", "--config", os.path.join(d, "none.yaml")])
        self.assertIn("not on this machine", plain)
        self.assertIn("approvals show apr-1 --config signer.yaml", plain)
        self.assertIn("why         changing infrastructure from an agent session (ACME-A001)", own)
        self.assertIn("instead     Run it yourself.", own)
        self.assertEqual(code, 2)

    def test_show_with_config_asks_the_signer_the_config_names(self):
        """It read X's policy but asked the dev signer (or $TRACEKIT_SIGNER), which answered "unknown approval"."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "signer.yaml"), "w") as f:
            f.write('data_dir: "data"\nsocket: "signer.sock"\n')
        fake = types.SimpleNamespace(signer=None, approval_get=lambda req: {}, close=lambda: None)
        with mock.patch("tracekit.sdk.client.Client", return_value=fake) as client:
            run(["approvals", "show", "apr-1", "--config", os.path.join(d, "signer.yaml")])
            run(["approvals", "show", "apr-1", "--config", os.path.join(d, "signer.yaml"), "--signer", "/other.sock"])
        self.assertEqual([c.args for c in client.call_args_list],
                         [(os.path.join(os.path.abspath(d), "signer.sock"),), ("/other.sock",)])


if __name__ == "__main__":
    unittest.main()
