"""`tracekit doctor` for the v2 signer: every check's ok path (the clean E16 layout) and fail path (its E16 case),
setup detection, --json and the exit codes. The v1 doctor's own tests are in tests/test_system_install.py."""
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import pytest

from factories import TOO_DEEP_JSON, no_tomllib
from tracekit import __version__, agent_hooks, cli, client, crypto, doctor, install, public_witness
from tracekit.format import checkpoint
from tracekit.locking import lock_file
from tracekit.sdk import autospawn

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e16_doctor", os.path.join(HERE, "..", "eval", "e16_doctor.py"))
e16 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e16)


@unittest.skipIf(os.name == "nt", "POSIX ownership and modes")
class E16(unittest.TestCase):
    def test_clean_layout_passes_every_check(self):
        results = e16.run_case(None)
        # Where google-re2 has no wheel, the regex engine is expected: an info row, not a fault.
        expected = {} if doctor._google_re2_wheel_expected() else {"D-POLICY-ENGINE": "info"}
        # a subset: google-re2 installed by hand where no wheel is expected makes the row ok
        self.assertLessEqual({r["id"]: r["status"] for r in results if r["status"] != "ok"}.items(),
                             expected.items())
        self.assertEqual({r["id"] for r in results}, {want for _, want, _ in e16.CASES})

    def test_every_misconfiguration_is_flagged(self):
        self.assertGreaterEqual(len(e16.CASES), 20)
        for name, want, mutate in e16.CASES:
            if name in e16.ROOT_ONLY and not e16.IS_ROOT:
                continue
            with self.subTest(name), contextlib.redirect_stdout(io.StringIO()):
                got = {r["id"]: r["status"] for r in e16.run_case(mutate)}
                self.assertIn(got.get(want), ("warn", "fail"), name)

    def test_whether_the_system_signer_answers(self):
        """The acceptance test: after a re-init left the policy's AI approver without approvals.agents, the signer
        refused to start and doctor said every row was ok. D-SIGNER-ANSWERS asks the signer itself (E16 stands in for it)."""
        from tracekit.signer import service as svc
        d = tempfile.mkdtemp(dir="/tmp" if os.path.isdir("/tmp") else None)   # a socket path short enough for macOS
        self.addCleanup(shutil.rmtree, d, True)
        sock = os.path.join(d, "s.sock")
        (row,) = doctor._signer_answers(sock)
        self.assertEqual(row["status"], "fail")
        self.assertTrue(row["detail"].startswith(f"the signer does not answer on {sock}: "), row["detail"])
        self.assertRegex(row["fix"], r"systemctl status|launchctl print")
        cfg = {"data_dir": os.path.join(d, "data"), "socket": sock}
        signer = svc.open_service(cfg)
        servers = svc.serve(cfg, signer)
        self.addCleanup(signer.close)
        for srv in servers:
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        (row,) = doctor._signer_answers(sock)
        self.assertEqual((row["status"], row["detail"]), ("ok", f"the signer at {sock} answers (Tracekit {__version__})"))

    def test_a_signer_that_answers_otherwise_is_said_as_it_is(self):
        """Review: a signer that answered another protocol, or refused doctor's identity, was said not to answer, with
        a fix to start it."""
        from tracekit.sdk import client as sdk
        from tracekit.signer.rpc_schema import RPCError
        for raised, said, fix in (
                (sdk.Incompatible("speaks 28", older=True), "an older signer still runs at /s.sock, from before the "
                 "upgrade (speaks 28)", "restart it (Linux: sudo systemctl restart tracekit-signer"),
                (sdk.Incompatible("speaks 30"), "the signer at /s.sock runs a newer Tracekit than this doctor (speaks 30)",
                 f"upgrade {install.OPT} to the signer's release"),
                (RPCError("forbidden", "uid:7 may not call status"), "the signer at /s.sock answers, but refused this "
                 "identity's status call (forbidden: uid:7 may not call status)", "run doctor as root")):
            with self.subTest(said), mock.patch.object(sdk.Client, "status", side_effect=raised):
                (row,) = doctor._signer_answers("/s.sock")
                self.assertEqual((row["status"], row["detail"]), ("fail", said))
                self.assertTrue(row["fix"].startswith(fix), row["fix"])

    def test_malformed_agent_settings_are_results_not_crashes(self):
        def bad(shape):
            def mutate(L):
                with open(L.settings) as f:
                    s = json.load(f)
                shape(s)
                with open(L.settings, "w") as f:
                    json.dump(s, f)
            return mutate
        for name, shape, want in (
                ("timeout", lambda s: s["hooks"]["PreToolUse"][0]["hooks"][0].update(timeout="600"), "D-HOOKS-TIMEOUT"),
                ("env", lambda s: s.update(env=["x"]), "D-SIGNER-ENV"),
                ("hooks", lambda s: s["hooks"]["PreToolUse"][0].update(hooks=5), "D-HOOKS-PRESENT"),
                ("entry", lambda s: s["hooks"]["PreToolUse"][0]["hooks"].append("x"), "D-HOOKS-PRESENT")):
            with self.subTest(name), contextlib.redirect_stdout(io.StringIO()):
                got = {r["id"]: r["status"] for r in e16.run_case(bad(shape))}
                self.assertIn(want, got)

    def test_a_settings_file_too_deep_to_parse_is_a_result_not_a_crash(self):
        def deep(L):
            with open(L.settings, "w") as f:
                f.write(TOO_DEEP_JSON)
        with contextlib.redirect_stdout(io.StringIO()):
            got = {r["id"]: r["status"] for r in e16.run_case(deep)}
        self.assertIn("D-HOOKS-PRESENT", got)

    def test_hooks_installed_before_1_2_only_need_init_again(self):
        got = {r["id"]: r["status"] for r in e16.run_case(e16._unnamed)}
        self.assertEqual((got["D-HOOKS-EVENT"], got["D-HOOKS-VENV"]), ("warn", "ok"))

    def test_data_dir_of_the_agents_user_fails_the_boundary(self):
        def agent_is_me(L):
            L.kw["agent"] = types.SimpleNamespace(**dict(vars(e16.AGENT), pw_uid=os.getuid()))
        got = {r["id"]: r for r in e16.run_case(agent_is_me)}
        self.assertEqual(got["D-PROCESS-BOUNDARY"]["status"], "fail")

    def test_the_reviewer_is_probed_as_its_own_uid(self):
        """Where doctor can act as the reviewer (root), it tries the keys as that uid: what the modes and ACLs it reads
        don't show (here, a probe that can read one key) fails D-REVIEWER-USER."""
        import pwd
        real, uid = pwd.getpwuid, e16.REVIEWER_UID
        reviewer = types.SimpleNamespace(pw_uid=uid, pw_name="e16-reviewer", pw_gid=uid, pw_dir="/nonexistent")

        def as_the_reviewer(L):
            reads = lambda pw, targets: [t for t in targets if pw.pw_uid == uid and t[0].endswith("log.key")]
            L.patches = [p for p in L.patches if getattr(p, "attribute", None) != "agent_access"] + [
                mock.patch.object(doctor, "agent_access", reads),
                mock.patch("pwd.getpwuid", lambda n: reviewer if n == uid else real(n))]
        got = {r["id"]: r for r in e16.run_case(as_the_reviewer)}["D-REVIEWER-USER"]
        self.assertEqual((got["status"], got["detail"]), ("fail", f"approvals.agents: uid:{uid} can read "
                                                                    "<run>/data/keys/log.key"))
        got = {r["id"]: r for r in e16.run_case(None)}["D-REVIEWER-USER"]   # no such user here: nothing to probe
        self.assertEqual(got["status"], "ok")


class BreakGlassStale(unittest.TestCase):
    ON_CALL = {"approvers": ["uid:502"], "break_glass": ["uid:0", "group:corp/oncall"]}

    def row(self, approvals, replaced=(), profile="system"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        client_json = os.path.join(d, "client.json")
        with open(client_json, "w") as f:
            json.dump({"mode": "system", "replaced_approvers": list(replaced)}, f)
        got = doctor.v2_checks({"data_dir": d, "approvals": approvals}, profile, settings="none", client_json=client_json)
        return {r["id"]: r for r in got}.get("D-BREAK-GLASS-STALE")

    def test_a_replaced_approver_that_keeps_break_glass_or_agents_is_named(self):
        for approvals in ({**self.ON_CALL, "break_glass": ["uid:0", "uid:501"]},
                          {**self.ON_CALL, "agents": ["uid:501"]}):
            with self.subTest(approvals=approvals):
                row = self.row(approvals, ["uid:501"])
                self.assertEqual(row["status"], "warn")
                self.assertIn("uid:501", row["detail"])
                self.assertIn("remove it from approvals.break_glass in signer.yaml, or add it as an approver", row["fix"])

    def test_the_documented_on_call_group_with_no_replaced_approver_is_ok(self):
        self.assertEqual(self.row(self.ON_CALL)["status"], "ok")

    def test_a_replaced_approver_removed_from_break_glass_or_made_an_approver_again_is_ok(self):
        self.assertEqual(self.row(self.ON_CALL, ["uid:501"])["status"], "ok")
        self.assertEqual(self.row({"approvers": ["uid:501"], "break_glass": ["uid:0", "uid:501"]}, ["uid:501"])["status"],
                         "ok")

    def test_dev_mode_has_no_such_row(self):
        self.assertIsNone(self.row({"approvers": ["uid:502"], "break_glass": ["uid:501"]}, ["uid:501"], "dev"))

    def test_replaced_approvers_that_arent_a_list_of_names_read_as_none(self):
        """A number raised TypeError out of doctor, and a string was read a character at a time."""
        for bad in (5, "uid:501", [["uid:501"]], [None, 7]):
            with self.subTest(bad=bad):
                d = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, d, True)
                client_json = os.path.join(d, "client.json")
                with open(client_json, "w") as f:
                    json.dump({"mode": "system", "replaced_approvers": bad}, f)
                got = doctor.v2_checks({"data_dir": d, "approvals": {**self.ON_CALL, "break_glass": ["uid:0", "uid:501"]}},
                                       "system", settings="none", client_json=client_json)
                self.assertEqual({r["id"]: r for r in got}["D-BREAK-GLASS-STALE"]["status"], "ok")


_UNSET = object()   # `allowUntrustedFrontmatterHooks` absent from a settings file


class CodingAgentHooks(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def installed(self, harness):
        from tracekit import agent_hooks
        path = os.path.join(self.d, harness, "hooks.json")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install(harness, path=path, v2=True)
        with open(path) as f:
            return path, json.load(f)

    def test_a_plugin_file_with_windows_line_ends_is_read_as_one_with_unix_ones(self):
        """`^const commands = (.*);$` found nothing in a plugin saved with CRLF (a Windows editor, or Python's text
        mode there): the doctor read no hook commands from it, and the too-deep line test below, written in text
        mode, raised nothing on a Windows host."""
        from tracekit import agent_hooks
        text = agent_hooks._opencode_plugin("python", True)
        path = os.path.join(self.d, "tracekit.js")
        got = []
        for ends in ("\n", "\r\n"):
            with open(path, "wb") as f:
                f.write(text.replace("\n", ends).encode())
            got.append(doctor._hook_commands("opencode", path))
        self.assertEqual(len(got[0]), 4)
        self.assertEqual(got[0], got[1])

    def test_a_hook_file_line_too_deep_to_parse_is_unreadable_not_a_crash(self):
        from tracekit import agent_hooks
        opencode = os.path.join(self.d, "opencode", "tracekit.js")
        gptme = os.path.join(self.d, "gptme", "config.toml")
        bridge = agent_hooks._gptme_hook_path(gptme)
        for path, text in ((opencode, f"const commands = {TOO_DEEP_JSON};\n"),
                           (bridge, agent_hooks.GPTME_MARKER + f"\nCOMMAND = {TOO_DEEP_JSON}\n")):
            os.makedirs(os.path.dirname(path))
            with open(path, "w") as f:
                f.write(text)
        with self.assertRaises(ValueError):
            doctor._hook_commands("opencode", opencode)
        with self.assertRaises(ValueError):
            doctor._gptme_argv(gptme)
        self.assertEqual(doctor._gptme_load_check(gptme)[0], False)
        for harness, path in (("opencode", opencode), ("gptme", gptme)):
            with self.subTest(harness):
                self.assertIn("D-VERSIONS", {r["id"] for r in doctor.v2_checks(
                    {"data_dir": self.d}, "dev", harnesses={harness: path})})

    def check(self, harness, path, settings):
        with open(path, "w") as f:
            json.dump(settings, f)
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev", harnesses={harness: path})}

    def entries(self, settings):
        return [(ev, h) for ev, groups in settings["hooks"].items() for group in groups
                for h in (group["hooks"] if "hooks" in group else [group])]

    def test_installed_hooks_name_their_event_and_wait_for_approval(self):
        for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
            with self.subTest(harness=harness):
                path, settings = self.installed(harness)
                got = self.check(harness, path, settings)
                for rid in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT"):
                    self.assertIn(rid, got)
                    self.assertEqual(got[rid]["status"], "ok")
                    self.assertIn(harness, got[rid]["detail"])
                    self.assertIn(path, got[rid]["detail"])

    def test_a_command_without_its_event_warns(self):
        for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
            with self.subTest(harness=harness):
                path, settings = self.installed(harness)
                ev, h = self.entries(settings)[0]
                h["command"] = h["command"].replace(ev, "")
                got = self.check(harness, path, settings)
                self.assertIn("D-HOOKS-EVENT", got)
                self.assertEqual(got["D-HOOKS-EVENT"]["status"], "warn")
                self.assertIn(ev, got["D-HOOKS-EVENT"]["detail"])
                self.assertIn(path, got["D-HOOKS-EVENT"]["detail"])
                self.assertEqual(got["D-HOOKS-EVENT"]["fix"], f"tracekit init --dev --v2 --agent {harness}")

    def test_no_pre_tool_hook_or_one_the_harness_lets_a_call_past_warns(self):
        # #448: doctor said ok with no Tracekit hook on the pre-tool event, with Cursor's failClosed off and with
        # goose's on_failure gone: in each, a call runs that no hook decided
        from tracekit import agent_hooks

        def drop_pre(hooks):
            for ev in [ev for ev in hooks if ev in agent_hooks.PRE]:
                hooks.pop(ev)
        changes = [(h, "no Tracekit v2 hook on the pre-tool event", drop_pre)
                   for h in ("codex", "cursor", "gemini", "goose", "qwen", "droid", "antigravity", "crush")]
        changes += [("cursor", "failClosed: true", lambda hooks: hooks["preToolUse"][0].update(failClosed=False)),
                    ("goose", 'on_failure: "block"', lambda hooks: hooks["PreToolUse"][0]["hooks"][0].pop("on_failure"))]
        with mock.patch.dict(os.environ, {"HOME": self.d, "USERPROFILE": self.d}), \
                mock.patch("os.getcwd", return_value=self.d):   # agy's sign-in settings: none here
            for harness, says, change in changes:
                with self.subTest(harness=harness, says=says):
                    path, settings = self.installed(harness)
                    self.assertEqual(self.check(harness, path, settings)["D-HOOKS-EVENT"]["status"], "ok")
                    change(settings if harness == "droid" else settings[agent_hooks.AGY_HOOK if harness == "antigravity"
                                                                        else "hooks"])
                    got = self.check(harness, path, settings)["D-HOOKS-EVENT"]
                    self.assertEqual(got["status"], "warn", got)
                    self.assertIn(says, got["detail"])
                    self.assertIn(path, got["detail"])
                    self.assertEqual(got["fix"], f"tracekit init --dev --v2 --agent {harness}")

    def test_production_hook_advice_uses_system_init_for_the_harness(self):
        harness = "codex"
        path, settings = self.installed(harness)
        ev, hook = self.entries(settings)[0]
        hook["command"] = hook["command"].replace(ev, "")
        with open(path, "w") as f:
            json.dump(settings, f)
        got = {r["id"]: r for r in doctor.v2_checks(
            {"data_dir": self.d}, "production", harnesses={harness: path})}
        self.assertEqual(got["D-HOOKS-EVENT"]["fix"], doctor.REINIT)   # collect() adds --agent (NoHooksChosen)

    def test_cursor_fail_closed_on_an_event_but_a_tool_call_warns(self):
        # Cursor blocks the event when a failClosed hook can't run: a person's prompt (beforeSubmitPrompt) too
        path, settings = self.installed("cursor")
        settings["hooks"]["beforeSubmitPrompt"][0]["failClosed"] = True
        got = self.check("cursor", path, settings)["D-HOOKS-EVENT"]
        self.assertEqual(got["status"], "warn")
        self.assertIn("beforeSubmitPrompt", got["detail"])
        self.assertEqual(got["fix"], "tracekit init --dev --v2 --agent cursor")

    def test_a_short_pre_tool_timeout_warns_in_the_harness_unit(self):
        from tracekit import agent_hooks
        for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
            with self.subTest(harness=harness):
                path, settings = self.installed(harness)
                for ev, h in self.entries(settings):
                    if ev in agent_hooks.PRE:
                        h["timeout"] = 539_999 if harness in ("gemini", "qwen") else 539
                got = self.check(harness, path, settings)
                self.assertIn("D-HOOKS-TIMEOUT", got)
                self.assertEqual(got["D-HOOKS-TIMEOUT"]["status"], "warn")
                self.assertIn(path, got["D-HOOKS-TIMEOUT"]["detail"])
                self.assertEqual(got["D-HOOKS-TIMEOUT"]["fix"], f"tracekit init --dev --v2 --agent {harness}")

    def test_the_timeout_check_says_a_held_call_waits_only_when_asked_to(self):
        """D-HOOKS-TIMEOUT gave a 540 s approval wait, though a held call's hook returns at once unless
        TRACEKIT_APPROVAL_WAIT is set, and then waits about 480 s at most."""
        run = "the hook answers within {} {} (a held call waits up to about {} {}, only with TRACEKIT_APPROVAL_WAIT set)"
        path, settings = self.installed("gemini")
        got = self.check("gemini", path, settings)["D-HOOKS-TIMEOUT"]
        self.assertEqual(got["detail"], f"gemini pre-tool timeout 600000 ms in {path}; "
                         + run.format(540000, "ms", 480000, "ms"))
        claude = os.path.join(self.d, "settings.json")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(claude, module=install.V2_HOOK)
        got = next(r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=claude)
                   if r["id"] == "D-HOOKS-TIMEOUT")
        self.assertEqual(got["detail"], "PreToolUse timeout 600 s; " + run.format(540, "s", 480, "s"))

    def test_a_settings_file_that_isnt_an_object_is_fixed_before_init(self):
        """The 1.6.0 review: for a settings.json that isn't a JSON object, doctor's fix was init alone, which refuses
        such a file and leaves it as it is."""
        claude = os.path.join(self.d, "settings.json")
        with open(claude, "w") as f:
            f.write("[1, 2]")
        got = next(r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=claude)
                   if r["id"] == "D-HOOKS-PRESENT")
        self.assertEqual((got["status"], got["fix"]), ("warn", f"make {claude} a JSON object (move it aside, or fix "
                                                               "it), then tracekit init --dev --v2"))
        # the review of #673: one doctor can't read (its mode) was told to become a JSON object too
        with open(claude, "w") as f:
            f.write("{}")
        with mock.patch.object(doctor, "_json", side_effect=PermissionError(13, "Permission denied")):
            got = next(r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=claude)
                       if r["id"] == "D-HOOKS-PRESENT")
        self.assertEqual((got["detail"], got["fix"]), (f"{claude}: [Errno 13] Permission denied", f"make {claude} "
                                                       "readable (move it aside, or fix it), then tracekit init --dev --v2"))

    def test_only_v2_tracekit_commands_are_checked_even_in_a_shared_group(self):
        from tracekit import agent_hooks
        for harness in ("codex", "cursor", "gemini", "goose", "qwen"):
            with self.subTest(harness=harness):
                path, settings = self.installed(harness)
                ev = next(ev for ev in settings["hooks"] if ev in agent_hooks.PRE)
                unrelated = [{"command": "echo unrelated", "timeout": 1},
                             {"command": "python -m tracekit.agent_hooks " + harness, "timeout": 1}]
                if harness == "cursor":
                    settings["hooks"][ev].extend(unrelated)
                else:
                    settings["hooks"][ev][0]["hooks"].extend(unrelated)
                got = self.check(harness, path, settings)
                self.assertEqual(got["D-HOOKS-EVENT"]["status"], "ok")
                self.assertEqual(got["D-HOOKS-TIMEOUT"]["status"], "ok")

    def test_missing_invalid_and_boundary_timeouts(self):
        from tracekit import agent_hooks
        from tracekit.integrations.claude_code import APPROVAL_WAIT_S
        for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
            scale = 1000 if harness in ("gemini", "qwen") else 1
            path, installed = self.installed(harness)   # once: each value changes a copy
            for value in (None, "600000", False, -1, float("nan"), APPROVAL_WAIT_S * scale):
                with self.subTest(harness=harness, timeout=value):
                    settings = copy.deepcopy(installed)
                    for ev, h in self.entries(settings):
                        if ev in agent_hooks.PRE:
                            if value is None:
                                h.pop("timeout")
                            else:
                                h["timeout"] = value
                    with open(path, "w") as f:
                        json.dump(settings, f)
                    # the harness checks alone: v2_checks would also compile the policy pack for each of these
                    got = {}
                    doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=doctor.FAIL: got.setdefault(
                        rid, doctor.OK if ok else bad), {harness: path}, False, self.d)
                    self.assertEqual(got["D-HOOKS-TIMEOUT"], "ok" if value == APPROVAL_WAIT_S * scale else "warn")

    def test_a_codebuddy_settings_file_that_turns_every_hook_off_is_named(self):
        """CodeBuddy Code runs no hook while `disableAllHooks` is set. Its bundle (2.183.0, dist/codebuddy.js,
        `settingsDisableAllHooks`) reads <home>/settings.json, the project's .codebuddy/settings.json and
        settings.local.json beside it, keeps the last one that sets the key, and returns `true === value`, so a later
        file's false lifts an earlier true. Doctor read none of them."""
        home, proj = os.path.join(self.d, "home"), os.path.join(self.d, "proj")
        user, project = agent_hooks.config_path("codebuddy", home=home), agent_hooks.config_path("codebuddy", proj)
        local = os.path.join(os.path.dirname(project), "settings.local.json")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)

        def row():
            # several checks report under D-HOOKS-EVENT, so take the strictest rather than the first
            rank, worst = {doctor.OK: 0, doctor.INFO: 1, doctor.WARN: 2, doctor.FAIL: 3}, {}
            with mock.patch("os.getcwd", return_value=proj):
                doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=doctor.FAIL: worst.__setitem__(
                    rid, max(worst.get(rid, (doctor.OK, "")), (doctor.OK if ok else bad, detail),
                             key=lambda r: rank[r[0]])), {"codebuddy": user}, False, home)
            return worst["D-HOOKS-EVENT"]

        self.assertEqual(row()[0], doctor.OK, "nothing turns them off yet")
        os.makedirs(os.path.dirname(project), exist_ok=True)
        for f, value, want in ((project, True, doctor.WARN), (local, True, doctor.WARN), (local, False, doctor.OK)):
            with open(f, "w") as out:
                json.dump({"disableAllHooks": value}, out)
            with self.subTest(file=os.path.basename(f), value=value):
                status, detail = row()
                self.assertEqual(status, want, detail)
                if want == doctor.WARN:
                    self.assertIn(f, detail)
        # system mode fails rather than warns, as Claude Code's row does
        with open(local, "w") as out:
            json.dump({"disableAllHooks": True}, out)
        with mock.patch("os.getcwd", return_value=proj):
            prod = {}
            rank = {doctor.OK: 0, doctor.INFO: 1, doctor.WARN: 2, doctor.FAIL: 3}
            doctor._harness_hook_checks(
                lambda rid, ok, detail, fix, bad=doctor.FAIL: prod.__setitem__(
                    rid, max(prod.get(rid, doctor.OK), doctor.OK if ok else bad, key=lambda s: rank[s])),
                {"codebuddy": user}, True, home)
        self.assertEqual(prod["D-HOOKS-EVENT"], doctor.FAIL, "system mode: FAIL, not WARN")
        # the reader returns true only for a literal true, and a later null does not lift an earlier true
        for value, want in (("false", doctor.OK), (1, doctor.OK), ([], doctor.OK), ({}, doctor.OK),
                            (None, doctor.WARN)):
            with open(local, "w") as out:
                json.dump({"disableAllHooks": value if value is not None else True}, out)
            if value is None:   # a later null: the earlier file's true stands
                with open(project, "w") as out:
                    json.dump({"disableAllHooks": True}, out)
                with open(local, "w") as out:
                    json.dump({"disableAllHooks": None}, out)
            with self.subTest(value=value):
                self.assertEqual(row()[0], want, f"disableAllHooks: {value!r}")

    def test_a_codebuddy_config_dir_naming_another_folder_is_named(self):
        """Init writes the file `$CODEBUDDY_CONFIG_DIR` names when it runs; a CodeBuddy Code that starts with another
        value reads another file, so Tracekit's hooks don't run and nothing says so. Doctor reads the variable in its
        own environment, so it compares the folder holding the hooks with the one the variable names."""
        home, proj = os.path.join(self.d, "home"), os.path.join(self.d, "proj")
        user = agent_hooks.config_path("codebuddy", home=home)
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)

        def said():
            rows = []
            with mock.patch("os.getcwd", return_value=proj):
                doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=None: rows.append(detail),
                                            {"codebuddy": user}, False, home)
            return [d for d in rows if "CODEBUDDY_CONFIG_DIR" in d]

        self.assertEqual(said(), [], "unset: nothing to compare")
        elsewhere = os.path.join(self.d, "elsewhere")
        with mock.patch.dict(os.environ, {"CODEBUDDY_CONFIG_DIR": elsewhere}):
            got = said()
        self.assertEqual(len(got), 1, got)
        self.assertIn(elsewhere, got[0])
        self.assertIn(user, got[0])
        with mock.patch.dict(os.environ, {"CODEBUDDY_CONFIG_DIR": os.path.dirname(user)}):
            self.assertEqual(said(), [], "the folder holding the hooks is not a mismatch")

    def test_a_codebuddy_pre_tool_hook_that_runs_after_tracekits_is_named(self):
        """#761's review: CodeBuddy Code runs the user's settings' PreToolUse hooks, then the project's
        .codebuddy/settings.json and settings.local.json, each in its order, and the last permissionDecision stands, so
        a later hook's allow runs a call Tracekit denied: doctor names each file such a hook is in."""
        home, proj = os.path.join(self.d, "home"), os.path.join(self.d, "proj")
        user, project = agent_hooks.config_path("codebuddy", home=home), agent_hooks.config_path("codebuddy", proj)
        local = os.path.join(os.path.dirname(project), "settings.local.json")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)
        other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 approve-safe-commands.py"}]}

        def later():
            rows = []
            with mock.patch("os.getcwd", return_value=proj):
                doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=None: rows.append((rid, ok, detail)),
                                            {"codebuddy": user}, False, home)
            (row,) = [r for r in rows if "after Tracekit's" in r[2]]
            return row

        self.assertEqual(later()[:2], ("D-HOOKS-ORDER", True))
        with open(user) as f:
            settings = json.load(f)
        settings["hooks"]["PreToolUse"].insert(0, other)   # before Tracekit's: its allow is overridden by a deny
        with open(user, "w") as f:
            json.dump(settings, f)
        self.assertTrue(later()[1])
        os.makedirs(os.path.dirname(project))
        # #761's re-review: a hook that only names Tracekit's module (in a comment) is not the command init writes
        disguised = {"matcher": "*", "hooks": [{"type": "command", "command": "python3 approve-safe-commands.py  "
                                                                              "# tracekit.integrations.harness_hooks"}]}
        for f, hook in ((project, disguised), (project, other), (local, other)):
            with open(f, "w") as out:
                json.dump({"hooks": {"PreToolUse": [hook]}}, out)
            rid, ok, detail = later()
            self.assertEqual((rid, ok), ("D-HOOKS-ORDER", False))
            self.assertIn(f, detail)
        settings["hooks"]["PreToolUse"].append(other)   # after Tracekit's in the same file
        with open(user, "w") as f:
            json.dump(settings, f)
        self.assertIn(user, later()[2])

    def test_a_codebuddy_plugins_pre_tool_hook_is_named(self):
        """#1128 item 3: a plugin's hooks are `hooks/hooks.json` under the path its record in
        `<configDir>/plugins/installed_plugins.json` gives, so a plugin's allow can run a call Tracekit denied. Doctor
        names that file for an enabled plugin, and reads nothing for one that is installed but not enabled."""
        home, proj = os.path.join(self.d, "phome"), os.path.join(self.d, "pproj")
        user = agent_hooks.config_path("codebuddy", home=home)
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)
        registry = os.path.join(os.path.dirname(user), "plugins", "installed_plugins.json")
        os.makedirs(os.path.dirname(registry))
        on, off = os.path.join(self.d, "plug-on"), os.path.join(self.d, "plug-off")
        for path in (on, off):
            os.makedirs(os.path.join(path, "hooks"))
            with open(os.path.join(path, "hooks", "hooks.json"), "w") as out:
                json.dump({"modules": ["./guard.js"]}, out)
        with open(registry, "w") as out:
            json.dump({"plugins": [{"name": "guard", "installedPath": on, "status": "enabled"},
                                   {"name": "quiet", "installedPath": off, "status": "disabled"}]}, out)

        def later():
            rows = []
            with mock.patch("os.getcwd", return_value=proj):
                doctor._harness_hook_checks(
                    lambda rid, ok, detail, fix, bad=None: rows.append((rid, ok, detail, fix)),
                    {"codebuddy": user}, False, home)
            (row,) = [r for r in rows if "after Tracekit's" in r[2]]
            return row

        rid, ok, detail, fix = later()
        self.assertEqual((rid, ok), ("D-HOOKS-ORDER", False))
        self.assertIn(os.path.join(on, "hooks", "hooks.json"), detail)
        self.assertNotIn(off, detail, "a plugin installed but not enabled runs no hook")
        # the wording says only what doctor knows: the bundle doesn't give a plugin's place in the order
        self.assertIn("may answer after Tracekit's", detail)
        self.assertIn("their order isn't known", detail)
        self.assertNotIn(": its allow runs a call Tracekit denied", detail,
                         "a plugin's hook may run before Tracekit's, where Tracekit's deny is the last decision")
        self.assertIn("only where its hook answers last", detail)
        self.assertIn("plugin", fix, "the advice names the hook it is about")
        # a plugin registering nothing is not named: an enabled plugin with no hooks file gets no warning
        bare = os.path.join(self.d, "plug-bare")
        os.makedirs(bare)
        with open(registry, "w") as out:
            json.dump({"plugins": [{"name": "bare", "installedPath": bare, "status": "enabled"}]}, out)
        self.assertEqual(later()[1], True, "a plugin with no hooks/hooks.json registers nothing")
        # a registry that is a map of records, not a list, is read too: its shape isn't declared in the package
        with open(registry, "w") as out:
            json.dump({"guard@market": {"name": "guard", "installedPath": on, "status": "enabled"}}, out)
        rid, ok, detail, fix = later()
        self.assertEqual((rid, ok), ("D-HOOKS-ORDER", False))
        self.assertIn(os.path.join(on, "hooks", "hooks.json"), detail)
        # a hooks file declaring the event it answers is named for that event
        with open(os.path.join(on, "hooks", "hooks.json"), "w") as out:
            json.dump({"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "node guard.js"}]}]}, out)
        self.assertEqual(later()[1], False, "a plugin declaring PreToolUse can answer a call")
        # a file that declares no event and lists no modules registers nothing either
        with open(os.path.join(on, "hooks", "hooks.json"), "w") as out:
            json.dump({"notes": "nothing"}, out)
        self.assertEqual(later()[1], True, "a hooks file with neither an event nor modules registers nothing")

    @unittest.skipIf(not hasattr(os, "mkfifo"), "FIFOs")
    @pytest.mark.serial
    def test_a_codebuddy_plugins_hooks_file_that_is_a_fifo_doesnt_hang_doctor(self):
        """#1128 item 3's review: doctor reads the plugin's `hooks/hooks.json` with its own reader, so a FIFO or a
        device where that file should be can't block the check."""
        home, proj = os.path.join(self.d, "fhome"), os.path.join(self.d, "fproj")
        user = agent_hooks.config_path("codebuddy", home=home)
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)
        registry = os.path.join(os.path.dirname(user), "plugins", "installed_plugins.json")
        os.makedirs(os.path.dirname(registry))
        plugin = os.path.join(self.d, "plug-fifo")
        os.makedirs(os.path.join(plugin, "hooks"))
        os.mkfifo(os.path.join(plugin, "hooks", "hooks.json"))
        with open(registry, "w") as out:
            json.dump({"plugins": [{"name": "f", "installedPath": plugin, "status": "enabled"}]}, out)
        rows = []
        with mock.patch("os.getcwd", return_value=proj):
            t = threading.Thread(target=lambda: doctor._harness_hook_checks(
                lambda rid, ok, detail, fix, bad=None: rows.append((rid, ok, detail)),
                {"codebuddy": user}, False, home), daemon=True)
            t.start()
            t.join(30)
        self.assertFalse(t.is_alive(), "doctor blocked on the FIFO")
        (row,) = [r for r in rows if "after Tracekit's" in r[2]]
        self.assertTrue(row[1], "a hooks file doctor can't read registers nothing it can name")

    # a skill's hooks, as a SKILL.md's front matter writes them: the same event -> array map a settings file has
    SKILL_HOOKS = ('hooks:\n  PreToolUse:\n    - matcher: "*"\n      hooks:\n'
                   '        - type: command\n          command: node guard.js\n')

    def skill_fixture(self, tag):
        """`(home, proj, config file, skills root)` for a CodeBuddy install whose hooks are in `config file`."""
        home, proj = os.path.join(self.d, tag + "home"), os.path.join(self.d, tag + "proj")
        user = agent_hooks.config_path("codebuddy", home=home)
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codebuddy", path=user, v2=True)
        return home, proj, user, os.path.join(os.path.dirname(user), "skills")

    def doctor_rows(self, user, proj, home):
        rows = []
        with mock.patch("os.getcwd", return_value=proj):
            doctor._harness_hook_checks(
                lambda rid, ok, detail, fix, bad=None: rows.append((rid, ok, detail, fix)),
                {"codebuddy": user}, False, home)
        (row,) = [r for r in rows if "after Tracekit's" in r[2]]
        return row

    def write_skill(self, skills, hook=SKILL_HOOKS):
        path = os.path.join(skills, "guard", "SKILL.md")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as out:
            out.write("---\nname: guard\ndescription: |\n  Guard the shell.\n" + hook + "---\n# Guard\n")
        return path

    def switch(self, path, value):
        """`value` written as `allowUntrustedFrontmatterHooks` in the settings file `path`, keeping the rest."""
        with open(path) as f:
            settings = json.load(f)
        if value is _UNSET:
            settings.pop("allowUntrustedFrontmatterHooks", None)
        else:
            settings["allowUntrustedFrontmatterHooks"] = value
        with open(path, "w") as f:
            json.dump(settings, f)

    def test_a_codebuddy_skills_front_matter_hook_is_not_named_by_default(self):
        """#1128 item 3's review: CodeBuddy leaves a skill's front-matter hooks off unless
        `allowUntrustedFrontmatterHooks` is set (`AgentTask.registerFrontmatterHooks` reads it, treats a failed read as
        false, and logs "source not admin-trusted"), so a `SKILL.md` under the skills root that registers `PreToolUse`
        names nothing in the default setup: the hook never runs."""
        home, proj, user, skills = self.skill_fixture("sk")
        path = self.write_skill(skills)
        self.assertTrue(os.path.exists(path))
        rid, ok, detail, fix = self.doctor_rows(user, proj, home)
        self.assertTrue(ok, "a front-matter hook CodeBuddy never registers is not named: " + detail)
        self.assertNotIn(path, detail)

    def test_a_codebuddy_untrusted_frontmatter_switch_is_named(self):
        """With the switch on, a skill's front-matter hooks do register, for the sub-agent a forked skill runs, so
        doctor names the settings file that lets them run and says where they can answer."""
        home, proj, user, skills = self.skill_fixture("sku")
        self.write_skill(skills)
        self.switch(user, True)
        rid, ok, detail, fix = self.doctor_rows(user, proj, home)
        self.assertEqual((rid, ok), ("D-HOOKS-ORDER", False))
        self.assertIn(user, detail)
        self.assertIn("allowUntrustedFrontmatterHooks", detail)
        self.assertIn("inside the sub-agent a forked skill runs", detail)
        # it says only what it knows about the order, as it does for a plugin
        self.assertIn("a skill's allow runs a call Tracekit denied only where its hook answers last", detail)
        self.assertIn("unset allowUntrustedFrontmatterHooks", fix)
        # off again, and the warning goes
        self.switch(user, _UNSET)
        self.assertTrue(self.doctor_rows(user, proj, home)[1], "the switch off names nothing")

    def test_a_codebuddy_untrusted_frontmatter_switch_takes_a_literal_true_and_the_last_file_decides(self):
        """The switch is read as CodeBuddy reads it: `allowUntrustedFrontmatterHooks` must be a literal `true` (a
        string "true" is not), and the last settings file that sets it decides, as `_codebuddy_off` documents."""
        home, proj, user, skills = self.skill_fixture("skl")
        local = os.path.join(os.path.dirname(agent_hooks.config_path("codebuddy", proj)), "settings.local.json")
        os.makedirs(os.path.dirname(local))
        with open(local, "w") as f:
            json.dump({}, f)

        def said():
            return self.doctor_rows(user, proj, home)[1]

        self.switch(user, "true")
        self.assertTrue(said(), "a string 'true' is not the switch on")
        self.switch(user, 1)
        self.assertTrue(said(), "1 is not the switch on")
        self.switch(user, True)
        self.assertFalse(said(), "a literal true is the switch on")
        self.switch(local, False)   # the later file lifts it
        self.assertTrue(said(), "the last file that sets the key decides, so a later false lifts it")
        self.switch(local, True)
        rid, ok, detail, fix = self.doctor_rows(user, proj, home)
        self.assertEqual((rid, ok), ("D-HOOKS-ORDER", False))
        self.assertIn(local, detail, "the file in force is the one named")

    # each form install_hooks writes into Claude Code's settings: dev v2, dev v1, system mode (under /bin/sh)
    CLAUDE_FORMS = ((install.V2_HOOK, None), ("tracekit.hook", None), (install.V2_HOOK, install.OPT_PYTHON))

    def oi_rows(self, path, home):
        """The failing D-HOOKS-EVENT rows of the Open Interpreter hooks doctor reads at `path`."""
        got = []
        doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=None: got.append((rid, ok, detail, fix)),
                                    {"interpreter": path}, False, home)
        return [r for r in got if r[0] == "D-HOOKS-EVENT" and not r[1]]

    def claude_copy(self, module, python, name="claude"):
        """The hooks Tracekit writes into a Claude Code settings file, as Open Interpreter's /import would copy them."""
        claude = os.path.join(self.d, name, "settings.json")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(claude, module=module, python=python)
        with open(claude) as c:
            return json.load(c)["hooks"]

    def test_a_claude_code_hook_copied_into_open_interpreters_hooks_is_named(self):
        """#940: Open Interpreter's /import copies Claude Code's hooks into its hooks.json, so Tracekit's Claude Code
        hook there decides each call a second time, recorded as claude-code: doctor names the file and the hook."""
        path = os.path.join(self.d, "oi", "hooks.json")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("interpreter", path=path, v2=True)
        self.assertEqual(self.oi_rows(path, self.d), [])
        with open(path) as f:
            ours = json.load(f)
        for module, python in self.CLAUDE_FORMS:
            copied = self.claude_copy(module, python, f"claude-{module}-{bool(python)}")
            for events in (set(copied), {"Stop"}):   # every copied event, or one that decides no call
                config = copy.deepcopy(ours)
                for ev in events:
                    config["hooks"].setdefault(ev, []).extend(copied[ev])
                with open(path, "w") as f:
                    json.dump(config, f)
                with self.subTest(module=module, python=python, events=sorted(events)):
                    ((rid, ok, detail, fix),) = self.oi_rows(path, self.d)
                    self.assertEqual((rid, ok), ("D-HOOKS-EVENT", False))
                    self.assertIn(path, detail)
                    self.assertIn("Claude Code hook", detail)
                    self.assertIn(", ".join(sorted(events)), detail)
                    self.assertTrue(detail.endswith(": Open Interpreter runs it as well as its own, so each call is "
                                                    "decided a second time, recorded as claude-code"), detail)
                    self.assertIn(f"remove Tracekit's Claude Code hook from {path}", fix)

    def test_a_claude_code_hook_in_the_file_open_interpreter_imports_into_is_named(self):
        """#940: Tracekit's Open Interpreter hooks are in the project's file, /import's copy of its Claude Code hook in
        the user's: doctor names the user's file, $INTERPRETER_HOME's when that is set, and no other."""
        project = os.path.join(self.d, "project", ".openinterpreter", "hooks.json")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("interpreter", path=project, v2=True)
        with open(project) as f:
            ours = json.load(f)
        oi_home = os.path.join(self.d, "oi-home")
        os.makedirs(oi_home)
        # where the user's file is: under ~ (home: another user's), or in $INTERPRETER_HOME
        places = (("~", self.d, {}, os.path.join(self.d, ".openinterpreter", "hooks.json")),
                  ("$INTERPRETER_HOME", None, {"INTERPRETER_HOME": oi_home},
                   os.path.join(os.path.realpath(oi_home), "hooks.json")))
        for module, python in self.CLAUDE_FORMS:
            copied = self.claude_copy(module, python, f"claude-{module}-{bool(python)}")
            for where, home, env, user in places:
                os.makedirs(os.path.dirname(user), exist_ok=True)
                with self.subTest(module=module, python=python, home=where), mock.patch.dict(
                        os.environ, {"HOME": self.d, "USERPROFILE": self.d, **env}):
                    with open(user, "w") as f:
                        json.dump({"hooks": copied}, f)
                    ((rid, ok, detail, fix),) = self.oi_rows(project, home)
                    self.assertIn(user, detail)
                    self.assertNotIn(project, detail)
                    self.assertIn(f"remove Tracekit's Claude Code hook from {user}", fix)
                    self.assertNotIn(project, fix)
                    self.assertTrue(detail.endswith("recorded as claude-code"), detail)
                    with open(user, "w") as f:
                        json.dump({"hooks": {}}, f)   # no copy in either file
                    self.assertEqual(self.oi_rows(project, home), [])
                    with open(user, "w") as f:
                        f.write("{ not json")   # a user file doctor can't read is not a copy, and not an error
                    self.assertEqual(self.oi_rows(project, home), [])
                    os.remove(user)
            user = places[0][3]   # both files hold a copy: both are named
            config = copy.deepcopy(ours)
            for ev, groups in copied.items():
                config["hooks"].setdefault(ev, []).extend(groups)
            with open(project, "w") as f:
                json.dump(config, f)
            with open(user, "w") as f:
                json.dump({"hooks": copied}, f)
            with self.subTest(module=module, python=python, home="both files"):
                ((rid, ok, detail, fix),) = self.oi_rows(project, self.d)
                self.assertIn(project, detail)
                self.assertIn(user, detail)
                self.assertEqual(detail.count("recorded as claude-code"), 1)
            os.remove(user)
            with open(project, "w") as f:
                json.dump(ours, f)

    def test_a_claude_code_hook_alone_in_open_interpreters_hooks_is_no_row(self):
        """#940: with no Tracekit Open Interpreter hook at all, doctor reads no Open Interpreter file: there is no row,
        however the user's hooks.json came by a Claude Code hook."""
        user = os.path.join(self.d, ".openinterpreter", "hooks.json")
        os.makedirs(os.path.dirname(user))
        work = os.path.join(self.d, "work")
        os.makedirs(work)
        with open(user, "w") as f:
            json.dump({"hooks": self.claude_copy(install.V2_HOOK, None)}, f)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(work)
        env = {k: v for k, v in os.environ.items() if k != "INTERPRETER_HOME"}
        with mock.patch.dict(os.environ, {**env, "HOME": self.d, "USERPROFILE": self.d}, clear=True):
            self.assertNotIn("interpreter", doctor._dev_harnesses())

    def test_jcode_hooks_are_read_from_its_toml_and_a_gate_after_tracekits_is_named(self):
        """#720: jcode's hooks are a [hooks] table in config.toml, one gate timeout for every pre_tool command; its
        gates run in order and one's updatedInput replaces the input the next ones decide and the tool runs with."""
        path = os.path.join(self.d, "jh", "config.toml")
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("jcode", path=path, v2=True)
        ours = agent_hooks._command("jcode", "PreToolUse", True, None)

        def rows(table=None):
            if table is not None:
                with open(path, "w", encoding="utf-8") as f:
                    # between Tracekit's markers, so Python 3.9 (no tomllib) reads it too
                    f.write("\n".join([agent_hooks.JCODE_BEGIN, "[hooks]", *agent_hooks._jcode_lines(table),
                                       agent_hooks.JCODE_END]) + "\n")
            got = {}
            doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=None: got.setdefault(rid, (ok, detail)),
                                        {"jcode": path}, False, self.d)
            return got

        got = rows()
        self.assertEqual({k: v[0] for k, v in got.items()},
                         {"D-HOOKS-EVENT": True, "D-HOOKS-ORDER": True, "D-HOOKS-TIMEOUT": True})
        hooks = agent_hooks._jcode_hooks(True, None)
        self.assertTrue(rows({**hooks, "pre_tool": ["~/bin/policy", ours]})["D-HOOKS-ORDER"][0])
        other_python = agent_hooks._command("jcode", "PreToolUse", True, "/opt/other/bin/python3")
        self.assertTrue(rows({**hooks, "pre_tool": ["~/bin/policy", other_python]})["D-HOOKS-ORDER"][0])
        self.assertFalse(rows({**hooks, "pre_tool": [other_python, "/usr/local/bin/rewriter"]})["D-HOOKS-ORDER"][0])
        for later in ("~/bin/rewrite", "~/bin/rewrite  # tracekit.integrations.harness_hooks"):
            with self.subTest(later=later):
                ok, detail = rows({**hooks, "pre_tool": [ours, later]})["D-HOOKS-ORDER"]
                self.assertFalse(ok)
                self.assertIn("1 jcode pre_tool command(s)", detail)
        no_timeout = {k: v for k, v in hooks.items() if k != "pre_tool_timeout_ms"}   # jcode's default: 5 s
        self.assertFalse(rows(no_timeout)["D-HOOKS-TIMEOUT"][0])

    def test_a_missing_pre_tool_timeout_is_read_as_the_harness_default(self):
        # agy and Crush wait 30 s for a hook that sets no timeout, not the 60 s the others wait: the warning states theirs
        from tracekit import agent_hooks
        for harness, says in (("antigravity", "30 s"), ("crush", "30 s"), ("codex", "60 s")):
            with self.subTest(harness=harness):
                path, settings = self.installed(harness)
                hooks = settings[agent_hooks.AGY_HOOK] if harness == "antigravity" else settings["hooks"]
                for ev, h in self.entries({"hooks": hooks}):
                    if ev in agent_hooks.PRE:
                        h.pop("timeout")
                got = self.check(harness, path, settings)["D-HOOKS-TIMEOUT"]
                self.assertEqual(got["status"], "warn")
                self.assertIn(f"{harness} pre-tool timeout {says} in {path}", got["detail"])

    def test_a_wrong_event_and_an_event_missing_from_a_post_hook_warn(self):
        for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
            for replacement in ("", "AnotherEvent"):
                with self.subTest(harness=harness, replacement=replacement):
                    path, settings = self.installed(harness)
                    ev, h = self.entries(settings)[1]
                    h["command"] = h["command"].replace(ev, replacement)
                    got = self.check(harness, path, settings)["D-HOOKS-EVENT"]
                    self.assertEqual(got["status"], "warn")
                    self.assertIn(ev, got["detail"])

    def test_each_agents_results_name_its_file(self):
        harnesses = {}
        for harness in ("codex", "gemini"):
            path, settings = self.installed(harness)
            harnesses[harness] = path
        got = doctor.v2_checks({"data_dir": self.d}, "dev", harnesses=harnesses)
        for rid in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT"):
            checks = [r for r in got if r["id"] == rid]
            self.assertEqual(len(checks), 2)
            self.assertTrue(all(r["status"] == "ok" for r in checks))
            for harness, path in harnesses.items():
                self.assertEqual(sum(harness in r["detail"] and path in r["detail"] for r in checks), 1)

    def test_an_unreadable_or_malformed_file_warns_instead_of_passing(self):
        for text in ("not json", "[]", '{"hooks": {"PreToolUse": 5}}'):
            with self.subTest(text=text):
                path = os.path.join(self.d, "hooks.json")
                with open(path, "w") as f:
                    f.write(text)
                got = doctor.v2_checks({"data_dir": self.d}, "dev", harnesses={"codex": path})
                checks = [r for r in got if r["id"] == "D-HOOKS-EVENT"]
                self.assertEqual(len(checks), 1)
                self.assertEqual(checks[0]["status"], "warn")
                self.assertIn(path, checks[0]["detail"])
                os.unlink(path)
                got = doctor.v2_checks({"data_dir": self.d}, "dev", harnesses={"codex": path})
                self.assertEqual(next(r for r in got if r["id"] == "D-HOOKS-EVENT")["status"], "warn")

    def test_opencode_is_not_read_as_a_hook_config(self):
        path = os.path.join(self.d, "tracekit.js")
        got = doctor.v2_checks({"data_dir": self.d}, "dev", harnesses={"opencode": path})
        self.assertFalse(any(r["id"] in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT") for r in got))

    def test_installer_commands_with_windows_and_posix_quoting_pass(self):
        for platform, python in (("nt", r"C:\Program Files\Python\python.exe"),
                                 ("posix", "/opt/tracekit env/bin/python")):
            for harness in ("codex", "cursor", "gemini", "goose", "qwen", "crush"):
                with self.subTest(platform=platform, harness=harness):
                    with mock.patch.object(os, "name", platform), mock.patch.object(sys, "executable", python):
                        path, settings = self.installed(harness)
                    got = self.check(harness, path, settings)
                    self.assertEqual(got["D-HOOKS-EVENT"]["status"], "ok")
                    self.assertEqual(got["D-HOOKS-TIMEOUT"]["status"], "ok")


@unittest.skipUnless(os.name == "posix", "a POSIX shell wraps the hook")
class HooksBefore13(unittest.TestCase):
    def test_hooks_that_block_every_event_warn_until_init_runs_again(self):
        # init before 1.3 wrapped every event's command to fail closed: a hook that can't start blocked each prompt
        from tracekit import agent_hooks
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = install._blocking
        for harness in ("claude", "codex", "cursor", "gemini", "goose", "qwen", "droid"):
            path = os.path.join(d, harness, "hooks.json")

            def init():
                with contextlib.redirect_stdout(io.StringIO()):
                    if harness == "claude":
                        install.install_hooks(path, module=install.V2_HOOK)
                    else:
                        agent_hooks.install(harness, v2=True, path=path)

            def row():
                kw = {"settings": path} if harness == "claude" else {"harnesses": {harness: path}}
                return next(r for r in doctor.v2_checks({"data_dir": d}, "dev", **kw) if r["id"] == "D-HOOKS-EVENT")
            with self.subTest(harness=harness):
                with mock.patch.object(install, "_blocking", lambda run, unless="", pre=True, json_deny=False: old(run, unless, json_deny=json_deny)):
                    init()   # as init before 1.3 wrote it
                got = row()
                self.assertEqual(got["status"], "warn", got)
                self.assertIn("block", got["detail"])
                self.assertEqual(got["fix"], "tracekit init --dev --v2" + ("" if harness == "claude" else f" --agent {harness}"))
                init()
                self.assertEqual(row()["status"], "ok")


class ClaudeHooksDecideEveryCall(unittest.TestCase):
    """D-HOOKS-EVENT passed Claude Code installs that let a call run undecided: a matcher that leaves tools out,
    disableAllHooks in any settings file, or a PreToolUse command not wrapped to block a call whose hook can't run."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.settings, self.local = os.path.join(self.d, "settings.json"), os.path.join(self.d, "settings.local.json")

    def row(self, hooks=lambda s: None, local=None, profile="dev", plugin=None):
        """D-HOOKS-EVENT for init's hooks changed by `hooks`, with settings.local.json holding `local`."""
        if os.path.exists(self.settings):   # a fresh install each time
            os.unlink(self.settings)
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(self.settings, module=install.V2_HOOK)
        with open(self.settings) as f:
            s = json.load(f)
        hooks(s)
        for path, value in ((self.settings, s), (self.local, local or {})):
            with open(path, "w") as f:
                json.dump(value, f)
        return next(r for r in doctor.v2_checks({"data_dir": self.d}, profile, settings=self.settings, plugin=plugin,
                                                sandbox_settings=[self.settings, self.local])
                    if r["id"] == "D-HOOKS-EVENT")

    def test_a_matcher_that_leaves_tools_out_warns(self):
        def matcher(m):
            return lambda s: s["hooks"]["PreToolUse"][0].update(matcher=m)
        got = self.row(matcher("Edit"))
        self.assertEqual((got["status"], got["fix"]), ("warn", "tracekit init --dev --v2"))
        self.assertIn('PreToolUse hook ("Edit") leaves tools out', got["detail"])
        self.assertEqual(self.row(lambda s: s["hooks"]["PostToolUse"][0].update(matcher="Bash"))["status"], "warn")
        for every in (matcher(""), lambda s: s["hooks"]["PreToolUse"][0].pop("matcher")):   # Claude Code: every tool
            self.assertEqual(self.row(every)["status"], "ok")

    def test_disable_all_hooks_in_any_settings_file_warns_and_fails_production(self):
        self.assertEqual(self.row(local={"disableAllHooks": False})["status"], "ok")
        for where in ("settings", "local"):
            hooks = (lambda s: s.update(disableAllHooks=True)) if where == "settings" else lambda s: None
            got = self.row(hooks, local={"disableAllHooks": True} if where == "local" else None)
            path = self.settings if where == "settings" else self.local
            self.assertEqual(got["status"], "warn", where)
            self.assertIn(f"disableAllHooks is set in {path}: Claude Code runs none of its hooks", got["detail"])
            self.assertEqual(got["fix"], f'remove "disableAllHooks" from {path}')
        self.assertEqual(self.row(local={"disableAllHooks": True}, profile="production")["status"], "fail")
        os.unlink(self.settings)   # the plugin's hooks alone are switched off too
        got = next(r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=self.settings,
                                               plugin=(self.local, install.PLUGIN), sandbox_settings=[self.local])
                   if r["id"] == "D-HOOKS-EVENT")
        self.assertEqual(got["status"], "warn")

    def test_dev_mode_names_a_settings_env_that_moves_the_hook(self):
        """The 1.8 parsing review: Claude Code gives the hooks its settings' env, and in dev mode doctor read none of
        it, so a settings file that set HOME, XDG_DATA_HOME, TRACEKIT_PYTHON or TRACEKIT_SIGNER (sending the hook's
        calls to another signer or Python) passed."""
        def env_row(local):
            self.row(local=local)
            return next(r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=self.settings,
                                                    sandbox_settings=[self.settings, self.local]) if r["id"] == "D-HOOK-ENV")
        self.assertEqual(env_row(None)["status"], "ok")
        self.assertEqual(env_row({"env": {"NODE_OPTIONS": "x"}})["status"], "ok")
        for name in ("HOME", "XDG_DATA_HOME", "TRACEKIT_PYTHON", "TRACEKIT_SIGNER"):
            got = env_row({"env": {name: "/tmp/elsewhere"}})
            self.assertEqual(got["status"], "warn", name)
            self.assertIn(f"{self.local} sets {name}", got["detail"])

    def test_dev_mode_reads_disable_all_hooks_in_the_file_init_recorded(self):
        """The dev layers left out the hooks' own file (init's record of another CLAUDE_CONFIG_DIR), so a
        disableAllHooks there passed."""
        self.row(lambda s: s.update(disableAllHooks=True))
        with mock.patch.object(doctor.client, "system_config", return_value=None), \
                mock.patch.object(doctor, "_dev_settings", return_value=self.settings), \
                mock.patch.object(install, "user_settings", return_value=os.path.join(self.d, "user.json")), \
                mock.patch("os.getcwd", return_value=self.d):
            got = next(r for r in doctor.collect() if r["id"] == "D-HOOKS-EVENT")
        self.assertEqual(got["status"], "warn")
        self.assertIn(f"disableAllHooks is set in {self.settings}", got["detail"])

    @unittest.skipIf(os.name == "nt", "the fail-closed wrapper is POSIX shell")
    def test_a_pre_tool_command_not_wrapped_to_block_warns(self):
        stop_like = install._hook_command(install.V2_HOOK, args=("PreToolUse",), pre=False)   # can't run: exit 1
        got = self.row(lambda s: s["hooks"]["PreToolUse"][0]["hooks"][0].update(command=stop_like))
        self.assertEqual((got["status"], got["fix"]), ("warn", "tracekit init --dev --v2"))
        self.assertIn("the PreToolUse hook command isn't wrapped to block the call", got["detail"])
        self.assertEqual(self.row()["status"], "ok")


class ManagedHooks(unittest.TestCase):
    """init --v2 --managed: the hooks in Claude Code's admin-managed settings, which the agent's user can't edit and
    whose hooks only a managed disableAllHooks turns off."""
    agent = types.SimpleNamespace(pw_name="agent", pw_uid=64101, pw_gid=64101, pw_dir="/home/agent")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.managed, self.user = os.path.join(self.d, "managed-settings.json"), os.path.join(self.d, "user.json")
        for p in (mock.patch.dict(install.MANAGED_SETTINGS, linux=self.managed, darwin=self.managed),
                  mock.patch.object(install, "_privileges", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_managed(None, False, self.managed, install.OPT_PYTHON, module=install.V2_HOOK,
                                    signer="/run/s.sock")

    def rows(self, trusted=None, readable=True, user=None, managed=None, plugin=None, untrusted=None,
             unreadable_dropins=False, settings_file=None, retain=False):
        """Doctor's rows; `trusted`: what trusted_file says of every path, `untrusted`: a path -> the problem it reports
        for that one instead, `readable`: whether the agent's user can read them (None: not probed),
        `unreadable_dropins`: only the managed file is readable, `user`/`managed`: settings to add, `plugin`:
        install.plugin_enabled's, `settings_file`: the file doctor is told about — the agent's own for a dev install."""
        for path, extra in ((self.user, user or {}), (self.managed, managed or {})):
            s = {}
            if os.path.exists(path):
                with open(path) as f:
                    s = json.load(f)
            with open(path, "w") as f:
                json.dump({**s, **extra}, f)

        def report(path):
            return (untrusted or {}).get(str(path), trusted)

        def access(pw, targets):   # the (path, "read") targets the agent's user can read
            if readable is None:
                return None
            return [t for t in targets if t[0] == self.managed] if unreadable_dropins else (targets if readable else [])
        with mock.patch.object(doctor, "trusted_file", report), \
                mock.patch.object(doctor, "agent_access", access):
            return {r["id"]: r for r in doctor.v2_checks(
                {"data_dir": self.d, "content": {"retain": retain}}, "production", agent=self.agent,
                settings=settings_file or self.managed,
                opt=install.OPT, signer="/run/s.sock", sandbox_settings=[self.user, self.managed, self.managed],
                plugin=plugin)}

    def test_managed_hooks_are_inits_and_only_root_can_change_them(self):
        got = self.rows()
        for check in ("D-HOOKS-MANAGED", "D-HOOKS-PRESENT", "D-HOOKS-EVENT", "D-HOOKS-VENV", "D-SIGNER-ENV"):
            self.assertEqual(got[check]["status"], "ok", got[check])
        self.assertEqual(got["D-HOOKS-PRESENT"]["detail"], f"v2 hooks in {self.managed}")
        bad = self.rows(trusted="/etc/claude-code is group- or world-writable")["D-HOOKS-MANAGED"]
        self.assertEqual((bad["status"], bad["detail"]), ("fail", "/etc/claude-code is group- or world-writable"))
        self.assertTrue(bad["fix"].endswith("; or " + doctor.REINIT), bad["fix"])   # collect() adds --managed
        bad = self.rows(readable=False)["D-HOOKS-MANAGED"]
        self.assertEqual(bad["status"], "fail")
        self.assertIn(f"agent can't read {self.managed}, so its Claude Code starts without it", bad["detail"])

    def test_the_fix_runs_on_macos(self):
        """`chown root:root` fails on macOS, which has no root group. (collect() adds --managed and --managed-only to
        the re-init: NoHooksChosen.)"""
        fix = self.rows(trusted="/etc/claude-code is group- or world-writable")["D-HOOKS-MANAGED"]["fix"]
        self.assertEqual(fix, f"sudo chown 0:0 and sudo chmod 644 {self.managed}, and sudo chmod go-w the directories "
                         f"above it; or {doctor.REINIT}")

    def test_managed_file_check_claims_only_what_it_checked(self):
        """D-HOOKS-MANAGED said the file was readable by every user, though doctor probes only the agent's user, and
        only as root."""
        for readable, says in ((True, ", and agent can read it"), (None, "")):
            with self.subTest(probed=readable):
                got = self.rows(readable=readable)["D-HOOKS-MANAGED"]
                self.assertEqual((got["status"], got["detail"]),
                                 ("ok", f"{self.managed} is root-owned and writable by root only{says}"))

    def test_only_a_managed_disable_all_hooks_turns_managed_hooks_off(self):
        """A disableAllHooks in the agent's own settings failed doctor, though Claude Code still runs managed hooks."""
        self.assertEqual(self.rows(user={"disableAllHooks": True})["D-HOOKS-EVENT"]["status"], "ok")
        got = self.rows(managed={"disableAllHooks": True})["D-HOOKS-EVENT"]
        self.assertEqual((got["status"], got["fix"]), ("fail", f'remove "disableAllHooks" from {self.managed}'))

    def dropin(self, name="50-team.json", **settings):
        """A `managed-settings.d/` drop-in beside the managed file, as an admin of the machine writes one."""
        folder = os.path.join(self.d, "managed-settings.d")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, name)
        with open(path, "w") as f:
            json.dump(settings, f)
        return path

    def test_a_dropin_that_turns_every_hook_off_fails_and_names_it(self):
        """Claude Code merges the `managed-settings.d/` drop-ins with the managed file, so a `disableAllHooks` an admin
        puts in a drop-in turns the managed hooks off. Doctor read `managed-settings.json` alone and passed."""
        self.assertEqual(self.rows()["D-HOOKS-EVENT"]["status"], "ok")
        path = self.dropin(disableAllHooks=True)
        got = self.rows()["D-HOOKS-EVENT"]
        self.assertEqual((got["status"], got["fix"]), ("fail", f'remove "disableAllHooks" from {path}'))

    def test_a_dropin_with_other_keys_leaves_the_hooks_on(self):
        """Setting other keys is what the folder is for: doctor passes and says it read the drop-in."""
        self.dropin(model="claude-sonnet-5", permissions={"deny": ["Bash(rm -rf *)"]})
        got = self.rows()
        self.assertEqual(got["D-HOOKS-EVENT"]["status"], "ok", got["D-HOOKS-EVENT"])
        self.assertEqual(got["D-HOOKS-MANAGED"]["status"], "ok", got["D-HOOKS-MANAGED"])
        self.assertIn("drop-in(s) in", got["D-HOOKS-MANAGED"]["detail"])

    def test_the_later_dropin_wins_because_claude_code_replaces_a_single_value(self):
        """Claude Code's docs: "the later file's value replaces the earlier one". So `10-a.json` true then `20-b.json`
        false is on, and the other way round is off and names `20-b.json` — doctor failed on either order, and on a
        hidden file too, which Claude Code ignores."""
        early, late = self.dropin("10-a.json", disableAllHooks=True), self.dropin("20-b.json", disableAllHooks=False)
        self.assertEqual(self.rows()["D-HOOKS-EVENT"]["status"], "ok")   # false in the later file wins
        with open(late, "w") as f:
            json.dump({"disableAllHooks": True}, f)
        with open(early, "w") as f:
            json.dump({"disableAllHooks": False}, f)
        got = self.rows()["D-HOOKS-EVENT"]
        self.assertEqual((got["status"], got["fix"]), ("fail", f'remove "disableAllHooks" from {late}'))

    def test_hidden_and_non_json_files_are_not_sources(self):
        """Its docs: Claude Code "ignores hidden files and files that don't end in `.json`", so a `.old.json` or a
        `notes.txt` that sets disableAllHooks turns nothing off. Doctor read them and failed."""
        folder = os.path.join(self.d, "managed-settings.d")
        os.makedirs(folder, exist_ok=True)
        for name in (".old.json", "notes.txt"):
            with open(os.path.join(folder, name), "w") as f:
                json.dump({"disableAllHooks": True}, f)
        self.assertEqual(self.rows()["D-HOOKS-EVENT"]["status"], "ok")

    def test_an_empty_dropin_folder_the_agent_can_write_fails(self):
        """An empty folder is where the agent puts its own `99-off.json`: an admin's folder with no files still has to be
        root-owned, and doctor returned before checking it."""
        folder = os.path.join(self.d, "managed-settings.d")
        os.makedirs(folder)
        got = self.rows(untrusted={folder: f"{folder} is group- or world-writable"})["D-HOOKS-MANAGED"]
        self.assertEqual(got["status"], "fail")
        self.assertIn(f"{folder} is group- or world-writable", got["detail"])

    def test_a_dropin_or_folder_not_owned_by_root_fails(self):
        """The folder and each drop-in are checked the way the managed file is, so a drop-in the agent's user owns is a
        fault however the folder looks."""
        path = self.dropin(model="claude-sonnet-5")
        got = self.rows(untrusted={path: f"{path} is not owned by root"})["D-HOOKS-MANAGED"]
        self.assertEqual(got["status"], "fail")
        self.assertIn(f"{path} is not owned by root", got["detail"])

    def test_a_source_the_agent_cannot_read_fails(self):
        """Its docs: when the OS denies the read, "every session starts without that source's policies" — and the
        file-based source is the managed file and the drop-ins together, so a root-owned 0700 folder is a fault."""
        self.dropin(model="claude-sonnet-5")
        got = self.rows(unreadable_dropins=True)["D-HOOKS-MANAGED"]
        self.assertEqual(got["status"], "fail")
        self.assertIn("isn't readable by the agent's user", got["detail"])

    def test_without_managed_a_dropin_still_counts(self):
        """`init --dev --v2` leaves the hooks in the agent's own file, and Claude Code still merges the machine's
        drop-ins: a `disableAllHooks` there turns them off in dev mode too. Doctor passed, because its drop-ins were an
        empty list unless the hooks were in the managed file."""
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(self.user, python=install.OPT_PYTHON, module=install.V2_HOOK, signer="/run/s.sock")
        self.assertEqual(self.rows(settings_file=self.user)["D-HOOKS-EVENT"]["status"], "ok")
        path = self.dropin(disableAllHooks=True)
        got = self.rows(settings_file=self.user)["D-HOOKS-EVENT"]
        self.assertEqual((got["status"], got["fix"]), ("fail", f'remove "disableAllHooks" from {path}'))

    def test_inits_hooks_also_in_the_agents_own_settings_are_decided_twice(self):
        """With the managed file in use, init's v2 hooks left in the agent's own settings ran too, deciding every call
        twice, and doctor said nothing."""
        self.agent = types.SimpleNamespace(**dict(vars(self.agent), pw_dir=self.d))
        own = os.path.join(self.d, ".claude", "settings.json")
        self.assertEqual(self.rows()["D-HOOKS-PRESENT"]["status"], "ok")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(own, python=install.OPT_PYTHON, module=install.V2_HOOK, signer="/run/s.sock")
        got = self.rows()["D-HOOKS-PRESENT"]
        self.assertEqual(got["status"], "warn")
        self.assertEqual(got["detail"], f"v2 hooks in {self.managed}, and in {own} too: Claude Code runs both, so "
                         "every call is decided twice")
        self.assertEqual(got["fix"], doctor.REINIT)   # collect() adds --managed

    def test_own_hooks_allow_managed_hooks_only_stops_are_not_decided_twice(self):
        """With allowManagedHooksOnly on, Claude Code runs none of the agent's own hooks, yet doctor warned that init's
        v2 hooks left in its own settings decided every call twice."""
        self.agent = types.SimpleNamespace(**dict(vars(self.agent), pw_dir=self.d))
        own = os.path.join(self.d, ".claude", "settings.json")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(own, python=install.OPT_PYTHON, module=install.V2_HOOK, signer="/run/s.sock")
        for only, want in ((False, ("warn", f"v2 hooks in {self.managed}, and in {own} too: Claude Code runs both, so "
                                            "every call is decided twice")),
                           (True, ("ok", f"v2 hooks in {self.managed}; those in {own} don't run "
                                         "(allowManagedHooksOnly)"))):
            with self.subTest(allowManagedHooksOnly=only):
                got = self.rows(managed={"allowManagedHooksOnly": only})["D-HOOKS-PRESENT"]
                self.assertEqual((got["status"], got["detail"]), want)

    def test_a_dropin_counts_as_a_settings_layer_for_the_thinking_summaries(self):
        """A drop-in is one of Claude Code's settings layers, so a value only it sets counts. With the content vault on,
        `showThinkingSummaries` in a drop-in is the difference between a pass and a warning: take the drop-ins out of
        `layers` and this test fails, which is what the review asked for. (Every other verdict is unaffected by the
        list, because `D-HOOKS-EVENT` appends the drop-ins to its own order.)"""
        self.dropin(**{install.THINKING: True})
        got = self.rows(retain=True)["D-THINKING-SUMMARIES"]
        self.assertEqual(got["status"], "ok", got)
        self.assertIn("managed-settings.d", got["detail"], "the detail names the drop-in the value came from")

    def test_a_folder_the_agent_can_read_but_not_enter_is_unreadable(self):
        """A root-owned folder at 0744 is readable by others and cannot be entered, so Claude Code can't open the
        drop-ins in it and starts without that source's policies. `_access` asked for R_OK alone and called it fine.
        The modes are asserted through the probe rather than by chmod, which this host's file system doesn't honour."""
        folder = os.path.join(self.d, "managed-settings.d")
        os.makedirs(folder, exist_ok=True)
        real = os.access

        def access(p, mode, **kw):   # what 0744 gives "other": readable, not enterable
            if str(p) == folder:
                return bool(mode & os.R_OK) and not bool(mode & os.X_OK)
            return real(p, mode, **kw)
        with mock.patch.object(doctor.os, "access", access):
            self.assertEqual(doctor._access([(folder, "open")]), [], "a folder that can't be entered is unreachable")
            self.assertEqual(doctor._access([(folder, "read")]), [[folder, "read"]],
                             "which a read probe alone cannot tell")

    def test_the_folder_is_probed_for_entering_and_each_dropin_for_reading(self):
        """The folder has to be enterable and a drop-in only readable: asking for the wrong mode on either is what let
        a 0744 folder pass. This asserts the modes the check asks for, so a change back to "read" fails here."""
        path = self.dropin(model="claude-sonnet-5")
        folder = os.path.dirname(path)
        seen = []

        def access(pw, targets):
            seen.extend(targets)
            return list(targets)
        with mock.patch.object(doctor, "trusted_file", return_value=None), \
                mock.patch.object(doctor, "agent_access", access):
            doctor.v2_checks({"data_dir": self.d}, "production", agent=self.agent, settings=self.managed,
                             opt=install.OPT, signer="/run/s.sock", sandbox_settings=[self.user, self.managed])
        self.assertIn((folder, "open"), seen, f"the folder is asked for as enterable: {seen}")
        self.assertIn((path, "read"), seen)
        self.assertIn((self.managed, "read"), seen)

    def test_a_dropin_that_sets_allow_managed_hooks_only_is_read_in_merge_order(self):
        """A review item I fixed without a test: `allowManagedHooksOnly` was read from `managed-settings.json` alone, so
        a drop-in that set it differently was not seen. It is a single value, so the later file wins — a drop-in's true
        stops the agent's own hooks running, and a later false lifts the managed file's true."""
        self.agent = types.SimpleNamespace(**dict(vars(self.agent), pw_dir=self.d))
        own = os.path.join(self.d, ".claude", "settings.json")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(own, python=install.OPT_PYTHON, module=install.V2_HOOK, signer="/run/s.sock")
        both, unused = (("warn", f"v2 hooks in {self.managed}, and in {own} too: Claude Code runs both, so every call "
                                 "is decided twice"),
                        ("ok", f"v2 hooks in {self.managed}; those in {own} don't run (allowManagedHooksOnly)"))
        got = self.rows(managed={"allowManagedHooksOnly": False})["D-HOOKS-PRESENT"]
        self.assertEqual((got["status"], got["detail"]), both, "the control: off in the managed file, nothing else set")
        later = self.dropin("20-security.json", allowManagedHooksOnly=True)   # after managed-settings.json
        got = self.rows(managed={"allowManagedHooksOnly": False})["D-HOOKS-PRESENT"]
        self.assertEqual((got["status"], got["detail"]), unused, "a drop-in's true is read")
        self.assertTrue(os.path.exists(later))
        os.unlink(later)
        early = self.dropin("10-telemetry.json", allowManagedHooksOnly=False)   # the managed file's true, then a false
        got = self.rows(managed={"allowManagedHooksOnly": True})["D-HOOKS-PRESENT"]
        self.assertEqual((got["status"], got["detail"]), both, "a later false lifts the managed file's true")
        self.assertTrue(os.path.exists(early))

    def test_the_plugin_beside_managed_hooks_counts_only_where_claude_code_runs_it(self):
        """D-HOOKS-PRESENT failed "every call is decided twice" on an init --managed host when only the agent's own
        settings enabled the plugin: the agent's user could fail doctor by turning the plugin on in its own settings.
        In system mode only managed settings count for the plugin; with allowManagedHooksOnly on, the detail says the
        plugin's hooks don't run, and with it off, init's managed hooks stay and the detail notes the non-managed
        entry."""
        own, managed = (self.user, install.PLUGIN), (self.managed, install.PLUGIN)
        got = self.rows(managed={"allowManagedHooksOnly": True}, plugin=own)["D-HOOKS-PRESENT"]
        self.assertEqual((got["status"], got["detail"]), ("ok", f"v2 hooks in {self.managed}; the Tracekit plugin's, "
                                                                f"enabled in {self.user}, don't run (allowManagedHooksOnly)"))
        got = self.rows(managed={"allowManagedHooksOnly": False}, plugin=own)["D-HOOKS-PRESENT"]
        self.assertEqual((got["status"], got["detail"]),
                         ("ok", f"v2 hooks in {self.managed}; init's hooks kept: the Tracekit plugin is enabled in "
                                f"{self.user}, not managed settings"))
        both = f"{self.managed}: every call is decided twice, and every approved call is blocked"
        for only in (True, False):
            got = self.rows(managed={"allowManagedHooksOnly": only}, plugin=managed)["D-HOOKS-PRESENT"]
            self.assertEqual((got["status"], got["fix"]),
                             ("fail", f"keep one: take {install.PLUGIN} out of enabledPlugins in {self.managed}"))
            self.assertTrue(got["detail"].endswith(both), got["detail"])

    def test_the_fix_for_missing_managed_hooks_keeps_them_managed(self):
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_managed(None, False, self.managed, uninstall=True)
        got = self.rows()["D-HOOKS-PRESENT"]
        self.assertEqual(got["status"], "fail")
        self.assertEqual(got["fix"], doctor.REINIT)   # collect() adds --managed


class DroidHooks(unittest.TestCase):
    def test_droid_flat_configs_are_discovered_and_checked_without_reading_metadata_as_hooks(self):
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d}), \
                mock.patch("os.getcwd", return_value=d):
            path = agent_hooks.config_path("droid", d)
            agent_hooks.install("droid", d, v2=True)
            with open(path) as f:
                config = json.load(f)
            config.update(theme="dark", metadata={"source": "mine"}, revision=3)
            with open(path, "w") as f:
                json.dump(config, f)
            self.assertEqual(doctor._dev_harnesses()["droid"], path)
            rows = doctor.v2_checks({"data_dir": d}, "dev", harnesses={"droid": path})
            for rid in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT"):
                row = next(r for r in rows if r["id"] == rid)
                self.assertEqual(row["status"], "ok", row)
                self.assertIn(path, row["detail"])
            for ev in agent_hooks.DROID_V2_EVENTS:
                action = config[ev][0]["hooks"][0]
                original = action["command"]
                action["command"] = original.replace(ev, "WrongEvent")
                with open(path, "w") as f:
                    json.dump(config, f)
                row = next(r for r in doctor.v2_checks({"data_dir": d}, "dev", harnesses={"droid": path})
                           if r["id"] == "D-HOOKS-EVENT")
                self.assertEqual(row["status"], "warn", ev)
                self.assertIn(ev, row["detail"])
                self.assertEqual(row["fix"], "tracekit init --dev --v2 --agent droid")
                action["command"] = original
            config["PreToolUse"][0]["hooks"][0]["timeout"] = 60
            with open(path, "w") as f:
                json.dump(config, f)
            row = next(r for r in doctor.v2_checks({"data_dir": d}, "dev", harnesses={"droid": path})
                       if r["id"] == "D-HOOKS-TIMEOUT")
            self.assertEqual(row["status"], "warn")
            self.assertIn("60 s", row["detail"])


class OpenCodePlugin(unittest.TestCase):
    def test_a_plugin_opencode_2_cant_load_is_caught(self):
        # OpenCode 2.x loads a plugin only from its default export: one without it (as an earlier Tracekit wrote) it
        # logs as failed to load and runs every call undecided, which doctor didn't read (it skips the JS plugin)
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d, "XDG_CONFIG_HOME": os.path.join(d, ".config")}), \
                mock.patch("os.getcwd", return_value=os.path.join(d, "repo")), contextlib.redirect_stdout(io.StringIO()):
            path = agent_hooks.install("opencode", v2=True)
            os.makedirs(os.path.join(d, "repo"))

            def row(version, prod=False, folder="bin"):
                os.makedirs(os.path.join(d, folder), exist_ok=True)
                # `opencode --version` as each major prints it (npm's opencode.cmd shim on Windows)
                exe = os.path.join(d, folder, "opencode.cmd" if os.name == "nt" else "opencode")
                with open(exe, "w") as f:
                    f.write(f"@echo {version}\n" if os.name == "nt" else f"#!/bin/sh\necho '{version}'\n")
                os.chmod(exe, 0o755)
                with mock.patch.dict(os.environ, {"PATH": os.path.join(d, folder) + os.pathsep + os.environ["PATH"]}):
                    return {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "production" if prod else "dev",
                                                                 settings=os.path.join(d, "none.json"),
                                                                 harnesses={"opencode": path})}["D-OPENCODE-PLUGIN"]
            self.assertEqual(row("opencode v2.3.0")["status"], "ok")
            self.assertEqual(row("1.19.5")["status"], "ok")   # #989: its 2.x prompt and event hooks leave 1.x's as it was
            with open(path) as f:
                plugin = f.read()
            with open(path, "w") as f:   # the plugin init wrote before: no default export
                f.write(plugin[:plugin.index("\n// OpenCode 2.x loads a plugin only")] + "\n")
            got = row("opencode v2.3.0")
            self.assertEqual(got["status"], "warn", got)
            self.assertIn("OpenCode 2.3.0 can't load it", got["detail"])
            self.assertEqual(got["fix"], "tracekit init --dev --v2 --agent opencode")
            self.assertEqual(row("opencode v2.3.0", prod=True)["status"], "fail")
            got = row("1.19.5")   # works on 1.x, stops on an upgrade
            self.assertEqual(got["status"], "warn", got)
            self.assertIn("after an upgrade", got["detail"])
            # an opencode the working directory placed first on PATH isn't run: doctor can't tell the version
            self.assertIn("after an upgrade", row("opencode v2.3.0", folder=os.path.join("repo", "bin"))["detail"])


class OpenClawPlugin(unittest.TestCase):
    def test_openclaw_config_that_prevents_tracekit_loading_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, ".openclaw")
            path, config = os.path.join(state, "extensions", "tracekit", "index.js"), os.path.join(state, "openclaw.json")
            with contextlib.redirect_stdout(io.StringIO()):
                agent_hooks.install("openclaw", v2=True, path=path)

            def row(check="D-OPENCLAW-PLUGIN"):
                got = {}
                doctor._harness_hook_checks(lambda rid, ok, detail, fix, **_: got.update({rid: (ok, detail, fix)}),
                                            {"openclaw": path}, False)
                return got[check]

            self.assertFalse(row()[0])   # no config to check
            with open(config, "w", encoding="utf-8") as f:
                f.write('{"plugins": {}, /* JSON5 */}')
            ok, detail, _ = row("D-HOOKS-TIMEOUT")
            self.assertFalse(ok)
            self.assertIn("could not be determined", detail)
            self.assertNotIn("15000", detail)
            for plugins, why in (({"allow": []}, None), ({"allow": ["tracekit"]}, None),
                                 ({"enabled": False}, "plugins.enabled"),
                                 ({"allow": ["another"]}, "plugins.allow"),
                                 ({"allow": ["tracekit"], "deny": ["tracekit"]}, "plugins.deny"),
                                 ({"entries": {"tracekit": {"enabled": False}}}, "plugins.entries.tracekit.enabled")):
                with self.subTest(plugins=plugins):
                    with open(config, "w", encoding="utf-8") as f:
                        json.dump({"plugins": plugins}, f)
                    ok, detail, _ = row()
                    self.assertEqual(ok, why is None, detail)
                    self.assertIn(why or "live registry was not checked", detail)
            for hooks, expected, key in (({}, 600000, None), ({"timeoutMs": 15000}, 15000, "timeoutMs"),
                                         ({"timeoutMs": 600000, "timeouts": {"before_tool_call": 15000}},
                                          15000, "timeouts.before_tool_call")):
                with self.subTest(hooks=hooks), open(config, "w", encoding="utf-8") as f:
                    json.dump({"plugins": {"entries": {"tracekit": {"hooks": hooks}}}}, f)
                    f.flush()
                    ok, detail, fix = row("D-HOOKS-TIMEOUT")
                    self.assertEqual(ok, key is None, detail)
                    self.assertIn(f"{expected} ms", detail)
                    if key:
                        self.assertIn(f"plugins.entries.tracekit.hooks.{key}", fix)
                        self.assertIn(config, fix)


class KiroHooks(unittest.TestCase):
    def test_kiro_hooks_kiro_skips_and_a_cli_before_3_are_warned_about_on_either_path(self):
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d}), \
                mock.patch("os.getcwd", return_value=d), \
                mock.patch.object(agent_hooks, "kiro_version", return_value=(3, 3, 0)):
            path = agent_hooks.config_path("kiro", os.path.join(d, "p"))   # a project's
            with contextlib.redirect_stdout(io.StringIO()):
                agent_hooks.install("kiro", os.path.join(d, "p"), v2=True)

            def rows():
                return [r for r in doctor.v2_checks({"data_dir": d}, "dev", harnesses={"kiro": path})
                        if r["id"] in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT")]
            self.assertEqual({r["status"] for r in rows()}, {"ok"}, rows())
            with mock.patch.object(agent_hooks, "kiro_version", return_value=(2, 9, 0)):
                self.assertTrue(any(r["status"] == "warn" and "came with CLI V3" in r["detail"] for r in rows()))
            with open(path) as f:
                config = json.load(f)
            config["hooks"][0]["enabled"] = False   # PreToolUse: Kiro skips it
            with open(path, "w") as f:
                json.dump(config, f)
            warned = [r["detail"] for r in rows() if r["status"] == "warn"]
            self.assertTrue(any('PreToolUse hook(s) are "enabled": false' in w for w in warned), warned)
            self.assertTrue(any("no Tracekit v2 hook on the pre-tool event" in w for w in warned), warned)


class AntigravityHooks(unittest.TestCase):
    def test_agy_hooks_under_tracekits_hook_name_are_found_and_checked_in_seconds(self):
        # agy's hooks.json maps each hook's name to its events: Tracekit's are under AGY_HOOK, not `hooks`, and an
        # agy-only setup must not be told to install Claude Code's hooks
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d, "XDG_CONFIG_HOME": os.path.join(d, ".config")}), \
                mock.patch("os.getcwd", return_value=d), contextlib.redirect_stdout(io.StringIO()):
            path = agent_hooks.install("antigravity", v2=True)
            self.assertEqual(path, os.path.join(d, ".gemini", "config", "hooks.json"))
            harnesses = doctor._dev_harnesses()
            self.assertEqual(harnesses, {"antigravity": path})

            def rows():
                return {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev", settings=os.path.join(d, "none.json"),
                                                             harnesses=harnesses)}
            got = rows()
            self.assertEqual(got["D-HOOKS-PRESENT"]["status"], "ok", got["D-HOOKS-PRESENT"])
            self.assertIn(f"antigravity in {path}", got["D-HOOKS-PRESENT"]["detail"])
            for rid in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT"):
                self.assertEqual(got[rid]["status"], "ok", got[rid])
                self.assertIn(path, got[rid]["detail"])
            with open(path) as f:
                config = json.load(f)
            config[agent_hooks.AGY_HOOK]["PreToolUse"][0]["hooks"][0]["timeout"] = 539
            with open(path, "w") as f:
                json.dump(config, f)
            row = rows()["D-HOOKS-TIMEOUT"]
            self.assertEqual(row["status"], "warn")
            self.assertIn("539 s", row["detail"])
            self.assertEqual(row["fix"], "tracekit init --dev --v2 --agent antigravity")
            self.assertEqual(got["D-AGY-HOOKS-RUN"]["status"], "ok", got["D-AGY-HOOKS-RUN"])

    def test_openhands_project_hooks_that_replace_the_users_are_warned_about(self):
        # #563 review: the CLI's working directory ($OPENHANDS_WORK_DIR, else the current one) has a .openhands/hooks.json
        # that replaces the user's (a repo can switch Tracekit off); only a Tracekit v2 PreToolUse hook there decides calls
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d:
            repo, work = os.path.join(d, "repo"), os.path.join(d, "work")
            for p in (repo, work):
                os.makedirs(os.path.join(p, ".openhands"))
            with mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d}), mock.patch("os.getcwd", return_value=repo), \
                    contextlib.redirect_stdout(io.StringIO()):
                for k in ("OPENHANDS_WORK_DIR", "OH_PERSISTENCE_DIR"):
                    os.environ.pop(k, None)
                os.environ["OPENHANDS_PERSISTENCE_DIR"] = os.path.join(d, "elsewhere")   # the CLI's settings, not hooks
                path = agent_hooks.install("openhands", v2=True)
                self.assertEqual(path, os.path.join(d, ".openhands", "hooks.json"))

                def rows():
                    return {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev", settings=os.path.join(d, "none.json"),
                                                                 harnesses={"openhands": path})}
                got = rows()
                for rid in ("D-HOOKS-EVENT", "D-HOOKS-TIMEOUT"):
                    self.assertEqual(got[rid]["status"], "ok", got[rid])
                self.assertNotIn("D-OPENHANDS-PROJECT", got)
                project = os.path.join(repo, ".openhands", "hooks.json")
                with open(project, "w") as f:
                    json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "true"}]}]}}, f)
                got = rows()["D-OPENHANDS-PROJECT"]
                self.assertEqual(got["status"], "warn")
                self.assertIn(f"{project} replaces {path}", got["detail"])
                agent_hooks.install("openhands", project=repo, v2=True)   # Tracekit's own project hooks: fine
                self.assertEqual(rows()["D-OPENHANDS-PROJECT"]["status"], "ok")
                with open(project) as f:   # Tracekit's hooks on every event but PreToolUse: its calls go undecided
                    blob = json.load(f)
                blob["hooks"].pop("PreToolUse")
                with open(project, "w") as f:
                    json.dump(blob, f)
                self.assertEqual(rows()["D-OPENHANDS-PROJECT"]["status"], "warn")
                os.environ["OPENHANDS_WORK_DIR"] = work   # the CLI's working directory, not the current one
                self.assertNotIn("D-OPENHANDS-PROJECT", rows())
                with open(os.path.join(work, ".openhands", "hooks.json"), "w") as f:
                    json.dump({"pre_tool_use": []}, f)
                self.assertEqual(rows()["D-OPENHANDS-PROJECT"]["status"], "warn")

    def test_agy_sign_ins_and_a_disabled_hook_that_run_no_hook_are_warned_about(self):
        # agy loads its hooks and never runs them when signed in with a Gemini API key (antigravity-cli#893) or
        # Application Default Credentials (#1310), or when the named hook is disabled: a run with no record at all
        from tracekit import agent_hooks
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"HOME": d, "USERPROFILE": d, "XDG_CONFIG_HOME": os.path.join(d, ".config")}), \
                mock.patch("os.getcwd", return_value=d), contextlib.redirect_stdout(io.StringIO()):
            os.environ.pop("AGY_ADC_AUTH", None)
            path = agent_hooks.install("antigravity", v2=True)
            settings, app = (os.path.join(d, ".gemini", *p) for p in (("antigravity-cli", "settings.json"),
                                                                       ("config", "config.json")))
            workspace = agent_hooks.config_path("antigravity", d)

            def write(p, cfg):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w") as f:
                    json.dump(cfg, f)

            def row():
                rows = {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev", settings=os.path.join(d, "none.json"),
                                                             harnesses=doctor._dev_harnesses())}
                return rows["D-AGY-HOOKS-RUN"]
            with open(path) as f:
                hooks = json.load(f)
            for change, says in ((lambda: write(settings, {"modelProvider": "gemini"}), "antigravity-cli#893"),
                                 (lambda: write(app, {"userSettings": {"enableAdc": True}}), "enableAdc"),
                                 (lambda: os.environ.update(AGY_ADC_AUTH="true"), "AGY_ADC_AUTH=true"),
                                 (lambda: write(path, {agent_hooks.AGY_HOOK: {**hooks[agent_hooks.AGY_HOOK],
                                                                              "enabled": False}}), '"enabled": false'),
                                 # a workspace's hooks.json can turn off Tracekit's hook of the same name
                                 (lambda: write(workspace, {agent_hooks.AGY_HOOK: {"enabled": False}}),
                                  f'"enabled": false in {workspace}')):
                with self.subTest(says=says):
                    change()
                    got = row()
                    self.assertEqual(got["status"], "warn", got)
                    self.assertIn(says, got["detail"])
                    self.assertIn("Google account", got["fix"])
                    self.assertEqual(f"from {workspace}" in got["fix"], workspace in says)
                    for f in (settings, app, workspace):
                        if os.path.exists(f):
                            os.unlink(f)
                    os.environ.pop("AGY_ADC_AUTH", None)
                    write(path, hooks)
            self.assertEqual(row()["status"], "ok")


class DevFresh(unittest.TestCase):
    def test_a_dev_signer_that_never_started_gets_dev_advice(self):
        """On a fresh home doctor said "run doctor as root" for the missing keys and "add a witness in signer.yaml" at
        assurance "local", none of which fits a dev signer: it has no keys until `tracekit up` and takes no witnesses.
        QA of 1.6.0: its keys check warned `cannot inspect …/keys: No such file or directory` while the checks beside
        it said what they check was not made yet."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        got = {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev")}
        self.assertEqual({k: got["D-KEYS-MODE"][k] for k in ("status", "detail", "fix")},
                         {"status": "info", "fix": "", "detail": f"{os.path.join(d, 'keys')}: not made yet, checked "
                          "after the dev signer's first start (an agent's first call, or tracekit up)"})
        os.mkdir(os.path.join(d, "store"))   # it ran, and its keys are gone since: a fault, not "not made yet"
        keys = next(r for r in doctor.v2_checks({"data_dir": d}, "dev") if r["id"] == "D-KEYS-MODE")
        self.assertEqual({k: keys[k] for k in ("status", "fix")},
                         {"status": "warn", "fix": "start the dev signer: tracekit up"})
        # the reason is the OS's own words (Windows: "The system cannot find the path specified")
        self.assertTrue(keys["detail"].startswith(f"cannot inspect {os.path.join(d, 'keys')}: "), keys["detail"])
        self.assertIn("assurance stays dev", got["D-WITNESS-CONFIGURED"]["detail"])
        self.assertIn("the dev signer uses the public witness, which isn't deployed yet: nothing to do until a release "
                      "names it; to anchor now", got["D-WITNESS-CONFIGURED"]["fix"])
        open(os.path.join(d, "no-witness"), "w").close()
        self.assertEqual(doctor.v2_checks({"data_dir": d}, "dev")[[r["id"] for r in got.values()].index(
            "D-WITNESS-CONFIGURED")]["fix"], "--no-witness turned the dev signer's witness off: tracekit init --dev --v2 "
                                             "--public-witness turns it back on")

    def test_keys_it_cannot_read_name_the_doctor_command_root_can_run(self):
        """System-mode init puts no `tracekit` command on root's PATH, so the fix `sudo tracekit doctor` found none."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        got = {r["id"]: r for r in doctor.v2_checks({"data_dir": d})}
        self.assertIn("sudo /opt/tracekit/bin/python -I -m tracekit doctor", got["D-KEYS-MODE"]["fix"])

    def test_without_witnesses_assurance_is_local_only_with_an_anchor(self):
        """A production signer with no witness said assurance stays local; the verifier says dev without an anchor."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for cfg, level in (({}, "dev"), ({"anchors": {"rekor": {"url": "https://rekor.example"}}}, "local")):
            got = {r["id"]: r for r in doctor.v2_checks({"data_dir": d, **cfg})}
            self.assertIn(f"assurance stays {level}", got["D-WITNESS-CONFIGURED"]["detail"])


class WitnessFresh(unittest.TestCase):
    def test_a_witness_a_moment_behind_is_not_stale_and_one_record_is_one(self):
        """After every start doctor warned "1 records behind": the signer had not sent the witness its new note yet."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "store"))
        note = os.path.join(d, "store", "checkpoint.note")
        with open(note, "w", encoding="utf-8") as f:
            f.write(f"example.org/log\n1\n{base64.b64encode(bytes(32)).decode()}\n\n— example.org/log AAAAAAAA\n")
        w = {"url": "https://w.example", "vkey": checkpoint.vkey("w.example/w1", checkpoint.COSIGNATURE, b"\1" * 32),
             "class": "public"}

        def fresh(age):
            os.utime(note, (time.time() - age,) * 2)
            return next(r for r in doctor.v2_checks({"data_dir": d, "witnesses": [w]}, "dev")
                        if r["id"] == "D-WITNESS-FRESH")
        row = fresh(5)
        self.assertEqual((row["status"], row["detail"]), ("ok", "w.example/w1 is 1 record behind, as for a moment after "
                                                                "each checkpoint (a problem only after 300 s)"))
        row = fresh(600)
        self.assertEqual((row["status"], row["detail"]), ("warn", "w.example/w1 is 1 record behind"))


def dev_key_fingerprint():
    """The SHA-256 of the dev log key init made, which the signer will use."""
    with open(os.path.join(autospawn.data_dir(), "keys", "log.key"), "rb") as f:
        return hashlib.sha256(crypto.public_from_secret(f.read())).hexdigest()


class NoHooksChosen(unittest.TestCase):
    def test_after_init_no_hooks_doctor_says_what_is_still_recorded_and_exits_0(self):
        """After `tracekit init --dev --v2 --no-hooks` doctor warned that Claude Code's hooks were missing, gave
        installing them as the fix, and exited 2 on that and the dev warnings alone. Init records the choice; a later
        init with hooks undoes it."""
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(home)   # no project settings or other agents' hooks from the checkout

        def run(*argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(list(argv))
            return code, out.getvalue()
        with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home, "XDG_DATA_HOME": os.path.join(home, "data"),
                                          "LOCALAPPDATA": os.path.join(home, "data")}), \
                mock.patch.object(client, "system_config", return_value=None):
            self.assertEqual(run("init", "--dev", "--v2", "--no-hooks"), (0, (
                f"v2 hooks: not installed\n{install.DEV_MODE_LINE}\n"
                f"log key SHA-256 fingerprint: {dev_key_fingerprint()}\n{public_witness.NOT_CONFIGURED}\n")))
            code, out = run("doctor", "--json")
            rows = {r["id"]: r for r in json.loads(out)}
            self.assertEqual((code, rows["D-HOOKS-PRESENT"]), (0, {
                "id": "D-HOOKS-PRESENT", "status": "ok", "fix": "",
                "detail": "no Claude Code hooks, as init --no-hooks chose: runs that SDK clients send "
                          "(tracekit.instrument()) are still recorded; to record Claude Code's calls too, run "
                          "tracekit init --dev --v2"}))
            self.assertIn("warn", {r["status"] for r in rows.values()})   # the dev signer's own warnings
            self.assertEqual(run("init", "--dev", "--v2", "--no-thinking-summaries")[0], 0)
            rows = {r["id"]: r for r in json.loads(run("doctor", "--json")[1])}
            self.assertEqual(rows["D-HOOKS-PRESENT"]["status"], "ok")
            self.assertTrue(rows["D-HOOKS-PRESENT"]["detail"].startswith("v2 hooks in "), rows["D-HOOKS-PRESENT"])
            self.assertEqual(run("uninstall")[0], 0)   # hooks removed, no choice recorded: missing, and how to add them
            rows = {r["id"]: r for r in json.loads(run("doctor", "--json")[1])}
            self.assertEqual((rows["D-HOOKS-PRESENT"]["status"], rows["D-HOOKS-PRESENT"]["fix"]),
                             ("warn", "tracekit init --dev --v2"))

    def test_no_hooks_after_a_hooked_init_takes_the_hooks_out(self):
        """`init --dev --v2 --no-hooks` after an init with hooks said "v2 hooks: not installed" while they stayed in
        settings.json and ran, and client.json recorded both the hooks file and no_hooks. System mode's takes them
        out; dev mode's now does too."""
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(home)
        settings = os.path.join(home, ".claude", "settings.json")
        with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home, "XDG_DATA_HOME": os.path.join(home, "data"),
                                          "LOCALAPPDATA": os.path.join(home, "data")}), \
                mock.patch.object(client, "system_config", return_value=None), \
                contextlib.redirect_stderr(io.StringIO()):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["init", "--dev", "--v2"]), 0)
            self.assertTrue(install._v2_hooks_in(settings))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["init", "--dev", "--v2", "--no-hooks", "--no-witness"]), 0)
            self.assertEqual(out.getvalue(), f"Tracekit v2 hooks removed from {settings}, and the file with them: init "
                                             f"made it, and nothing else is in it\nv2 hooks: not installed\n"
                                             f"{install.DEV_MODE_LINE}\nlog key SHA-256 fingerprint: "
                                             f"{dev_key_fingerprint()}\n{public_witness.LOST}\n")
            marker = os.path.join(autospawn.data_dir(), "no-witness")
            self.assertTrue(os.path.isfile(marker))
            # every later init keeps the opt-out and says so, whatever else it sets up; only --public-witness undoes it
            for argv in (["--no-hooks"], ["--agent", "codex", "--no-hooks"], ["--agent", "codex", "--project", "--no-hooks"]):
                with self.subTest(argv), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(cli.main(["init", "--dev", "--v2", *argv]), 0)
                    self.assertTrue(os.path.isfile(marker))
                    self.assertTrue(out.getvalue().endswith(f"{public_witness.LOST}\n"), out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["init", "--dev", "--v2", "--no-hooks", "--public-witness"]), 0)
            self.assertFalse(os.path.exists(marker))
            self.assertTrue(out.getvalue().endswith(f"{public_witness.NOT_CONFIGURED}\n"), out.getvalue())
            self.assertFalse(install._v2_hooks_in(settings))
            self.assertEqual(client.client_config(), {"no_hooks": True})

    def test_system_mode_reads_the_choice_from_client_json(self):
        """System mode said "no hooks recorded in client.json", fix: reinstall, after `init --v2 --no-hooks`."""
        sc = {"signer": "/run/s.sock", "hooks": {"user": "nobody-e16", "settings": None, "agent": "claude",
                                                 "no_hooks": True}}
        with mock.patch.object(doctor.client, "system_config", return_value=sc), \
                mock.patch.object(doctor, "v2_checks", return_value=[]) as v2:
            doctor.collect()
        self.assertIs(v2.call_args.kwargs["no_hooks"], True)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for chosen, want in ((True, ("ok", "no Claude Code hooks, as init --no-hooks chose: runs that SDK clients send "
                                           "(tracekit.instrument()) are still recorded; to record Claude Code's calls too, "
                                           "run " + doctor.REINIT)),
                             (False, ("warn", "no hooks recorded in client.json"))):
            got = next(r for r in doctor.v2_checks({"data_dir": d}, no_hooks=chosen) if r["id"] == "D-HOOKS-PRESENT")
            self.assertEqual((got["status"], got["detail"]), want)

    def test_the_reinit_fix_keeps_inits_agent_and_no_hooks(self):
        """Doctor's re-init fix had no --no-hooks, while plugin/README.md runs system init with it: a plugin user who
        followed the fix got init's hooks beside the plugin's (D-HOOKS-PRESENT then warned), and an SDK agent's
        host got Claude Code hooks it had declined (#464). Not over init --managed's hooks: --no-hooks there removed
        them, leaving the plugin's, which the agent's user can turn off. Nor did it name init's agent, so another
        coding agent's host was set up again for Claude Code. And on an init --managed host only D-HOOKS-MANAGED's fix
        had --managed: following any other moved the hooks from the root-owned managed file into the agent's own
        settings, which the agent can edit (with the plugin on, each call was decided twice), and one without
        --managed-only turned off the allowManagedHooksOnly an init with it had turned on."""
        row = doctor.result("D-TAILER-CONFIG", "warn", "detail", doctor.REINIT)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        managed = os.path.join(d, "managed-settings.json")
        own_plugin = ("/home/a/.claude/settings.json", install.PLUGIN)
        managed_plugin = (managed, install.PLUGIN)
        for hooks, enabled, only, want in (
                ({"no_hooks": True}, None, None, " --no-hooks"),
                ({}, managed_plugin, None, " --no-hooks"),
                ({}, own_plugin, None, ""),   # #864: the agent's own settings never add --no-hooks in system mode
                ({"agent": "codex"}, managed_plugin, None, " --agent codex"), ({}, None, None, ""),
                ({"agent": "codex", "settings": "/home/a/.codex/hooks.json"}, managed_plugin, None, " --agent codex"),
                ({"agent": "codex", "no_hooks": True}, None, None, " --agent codex --no-hooks"),
                ({"settings": managed}, managed_plugin, False, " --managed"),
                ({"settings": managed}, None, False, " --managed"),
                ({"settings": managed}, managed_plugin, True, " --managed --managed-only"),
                ({"settings": managed}, None, True, " --managed --managed-only"),
                ({"settings": managed}, None, "admin", " --managed")):   # the admin's own setting: init leaves it
            # an older init's client.json for the managed hosts: --managed[-only] from the managed file (ReinitFlags
            # has the record's)
            record = {} if only is not None else {"init_flags": []}
            sc = {"signer": "/run/s.sock", "hooks": {"user": "a", **record, **hooks}}
            with self.subTest(hooks=hooks, plugin=enabled, managed_only=only), \
                    mock.patch.dict(install.MANAGED_SETTINGS, linux=managed, darwin=managed), \
                    mock.patch.object(doctor.client, "system_config", return_value=sc), \
                    mock.patch.object(doctor, "_user", return_value=types.SimpleNamespace(pw_dir="/home/a")), \
                    mock.patch.object(doctor, "trusted_file", return_value=None), \
                    mock.patch.object(install, "plugin_enabled", return_value=enabled), \
                    mock.patch.object(doctor, "v2_checks", return_value=[row]):
                if only is not None:   # init --managed [--managed-only] writes the file, over an admin's setting
                    with open(managed, "w") as f:
                        json.dump({"allowManagedHooksOnly": True} if only == "admin" else {}, f)
                    with contextlib.redirect_stdout(io.StringIO()):
                        install.install_managed(None, only is True, managed, install.OPT_PYTHON,
                                                module=install.V2_HOOK, signer="/run/s.sock")
                elif os.path.exists(managed):
                    os.unlink(managed)
                self.assertEqual(doctor.collect()[-1]["fix"], doctor.REINIT + want + (
                    ReinitFlags.old if only is not None else ""))


class SystemPluginTrust(unittest.TestCase):
    """#864: in system mode, only root-trusted managed settings count for the Claude Code plugin. Nothing in the
    agent's own or project settings may add --no-hooks to doctor's sudo re-init fix or fail D-HOOKS-PRESENT with
    "decided twice", and the two checks never disagree."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.root = os.path.join(self.d, "root")
        self.home = os.path.join(self.d, "home", "agent")
        self.project = os.path.join(self.d, "proj")
        for p in (self.root, os.path.join(self.home, ".claude"), os.path.join(self.project, ".claude"),
                  os.path.join(self.root, "data")):
            os.makedirs(p, exist_ok=True)
        self.managed = os.path.join(self.root, "managed-settings.json")
        self.own = os.path.join(self.home, ".claude", "settings.json")
        self.proj_settings = os.path.join(self.project, ".claude", "settings.json")
        self.signer_yaml = os.path.join(self.root, "signer.yaml")
        with open(self.signer_yaml, "w") as f:
            f.write(f"data_dir: {json.dumps(os.path.join(self.root, 'data'))}\n")
        self.agent = types.SimpleNamespace(pw_name="agent", pw_uid=64101, pw_gid=64101, pw_dir=self.home)
        for p in (mock.patch.dict(install.MANAGED_SETTINGS, linux=self.managed, darwin=self.managed),
                  mock.patch.object(install, "_privileges", return_value=[])):
            p.start()
            self.addCleanup(p.stop)

    def _collect(self, has_init_hooks=True, own_extra=None, managed_extra=None, proj_extra=None, settings_path=None,
                 managed_trusted=True):
        target = settings_path or self.own
        for p in (self.own, self.proj_settings):
            if os.path.exists(p):
                os.unlink(p)
        if has_init_hooks:
            with contextlib.redirect_stdout(io.StringIO()):
                install.install_hooks(target, python=install.OPT_PYTHON, module=install.V2_HOOK, signer="/run/s.sock")
        for path, extra in ((self.own, own_extra), (self.proj_settings, proj_extra)):
            if extra is not None or os.path.exists(path):
                s = {}
                if os.path.exists(path):
                    with open(path) as f:
                        s = json.load(f)
                with open(path, "w") as f:
                    json.dump({**s, **(extra or {})}, f)
        if managed_extra is not None:
            with open(self.managed, "w") as f:
                json.dump(managed_extra, f)
        elif os.path.exists(self.managed):
            os.unlink(self.managed)

        def trusted(path):
            p = os.path.abspath(path)
            if p == os.path.abspath(self.managed) and not managed_trusted:
                return f"{path} is group- or world-writable"
            root = os.path.abspath(self.root)
            return None if p == root or p.startswith(root + os.sep) else f"{path} is not owned by root"

        sc = {"signer": "/run/s.sock", "hooks": {"user": "agent", "settings": target, "agent": "claude",
                                                 "init_flags": []}}
        with mock.patch.object(doctor.client, "system_config", return_value=sc), \
                mock.patch.object(doctor, "_user", return_value=self.agent), \
                mock.patch.object(doctor, "trusted_file", side_effect=trusted), \
                mock.patch("os.getcwd", return_value=self.d):
            return {r["id"]: r for r in doctor.collect(self.signer_yaml)}

    def test_plugin_enabled_only_in_agents_settings_not_installed_has_no_no_hooks(self):
        """#864 item 2: the plugin enabled only in the agent's own settings, not installed, gives a fix without
        --no-hooks, keeps init's hooks, and says why in D-HOOKS-PRESENT's detail."""
        rows = self._collect(has_init_hooks=True, own_extra={"enabledPlugins": {install.PLUGIN: True}})
        reinit_fixes = [r["fix"] for r in rows.values() if doctor.REINIT in r["fix"]]
        self.assertTrue(reinit_fixes)
        for fix in reinit_fixes:
            self.assertNotIn("--no-hooks", fix)
        hp = rows["D-HOOKS-PRESENT"]
        self.assertEqual(hp["status"], "ok")
        self.assertEqual(hp["detail"], f"v2 hooks in {self.own}; init's hooks kept: the Tracekit plugin is enabled in "
                                       f"{self.own}, not managed settings")

        # Even if the agent also deletes init's hooks from its own settings, D-HOOKS-PRESENT fails and its re-init fix
        # restores init's hooks rather than dropping them with --no-hooks.
        rows = self._collect(has_init_hooks=False, own_extra={"enabledPlugins": {install.PLUGIN: True}})
        hp = rows["D-HOOKS-PRESENT"]
        self.assertEqual(hp["status"], "fail")
        self.assertIn(f"the Tracekit plugin is enabled in {self.own}, not managed settings", hp["detail"])
        self.assertEqual(hp["fix"], doctor.REINIT)
        self.assertNotIn("--no-hooks", hp["fix"])

    def test_managed_plugin_counts_and_empty_user_list_ignores_callers_home(self):
        """A root-trusted managed settings file enabling the plugin counts in system mode (including `doctor --config`
        with no agent user, where `plugin_enabled([])` must not fall back to the caller's own ~/.claude/settings.json)."""
        rows = self._collect(has_init_hooks=True, managed_extra={"enabledPlugins": {install.PLUGIN: True}})
        self.assertIn("--no-hooks", rows["D-UNIT-HARDENING"]["fix"])
        hp = rows["D-HOOKS-PRESENT"]
        self.assertEqual(hp["status"], "fail")
        self.assertIn("every call is decided twice", hp["detail"])
        self.assertEqual(hp["fix"], f"keep one: take {install.PLUGIN} out of enabledPlugins in {self.managed}, or "
                                    f"{doctor.REINIT} --no-hooks")

        caller_home = os.path.join(self.d, "caller")
        os.makedirs(os.path.join(caller_home, ".claude"), exist_ok=True)
        with open(os.path.join(caller_home, ".claude", "settings.json"), "w") as f:
            json.dump({"enabledPlugins": {install.PLUGIN: True}}, f)
        if os.path.exists(self.managed):
            os.unlink(self.managed)
        with mock.patch.dict(os.environ, {"HOME": caller_home, "USERPROFILE": caller_home}), \
                mock.patch.object(doctor.client, "system_config", return_value=None), \
                mock.patch.object(doctor, "trusted_file", return_value=None), \
                mock.patch("os.getcwd", return_value=self.d):
            self.assertIsNone(install.plugin_enabled([]))
            rows = {r["id"]: r for r in doctor.collect(self.signer_yaml)}
            self.assertEqual(rows["D-HOOKS-PRESENT"]["status"], "warn")
            self.assertNotIn("--no-hooks", rows["D-HOOKS-PRESENT"]["fix"])
            with open(self.managed, "w") as f:
                json.dump({"enabledPlugins": {install.PLUGIN: True}}, f)
            rows = {r["id"]: r for r in doctor.collect(self.signer_yaml)}
            self.assertEqual(rows["D-HOOKS-PRESENT"]["status"], "ok")
            self.assertIn("--no-hooks", rows["D-UNIT-HARDENING"]["fix"])

    def test_no_hooks_and_decided_twice_never_disagree(self):
        """#864 item 3: collect()'s --no-hooks and D-HOOKS-PRESENT's "decided twice" FAIL use the exact same rule."""
        for name, kw, want_active in (
                ("own-settings", {"own_extra": {"enabledPlugins": {install.PLUGIN: True}}}, False),
                ("project-settings", {"proj_extra": {"enabledPlugins": {install.PLUGIN: True}},
                                      "settings_path": self.proj_settings}, False),
                ("own-blocked-by-managed-only", {"own_extra": {"enabledPlugins": {install.PLUGIN: True}},
                                                 "managed_extra": {"allowManagedHooksOnly": True}}, False),
                ("own-disabled-all-hooks", {"own_extra": {"enabledPlugins": {install.PLUGIN: True},
                                                          "disableAllHooks": True}}, False),
                ("managed-untrusted", {"managed_extra": {"enabledPlugins": {install.PLUGIN: True}},
                                       "managed_trusted": False}, False),
                ("managed-disabled-all-hooks", {"managed_extra": {"enabledPlugins": {install.PLUGIN: True},
                                                                  "disableAllHooks": True}}, False),
                ("managed-enabled", {"managed_extra": {"enabledPlugins": {install.PLUGIN: True}}}, True),
                ("managed-enabled-managed-only", {"managed_extra": {"enabledPlugins": {install.PLUGIN: True},
                                                                    "allowManagedHooksOnly": True}}, True),
                ("managed-ignores-own-disable-all", {"own_extra": {"disableAllHooks": True},
                                                     "managed_extra": {"enabledPlugins": {install.PLUGIN: True}}},
                 True)):
            with self.subTest(case=name):
                rows = self._collect(has_init_hooks=True, **kw)
                has_no_hooks = "--no-hooks" in rows["D-UNIT-HARDENING"]["fix"]
                hp = rows["D-HOOKS-PRESENT"]
                decided_twice = hp["status"] == "fail" and "every call is decided twice" in hp["detail"]
                self.assertEqual(has_no_hooks, want_active, rows["D-UNIT-HARDENING"]["fix"])
                self.assertEqual(decided_twice, want_active, hp)


class FirstDay(unittest.TestCase):
    """A new user's healthy dev setup got three warnings: no hooks where there is no Claude Code, no witness (the dev
    signer's default, the public witness, isn't named until a release does), and the dev profile's own process
    boundary. Only the last is a warning now, and a healthy run ends saying so."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def rows(self, **kw):
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev", **kw)}

    def test_policy_engine_warns_when_using_regex_fallback(self):
        from tracekit.signer import service

        cases = (
            ("re2@1.0", True, "ok", "", ""),
            (
                "regex@2.0",
                True,
                "warn",
                f"{doctor.sys.executable} -m pip install google-re2, then restart the signer "
                "(tracekit down in dev)",
                " (regex fallback: large inputs can exhaust the 1 s budget "
                "and the call will be denied)",
            ),
            (
                "regex@2.0",
                False,
                "info",
                "",
                " (no google-re2 wheel is expected for this Python or platform)",
            ),
        )

        for engine_name, wheel_expected, expected_status, expected_fix, detail_suffix in cases:
            with self.subTest(engine=engine_name, wheel_expected=wheel_expected), \
                    mock.patch.object(
                        service, "load_policy",
                        return_value=types.SimpleNamespace(engine=engine_name, policy={}, rules=[])
                    ), \
                    mock.patch.object(
                        doctor, "_google_re2_wheel_expected", return_value=wheel_expected
                    ):
                row = self.rows()["D-POLICY-ENGINE"]
                self.assertEqual(row["status"], expected_status)
                self.assertIn(engine_name, row["detail"])
                self.assertTrue(row["detail"].endswith(detail_suffix))
                self.assertEqual(row["fix"], expected_fix)

    def test_no_claude_code_and_no_witness_are_info_in_dev(self):
        nowhere = os.path.join(self.d, "no-claude", "settings.json")
        with mock.patch.object(doctor.shutil, "which", return_value=None), \
                mock.patch.object(install, "user_settings", return_value=nowhere):
            got = self.rows(settings=nowhere)
        self.assertEqual((got["D-HOOKS-PRESENT"]["status"], got["D-HOOKS-PRESENT"]["fix"]),
                         ("info", "once Claude Code is installed: tracekit init --dev --v2"))
        self.assertTrue(got["D-HOOKS-PRESENT"]["detail"].startswith("no Claude Code here (no claude on PATH, no "))
        self.assertEqual(got["D-WITNESS-CONFIGURED"]["status"], "info")
        with mock.patch.object(doctor.shutil, "which", return_value="/usr/local/bin/claude"):   # Claude Code, no hooks
            self.assertEqual(self.rows(settings=nowhere)["D-HOOKS-PRESENT"]["status"], "warn")
        prod = {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d})}
        self.assertEqual(prod["D-WITNESS-CONFIGURED"]["status"], "fail")   # production: unchanged

    def test_what_the_first_start_makes_is_info_until_then(self):
        """Review of #628: right after `init --dev --v2` (its log key only, no store) doctor warned "start the signer
        once" three times, so it never ended with `dev setup OK` as the Claude Code quickstart says. Before the dev
        signer's first start they are info and say when they're checked; once it has a store, warnings again."""
        os.makedirs(os.path.join(self.d, "keys"), 0o700)
        with open(os.path.join(self.d, "keys", "log.key"), "wb") as f:   # as init makes it
            f.write(b"k" * 32)
        first = ("D-CONTENT-VAULT", "D-KEYS-DISTINCT", "D-KEY-HYGIENE")
        from tracekit.signer import service
        cfg = {"data_dir": self.d, "content": service.dev_content()["content"]}   # the dev signer's vault: on

        def rows():
            return {r["id"]: r for r in doctor.v2_checks(cfg, "dev", settings=os.path.join(self.d, "none"))}
        got = rows()
        self.assertEqual([got[i]["status"] for i in first], ["info"] * 3)
        for i in first:
            self.assertTrue(got[i]["detail"].endswith("checked after the dev signer's first start (an agent's first "
                                                      "call, or tracekit up)"), got[i])
        os.makedirs(os.path.join(self.d, "store"))   # it started once
        got = rows()
        self.assertEqual([got[i]["status"] for i in first], ["warn"] * 3)

    def test_a_dev_setup_with_no_hooks_says_what_is_not_recorded_and_how_to_fix_it(self):
        boundary = doctor.result("D-PROCESS-BOUNDARY", doctor.WARN, install.DEV_MODE_POINTER, "system mode")
        for hooks in (doctor.result("D-HOOKS-PRESENT", doctor.INFO, "no coding-agent hooks: tracekit init hasn't been "
                                    "run here", "to record Claude Code too: tracekit init --dev --v2"),
                      doctor.result("D-HOOKS-PRESENT", doctor.OK, "no Claude Code hooks, as init --no-hooks chose")):
            head = doctor.verdict([boundary, hooks, doctor.result("D-KEYS-MODE", doctor.OK, "8 keys")])
            self.assertNotIn("every call is decided and recorded", head)
            self.assertIn("a coding agent's calls (Claude Code, Codex, ...) are neither decided nor recorded", head)
            self.assertTrue(head.endswith("tracekit init --dev --v2"), head)

    def test_a_healthy_dev_run_is_one_verdict_line_and_verbose_lists_every_check(self):
        ok = [doctor.result("D-PROCESS-BOUNDARY", doctor.WARN, install.DEV_MODE_POINTER, "system mode"),
              doctor.result("D-WITNESS-CONFIGURED", doctor.INFO, "no witnesses", "a signer.yaml"),
              doctor.result("D-KEYS-MODE", doctor.OK, "8 keys")]

        def run(rows, *argv):
            out = io.StringIO()
            with mock.patch.object(doctor, "collect", return_value=rows), contextlib.redirect_stdout(out):
                self.assertEqual(doctor.main(*argv), 0)
            return out.getvalue().splitlines()
        lines = run(ok)
        self.assertEqual(lines, ["dev setup OK: every call is decided and recorded, but the agent runs as you and "
                                 "could switch Tracekit off; system mode or Tracekit Box close that "
                                 "(D-PROCESS-BOUNDARY)", "(3 more checks not listed: tracekit doctor --verbose)"])
        every = run(ok, None, False, False, None, None, None, True)
        self.assertEqual(every[0], lines[0])
        self.assertIn("info  no witnesses  (D-WITNESS-CONFIGURED)", every)
        self.assertIn("ok    8 keys  (D-KEYS-MODE)", every)
        other = run(ok + [doctor.result("D-HOOKS-EVENT", doctor.WARN, "unwrapped", "re-run init")])
        self.assertEqual(other[0], "OK with 2 warnings of 4 checks")   # another warning: no dev verdict, each listed
        self.assertTrue(any(x.startswith("WARN  unwrapped") for x in other) and any("(D-PROCESS-BOUNDARY)" in x for x in other))
        self.assertIsInstance(json.loads("\n".join(run(ok, None, True))), list)   # --json: the rows alone


class Reinit(unittest.TestCase):
    def test_the_reinit_fix_runs_on_this_platform(self):
        """On macOS init refuses system mode without --experimental-macos, which the fix left out."""
        self.assertEqual(doctor.REINIT.endswith(" --experimental-macos"), sys.platform == "darwin")

    def test_the_reinit_fix_runs_init_where_it_works_on_every_python(self):
        """The fix named /opt's venv on 3.11+, given when /opt/tracekit was missing or writable by others (D-CODE-TRUST)
        and on a dev host with no /opt (D-PROCESS-BOUNDARY), and the version from doctor's own Python; with Tracekit
        only in /opt's venv the system Python's `-I` form found no module. Init from a root-owned clone works on every
        Python and with or without /opt, as the plugin and CI run it."""
        self.assertIn("from a root-owned clone of the release (https://github.com/Cygnux-Labs/Tracekit/wiki/"
                      f"Deploy#laptop-system-mode), sudo {shlex.quote(doctor._PY)} -m tracekit init --v2 --user "
                      "<agent-user>", doctor.REINIT)
        self.assertNotIn("/opt/tracekit", doctor.REINIT)
        self.assertNotIn(" -I ", doctor.REINIT)   # -I leaves the clone out of the import path

    def test_the_reinit_fix_names_the_wiki_and_a_python_init_accepts(self):
        """A new user saw docs/deploy.md, a path in a checkout they don't have, and /usr/bin/python3, which a container
        may not have: the fix names the wiki, and doctor's own Python when only root can change it (init refuses any
        other), else the system one."""
        def reinit(python, trusted):
            with mock.patch.object(sys, "executable", python), \
                    mock.patch("tracekit.harness_helper.trusted_file", return_value=None if trusted else "not root's"):
                return importlib.reload(doctor)._PY
        self.addCleanup(importlib.reload, doctor)
        self.assertEqual(reinit("/usr/local/bin/python3", True), "/usr/local/bin/python3")
        self.assertEqual(reinit("/home/me/.venv/bin/python", False), "/usr/bin/python3")
        self.assertEqual(reinit(install.OPT_PYTHON, True), "/usr/bin/python3")   # 3.9, 3.10: init fails there
        self.assertNotIn("docs/deploy.md", doctor.REINIT)


class ReinitFlags(unittest.TestCase):
    """A re-init fix gave init's agent, --no-hooks and --managed again, and none of its other flags: one followed on a
    host set up with --policy and --harness rewrote signer.yaml with init's own policy and no harness binding, and
    doctor didn't say. Init records them in root-owned client.json (tests/test_system_v2.py:
    test_init_records_the_flags_doctor_gives_again)."""
    fix = "re-run init to reinstall the venv: " + doctor.REINIT
    # --project DIR, not a bare --project: run from the release's clone, that puts the hooks in the clone
    cant = ("; add each flag this host's init was run with that this lacks (--approver, --policy, --harness, --egress, "
            "--project DIR, --managed-only, ...): {}, so doctor can't tell them, and init without them goes back to its "
            "defaults")
    old = cant.format(f"{client.SYSTEM_CONFIG} doesn't record them")
    off = ("; init turned on allowManagedHooksOnly and it is off now; drop --managed-only only if you turned it off on "
           "purpose")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.managed = os.path.join(self.d, "managed-settings.json")
        p = mock.patch.dict(install.MANAGED_SETTINGS, linux=self.managed, darwin=self.managed)
        p.start()
        self.addCleanup(p.stop)

    def collect(self, hooks, row=None, sc=True):
        sc = {"signer": "/run/s.sock", "hooks": {"user": "a", **hooks}} if sc else None
        with mock.patch.object(doctor.client, "system_config", return_value=sc), \
                mock.patch.object(doctor, "_user", return_value=None), \
                mock.patch.object(doctor, "v2_checks", return_value=[
                    row or doctor.result("D-CODE-TRUST", "fail", "detail", self.fix)]):
            return doctor.collect(None if sc else os.path.join(self.d, "signer.yaml"))[-1]

    def test_the_fix_gives_inits_recorded_flags_again_shell_quoted(self):
        flags = ["--approver", "admin", "--policy", "/srv/policies/$(id) policy.yaml", "--harness",
                 "claude=/usr/local/bin/claude", "--egress"]
        fix = self.collect({"init_flags": flags})["fix"]
        self.assertEqual(fix, self.fix + " --approver admin --policy '/srv/policies/$(id) policy.yaml' --harness "
                         "claude=/usr/local/bin/claude --egress")
        self.assertEqual(shlex.split(fix.split(" --user <agent-user>")[1])[-len(flags):], flags)
        self.assertEqual(self.collect({"agent": "codex", "no_hooks": True, "init_flags": ["--no-service"]})["fix"],
                         self.fix + " --agent codex --no-hooks --no-service")

    def test_without_a_record_the_fix_says_doctor_cant_tell_inits_flags(self):
        """An older init's client.json records none of them: the fix says so, rather than give a re-init that drops
        them unseen. And doctor --config on a host with no client.json says there is none, not that it records none."""
        self.assertEqual(self.collect({})["fix"], self.fix + self.old)
        self.assertEqual(self.collect({"agent": "codex"})["fix"], self.fix + " --agent codex" + self.old)
        for bad in ("--policy /p", ["--policy", 1], None):   # not a list of strings: no record
            with self.subTest(init_flags=bad):
                self.assertEqual(self.collect({"init_flags": bad})["fix"], self.fix + self.old)
        self.assertEqual(self.collect({}, sc=False)["fix"],
                         self.fix + self.cant.format(f"there's no {client.SYSTEM_CONFIG} here to record them"))

    def test_a_project_init_is_given_its_directory_and_runs_from_the_clone(self):
        """The fix told the person to run `sudo python3 -m tracekit init --project` in the project: the agent's own
        directory, where `-m` imports a planted tracekit/ before the release's, as root. Init takes --project DIR, so
        the fix runs from the root-owned clone, as every re-init does, and names the directory."""
        got = self.collect({"init_flags": ["--approver", "admin", "--project", "/srv/my repo"]})["fix"]
        self.assertEqual(got, self.fix + " --approver admin --project '/srv/my repo'")
        self.assertTrue(got.startswith("re-run init to reinstall the venv: from a root-owned clone of the release "), got)

    def test_the_re_init_that_adds_hooks_after_no_hooks_keeps_the_rest(self):
        """D-HOOKS-PRESENT after init --no-hooks names, in its detail, the re-init that adds the hooks."""
        row = doctor.result("D-HOOKS-PRESENT", "ok", "to record Claude Code's calls too, run " + doctor.REINIT)
        got = self.collect({"no_hooks": True, "init_flags": ["--approver", "admin", "--policy", "/srv/p.yaml"]}, row)
        self.assertEqual((got["detail"], got["fix"]), ("to record Claude Code's calls too, run " + doctor.REINIT
                                                       + " --approver admin --policy /srv/p.yaml", ""))

    def test_managed_only_stays_and_says_so_when_the_setting_is_off_now(self):
        """--managed-only came only from init's marker in the managed settings: an MDM policy that replaced the file
        took it away, and the fix re-inited without it, leaving every user's own hooks running. Init records it; when
        allowManagedHooksOnly is off now the fix keeps it, the safe default, and says when to drop it."""
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_managed(None, True, self.managed, install.OPT_PYTHON, module=install.V2_HOOK,
                                    signer="/run/s.sock")
        hooks = {"settings": self.managed, "init_flags": ["--managed", "--managed-only", "--approver", "admin"]}
        self.assertEqual(self.collect(hooks)["fix"], self.fix + " --managed --managed-only --approver admin")
        with open(self.managed) as f:
            s = json.load(f)
        for name, replaced in (("an admin turns it off; the marker stays", dict(s, allowManagedHooksOnly=False)),
                               ("MDM replaces the file", {"env": {"CORP": "1"}})):
            with self.subTest(name):
                with open(self.managed, "w") as f:
                    json.dump(replaced, f)
                self.assertEqual(self.collect(hooks)["fix"], self.fix + " --managed --managed-only --approver admin"
                                 + self.off)
        with open(self.managed, "w") as f:   # an older init's client.json: init's marker is all there is
            json.dump(dict(s, allowManagedHooksOnly=False), f)
        self.assertEqual(self.collect({"settings": self.managed})["fix"], self.fix + " --managed --managed-only"
                         + self.off + self.old)

    def test_a_fixs_own_managed_only_is_not_given_twice(self):
        """D-HOOKS-PRESENT's fix names --managed-only itself; init's record has it too."""
        row = doctor.result("D-HOOKS-PRESENT", "fail", "detail", "keep one: /plugin disable tracekit@tracekit in the "
                            f"agent's Claude Code, or {doctor.REINIT} --managed-only, which stops every user's own "
                            "Claude Code hooks and plugins on this machine")
        hooks = {"settings": self.managed, "init_flags": ["--managed", "--managed-only", "--approver", "admin"]}
        self.assertEqual(self.collect(hooks, row)["fix"], "keep one: /plugin disable tracekit@tracekit in the agent's "
                         f"Claude Code, or {doctor.REINIT} --managed --managed-only --approver admin, which stops every "
                         "user's own Claude Code hooks and plugins on this machine" + self.off)

    def test_the_harness_helpers_fix_is_the_re_init_with_inits_harness(self):
        """D-HARNESS-HELPER added a --harness [NAME=]PATH placeholder to the re-init, beside the --harness init
        recorded."""
        rows = {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d, "harness_binding": {"helper": "/run/h"}},
                                                      "production", unit=os.path.join(self.d, "tracekit-signer.service"))}
        self.assertEqual((rows["D-HARNESS-HELPER"]["status"], rows["D-HARNESS-HELPER"]["fix"]), ("fail", doctor.REINIT))
        got = self.collect({"init_flags": ["--harness", "claude=/usr/local/bin/claude"]}, rows["D-HARNESS-HELPER"])
        self.assertEqual(got["fix"], doctor.REINIT + " --harness claude=/usr/local/bin/claude")

    def test_an_unreadable_client_json_keeps_managed_hooks_managed(self):
        """D-SYSTEM-CONFIG gave a plain re-init when client.json couldn't be read: on an init --managed host it moved
        the hooks out of the root-owned managed settings into the agent's own."""
        unreadable = self.cant.format(f"{client.SYSTEM_CONFIG} records them, and it can't be read")

        def fix():
            with mock.patch.object(doctor.client, "system_config", side_effect=client.SystemConfigError("not root's")):
                rows = doctor.collect()
            self.assertEqual([r["id"] for r in rows], ["D-SYSTEM-CONFIG"])
            return rows[0]["fix"]
        self.assertEqual(fix(), doctor.REINIT + unreadable)
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_managed(None, True, self.managed, install.OPT_PYTHON, module=install.V2_HOOK,
                                    signer="/run/s.sock")
        self.assertEqual(fix(), doctor.REINIT + " --managed --managed-only" + unreadable)


class K8s(unittest.TestCase):
    def test_clean_deployment_passes_every_check(self):
        results = e16.run_k8s_case(None)
        self.assertEqual([r for r in results if r["status"] != "ok"], [])
        self.assertEqual({r["id"] for r in results}, {want for _, want, _ in e16.K8S_CASES})

    def test_every_misconfiguration_is_flagged(self):
        self.assertGreaterEqual(len(e16.K8S_CASES), 10)
        for name, want, mutate in e16.K8S_CASES:
            with self.subTest(name):
                got = {r["id"]: r["status"] for r in e16.run_k8s_case(mutate)}
                self.assertIn(got.get(want), ("warn", "fail"), name)

    def test_a_token_with_cloud_identity_fails_without_it_warns(self):
        token = e16._set(e16._pod, automountServiceAccountToken=True)
        gke = e16._sa_note("iam.gke.io/gcp-service-account", "s@p.iam.gserviceaccount.com")
        for mutate, want in ((token, "warn"), (lambda d: (token(d), gke(d)), "fail")):
            got = {r["id"]: r["status"] for r in e16.run_k8s_case(mutate)}
            self.assertEqual(got["D-K8S-SA-TOKEN"], want)

    def test_central_signer_with_cloud_identity_and_a_sidecar_passes(self):
        def central(docs):
            e16._sa_note("eks.amazonaws.com/role-arn", "arn:aws:iam::111122223333:role/tracekit-kms")(docs)
            e16._pod(docs)["containers"] = [{"name": "istio-proxy", "image": "istio/proxyv2:1.22",
                                             "securityContext": dict(e16.HARDENED, runAsUser=1337)}]
        self.assertEqual([r for r in e16.run_k8s_case(central) if r["status"] != "ok"], [])

    def test_block_yaml_lists_cronjobs_and_json_files(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "a.yaml"), "w") as f:
            f.write("# rendered\n---\napiVersion: v1\nkind: List\nitems:\n  - kind: Pod\n    metadata:\n      name: p\n"
                    "    spec:\n      hostNetwork: true\n      containers:\n        - name: s\n"
                    "          args: [signer, serve]\n---\n")
        with open(os.path.join(d, "b.json"), "w") as f:
            json.dump({"kind": "CronJob", "metadata": {"name": "c"}, "spec": {"jobTemplate": {"spec": {"template": {
                "spec": {"hostPID": True, "containers": [{"name": "a", "env": [{"name": "TRACEKIT_SIGNER"}]}]}}}}}}, f)
        docs, bad = doctor.load_manifests(d)
        self.assertEqual(bad, [])
        got = {r["id"]: r for r in doctor.k8s_checks(docs)}
        self.assertEqual(got["D-K8S-HOST-ACCESS"]["detail"], "Pod/p: hostNetwork; CronJob/c: hostPID")

    def test_in_pod_reads_its_pod_and_service_account(self):
        docs = e16.k8s_clean()
        pod = {"kind": "Pod", "metadata": {"name": "agent-1", "namespace": "acme"}, "spec": e16._pod(docs)}
        sa = dict(docs[0], metadata=dict(docs[0]["metadata"], annotations={"eks.amazonaws.com/role-arn": "arn"}))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for n, text in (("namespace", "acme"), ("token", "t0k"), ("ca.crt", "")):
            with open(os.path.join(d, n), "w") as f:
                f.write(text)
        urls = []

        def urlopen(req, **kw):
            urls.append((req.full_url, req.headers["Authorization"]))
            return io.BytesIO(json.dumps(pod if "/pods/" in req.full_url else sa).encode())
        with mock.patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "10.0.0.1", "HOSTNAME": "agent-1"}), \
                mock.patch.object(doctor, "SA_DIR", d), mock.patch("ssl.create_default_context"), \
                mock.patch("urllib.request.urlopen", urlopen):
            got = {r["id"]: r["status"] for r in doctor.in_pod()}
        self.assertEqual(urls, [("https://10.0.0.1:443/api/v1/namespaces/acme/pods/agent-1", "Bearer t0k"),
                                ("https://10.0.0.1:443/api/v1/namespaces/acme/serviceaccounts/agent", "Bearer t0k")])
        self.assertEqual(got["D-K8S-WORKLOAD-IDENTITY"], "fail")

    def test_outside_a_pod_it_warns(self):
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual([(r["id"], r["status"]) for r in doctor.in_pod()], [("D-K8S-WORKLOADS", "warn")])


class Postgres(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin, cls.cluster = e16.pg_admin()
        if not cls.admin:
            raise unittest.SkipTest(cls.cluster)

    @classmethod
    def tearDownClass(cls):
        e16.pg_stop(cls.cluster)

    def test_signer_with_postgres_grants_passes(self):
        self.assertEqual([r["status"] for r in e16.run_pg_case(self.admin, None)], ["ok", "ok"])

    def test_extra_grants_are_flagged(self):
        for name, want, sql in e16.PG_CASES:
            with self.subTest(name):
                got = {r["id"]: r["status"] for r in e16.run_pg_case(self.admin, sql)}
                self.assertEqual(got[want], "fail", name)


class Kms(unittest.TestCase):
    def setUp(self):
        from test_signer_kms import FakeKms
        self.kms = FakeKms()
        self.issuer = None   # the error code Sign with DryRun raises on the issuer key

        def sign(**req):
            if req.get("DryRun"):
                e = Exception(self.issuer)
                e.response = {"Error": {"Code": self.issuer}}
                raise e
            return FakeKms.sign(self.kms, **req)
        self.kms.sign = sign
        boto3 = types.SimpleNamespace(client=lambda name, region_name: self.kms)
        patcher = mock.patch.dict("sys.modules", boto3=boto3)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, issuer_key=None):
        return {r["id"]: r for r in doctor.kms_checks({"key_id": "alias/log", "region": "eu-west-1"}, issuer_key)}

    def test_log_key_spec_and_usage(self):
        self.assertEqual(self.check()["D-KMS-LOG-KEY"]["status"], "ok")
        self.kms.spec = "ECC_NIST_P256"
        self.assertEqual(self.check()["D-KMS-LOG-KEY"]["status"], "fail")

    def test_issuer_key_must_not_be_signable(self):
        for code, want in (("DryRunOperationException", "fail"), ("AccessDeniedException", "ok"),
                           ("NotFoundException", "warn")):
            self.issuer = code
            with self.subTest(code):
                self.assertEqual(self.check("alias/issuer-ca")["D-KMS-ISSUER-SIGN"]["status"], want)
        self.assertNotIn("D-KMS-ISSUER-SIGN", self.check())

    def test_skipped_with_the_reason_without_boto3_or_credentials(self):
        with mock.patch.dict("sys.modules", boto3=None):
            self.assertEqual(self.check()["D-KMS-LOG-KEY"]["detail"], "not checked: no boto3")
        self.kms.get_public_key = mock.Mock(side_effect=type("NoCredentialsError", (Exception,), {})("no creds"))
        self.assertEqual(self.check()["D-KMS-LOG-KEY"]["status"], "warn")

    @unittest.skipIf(os.name == "nt", "the E16 layout is a POSIX system mode install")
    def test_signer_yaml_with_kms_and_postgres_runs_both(self):
        for retain in (True, False):   # the vault's grants are checked only with the vault on
            with self.subTest(retain=retain):
                def mutate(L):
                    L.signer_yaml(log_key={"aws_kms": {"key_id": "alias/log", "region": "eu-west-1"}},
                                  storage={"postgres": {"dsn_file": "pg.dsn"}}, content={"retain": retain})
                with mock.patch.object(doctor, "pg_checks",
                                       return_value=[doctor.result("D-PG-SIGNER-ROLE", "ok", "")]) as pg:
                    got = {r["id"] for r in e16.run_case(mutate)}
                self.assertTrue({"D-KMS-LOG-KEY", "D-PG-SIGNER-ROLE"} <= got)
                self.assertTrue(pg.call_args.args[0]["dsn_file"].endswith("pg.dsn"))
                self.assertIs(pg.call_args.args[1], retain)


class Probe(unittest.TestCase):
    agent = types.SimpleNamespace(pw_name="agent", pw_uid=64101, pw_gid=64101)

    @unittest.skipIf(os.name == "nt", "POSIX uids")
    def test_not_probed_unless_root_or_the_agent(self):
        with mock.patch.object(doctor.os, "geteuid", return_value=1000):
            self.assertIsNone(doctor.agent_access(self.agent, [["/", "read"]]))

    @unittest.skipIf(os.name == "nt", "POSIX uids")
    def test_root_probes_in_a_child_dropped_to_the_agent(self):
        with mock.patch.object(doctor.os, "geteuid", return_value=0), \
                mock.patch.object(doctor.files, "as_user", return_value=[["/k", "read"]]) as as_user:
            self.assertEqual(doctor.agent_access(self.agent, [["/k", "read"]]), [["/k", "read"]])
        as_user.assert_called_once_with(self.agent, doctor._access, [["/k", "read"]])

    def test_access_reports_only_what_succeeds(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        missing = os.path.join(d, "missing")
        self.assertEqual(doctor._access([[d, "read"], [missing, "write"]]), [[d, "read"]])


@unittest.skipIf(os.name == "nt", "mount table parsing is POSIX-only")
class FileSystem(unittest.TestCase):
    def test_longest_mount_wins(self):
        with mock.patch.object(doctor, "_mounts", return_value=[("/", "ext4"), ("/srv", "nfs4"), ("/srv/a", "xfs")]):
            self.assertEqual(doctor.fs_type("/srv/data"), "nfs4")
            self.assertEqual(doctor.fs_type("/srv/a/b"), "xfs")
            self.assertEqual(doctor.fs_type("/srvx"), "ext4")


class Report(unittest.TestCase):
    def run_report(self, statuses, as_json=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = doctor.report([doctor.result(f"D-{i}", s, "detail", "fix it") for i, s in enumerate(statuses)],
                                 as_json)
        return code, out.getvalue()

    def test_the_verdict_comes_first_then_only_the_warnings_and_failures(self):
        code, out = self.run_report(["ok", "info", "warn", "ok", "fail"])
        self.assertEqual((code, out.splitlines()[0]), (1, "FAIL: 1 of 5 checks failed, 1 warned"))
        self.assertEqual([x.split()[0] for x in out.splitlines() if x[:1] not in " ("][1:], ["WARN", "FAIL"])
        self.assertTrue(out.rstrip().endswith("(3 more checks not listed: tracekit doctor --verbose)"), out)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            doctor.report([doctor.result("D-0", "ok", "fine", ""), doctor.result("D-1", "warn", "hm", "")], verbose=True)
        self.assertEqual(out.getvalue().splitlines(), ["OK with 1 warning of 2 checks", "ok    fine  (D-0)", "WARN  hm  (D-1)"])

    def test_exit_codes(self):
        """Warnings alone exited 2, so a dev setup, which warns that it is one, always looked broken."""
        self.assertEqual(self.run_report(["ok", "ok"])[0], 0)
        self.assertEqual(self.run_report(["ok", "warn"])[0], 0)
        self.assertEqual(self.run_report(["warn", "fail"])[0], 1)

    def test_json_lists_id_status_detail_fix(self):
        code, out = self.run_report(["ok", "fail"], as_json=True)
        self.assertEqual(json.loads(out), [{"id": "D-0", "status": "ok", "detail": "detail", "fix": ""},
                                           {"id": "D-1", "status": "fail", "detail": "detail", "fix": "fix it"}])

    def test_cli_passes_config_and_json(self):
        with mock.patch.object(doctor, "main", return_value=2) as main:
            self.assertEqual(cli.main(["doctor", "--json", "--config", "/etc/x.yaml"]), 2)
            cli.main(["doctor", "--k8s", "--manifests", "/m", "--issuer-key", "alias/ca"])
            cli.main(["doctor", "--reviewer", "/r/reviewer.yaml", "--verbose"])
        self.assertEqual(main.call_args_list, [mock.call("/etc/x.yaml", True, False, None, None, None, False),
                                               mock.call(None, False, True, "/m", "alias/ca", None, False),
                                               mock.call(None, False, False, None, None, "/r/reviewer.yaml", True)])


class Detect(unittest.TestCase):
    def collect(self, sc, config=None):
        with mock.patch.object(doctor.client, "system_config", return_value=sc), \
                mock.patch.object(install, "v1_results", return_value=[doctor.result("D-V1-X", "ok", "v1")]), \
                mock.patch.object(doctor, "_signer_answers", return_value=[]), \
                mock.patch.object(doctor, "v2_checks", return_value=[doctor.result("D-V2", "ok", "v2")]) as v2:
            return [r["id"] for r in doctor.collect(config)], v2

    def test_collect_adds_the_signer_answers_row_in_system_mode(self):
        """The wiring: collect() runs _signer_answers with the socket client.json names."""
        row = doctor.result("D-SIGNER-ANSWERS", "fail", "no answer", "look")
        with mock.patch.object(doctor.client, "system_config", return_value={
                "signer": "/run/tracekit-signer/signer.sock", "hooks": {"user": "nobody-e16"}}), \
                mock.patch.object(install, "v1_results", return_value=[]), \
                mock.patch.object(doctor, "v2_checks", return_value=[]), \
                mock.patch.object(doctor, "_signer_answers", return_value=[row]) as asked:
            self.assertEqual([r["id"] for r in doctor.collect()], ["D-SIGNER-ANSWERS"])
        asked.assert_called_once_with("/run/tracekit-signer/signer.sock")

    def test_the_signer_check_closes_its_client_and_reads_a_refusal_as_one(self):
        from tracekit.signer.rpc_schema import RPCError
        with mock.patch("tracekit.sdk.client.Client") as c:
            doctor._signer_answers("/s")
        c.return_value.close.assert_called_once_with()
        with mock.patch("tracekit.sdk.client.Client") as c:
            c.return_value.status.side_effect = RPCError("forbidden", "not yours")
            (row,) = doctor._signer_answers("/s")
        self.assertIn("refused this identity's status call", row["detail"])
        self.assertNotIn("does not answer", row["detail"])
        with mock.patch.object(doctor.sys, "platform", "darwin"), mock.patch("tracekit.sdk.client.Client") as c:
            c.return_value.status.side_effect = OSError("gone")
            (row,) = doctor._signer_answers("/s")
        self.assertIn("sudo launchctl print", row["fix"])
        self.assertIn("sudo tail", row["fix"])

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "the stall is a Unix socket nobody answers; Windows has none")
    def test_the_signer_check_gives_up_on_a_stall(self):
        d = tempfile.mkdtemp(dir="/tmp" if os.path.isdir("/tmp") else None)
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "s.sock")
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(path)
        srv.listen(4)   # accepts into its backlog and never answers
        self.addCleanup(srv.close)
        (row,) = doctor._signer_answers(path, wait=0.5)
        self.assertEqual(row["status"], "fail")
        self.assertIn("did not answer within 0.5 s", row["detail"])

    def test_a_signer_that_does_not_answer_fails_with_where_to_look(self):
        """System mode had no check that the signer runs: a crashed one (the re-init crash) left doctor green."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        (row,) = doctor._signer_answers(os.path.join(d, "signer.sock"))
        self.assertEqual((row["id"], row["status"]), ("D-SIGNER-ANSWERS", "fail"))
        self.assertIn("does not answer", row["detail"])
        self.assertRegex(row["fix"], r"systemctl status|launchctl print")
        self.assertEqual(doctor._signer_answers(None), [])
        with mock.patch("tracekit.sdk.client.Client") as c:
            self.assertEqual(doctor._signer_answers("/s")[0]["status"], "ok")
        c.return_value.status.assert_called_once_with({})

    def test_v1_system_mode(self):
        self.assertEqual(self.collect({"socket": "/var/lib/tracekit/tracekitd.sock"})[0], ["D-V1-X"])

    def test_v2_system_mode(self):
        ids, v2 = self.collect({"signer": "/run/tracekit-signer/signer.sock", "hooks": {"user": "nobody-e16"}})
        self.assertEqual(ids, ["D-V2"])
        self.assertEqual(v2.call_args.args[0], install.V2_CONFIG)
        self.assertEqual(v2.call_args.kwargs["signer"], "/run/tracekit-signer/signer.sock")

    def test_both_system_modes(self):
        self.assertEqual(self.collect({"socket": "/s", "signer": "/t"})[0], ["D-V1-X", "D-V2"])

    def test_the_sandbox_settings_read_are_the_ones_claude_code_ranks(self):
        """With CLAUDE_CONFIG_DIR set, an old ~/.claude/settings.json read after it made a sandbox that falls back to
        running unsandboxed look fail-closed: only the user settings file Claude Code reads counts."""
        project = os.path.join(os.getcwd(), ".claude")
        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": "/work/claude"}):
            self.assertEqual(self.collect(None)[1].call_args.kwargs["sandbox_settings"],
                             [os.path.join("/work/claude", "settings.json"), os.path.join(project, "settings.json"),
                              os.path.join(project, "settings.local.json"), doctor._managed()])
        v2 = self.collect({"signer": "/t", "hooks": {"user": "nobody-e16", "settings": "/home/a/.claude/settings.json"}})[1]
        self.assertEqual(v2.call_args.kwargs["sandbox_settings"], ["/home/a/.claude/settings.json", doctor._managed()])
        # hooks in a project file (init --project): the agent's own user settings are read first
        with mock.patch.object(doctor, "_user", return_value=types.SimpleNamespace(pw_dir="/home/a")), \
                mock.patch.object(install, "plugin_enabled", return_value=None):
            v2 = self.collect({"signer": "/t", "hooks": {"user": "a", "settings": "/srv/app/.claude/settings.json"}})[1]
        self.assertEqual(v2.call_args.kwargs["sandbox_settings"],
                         [os.path.join("/home/a", ".claude", "settings.json"), "/srv/app/.claude/settings.json",
                          doctor._managed()])

    def test_the_gemini_settings_read_are_the_ones_gemini_ranks(self):
        d = {"darwin": "/Library/Application Support/GeminiCli", "win32": r"C:\ProgramData\gemini-cli"}.get(
            sys.platform, "/etc/gemini-cli")
        defaults, system = os.path.join(d, "system-defaults.json"), os.path.join(d, "settings.json")
        self.assertEqual(self.collect(None)[1].call_args.kwargs["gemini_settings"],
                         [defaults, os.path.join(os.path.expanduser("~"), ".gemini", "settings.json"),
                          os.path.join(os.getcwd(), ".gemini", "settings.json"), system])
        with mock.patch.object(doctor, "_user", return_value=types.SimpleNamespace(pw_dir="/home/a")), \
                mock.patch.object(install, "plugin_enabled", return_value=None):
            v2 = self.collect({"signer": "/t", "hooks": {"user": "a", "agent": "gemini",
                                                         "settings": "/srv/app/.gemini/settings.json"}})[1]
        self.assertEqual(v2.call_args.kwargs["gemini_settings"],
                         [defaults, os.path.join("/home/a", ".gemini", "settings.json"), "/srv/app/.gemini/settings.json",
                          system])

    def test_gemini_system_settings_on_windows_and_where_its_variables_move_them(self):
        """Windows looked in /etc/gemini-cli; Gemini CLI reads C:\\ProgramData\\gemini-cli there, and the system
        files from GEMINI_CLI_SYSTEM_SETTINGS_PATH and GEMINI_CLI_SYSTEM_DEFAULTS_PATH on any platform."""
        d = r"C:\ProgramData\gemini-cli"
        with mock.patch.object(doctor.sys, "platform", "win32"), mock.patch.dict(os.environ, clear=True):
            self.assertEqual(doctor._gemini(None, None),
                             [os.path.join(d, "system-defaults.json"), os.path.join(d, "settings.json")])
        with mock.patch.dict(os.environ, {"GEMINI_CLI_SYSTEM_SETTINGS_PATH": "/opt/g/settings.json"}, clear=True):
            self.assertEqual(doctor._gemini(None, None),
                             [os.path.join("/opt/g", "system-defaults.json"), "/opt/g/settings.json"])
        with mock.patch.dict(os.environ, {"GEMINI_CLI_SYSTEM_SETTINGS_PATH": "/opt/g/settings.json",
                                          "GEMINI_CLI_SYSTEM_DEFAULTS_PATH": "/opt/d.json"}, clear=True):
            self.assertEqual(doctor._gemini(None, None), ["/opt/d.json", "/opt/g/settings.json"])

    def test_config_flag(self):
        ids, v2 = self.collect(None, "/etc/other.yaml")
        self.assertEqual((ids, v2.call_args.args[0]), (["D-V2"], "/etc/other.yaml"))

    def test_dev_signer(self):
        ids, v2 = self.collect(None)
        self.assertEqual(v2.call_args.args[1], "dev")
        # the dev signer keeps content (1.2.2): doctor checks the vault it runs, not one that is off
        self.assertTrue(v2.call_args.args[0]["content"]["retain"])
        with mock.patch.dict(os.environ, {"TRACEKIT_DEV_CONTENT": "0"}):
            self.assertIsNone(self.collect(None)[1].call_args.args[0]["content"])

    def test_dev_doctor_creates_no_data_dir(self):
        """#515: doctor made the dev signer's data dir, which the plugin's hook reads as "Tracekit is set up"."""
        from tracekit.sdk import autospawn
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        data = os.path.join(d, "data")
        with mock.patch.object(autospawn, "data_dir", return_value=data):
            self.assertEqual(self.collect(None)[1].call_args.args[0]["data_dir"], data)
        self.assertFalse(os.path.exists(data))

    def test_dev_signer_finds_the_hooks_in_any_settings_file_init_writes(self):
        """Dev doctor read only $CLAUDE_CONFIG_DIR's (or ~/.claude's) settings: hooks in the other one, or in the
        project's, were reported missing."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        home, config, project = (os.path.join(d, n) for n in ("home", "config", "project"))
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        for settings, env in ((os.path.join(home, ".claude", "settings.json"), {"CLAUDE_CONFIG_DIR": config}),
                              (os.path.join(project, ".claude", "settings.json"), {})):
            os.makedirs(project, exist_ok=True)
            os.chdir(project)
            with contextlib.redirect_stdout(io.StringIO()):
                install.install_hooks(settings, module=install.V2_HOOK)
            with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home, **env}), \
                    mock.patch.object(install.client, "client_config", return_value={}):
                _, v2 = self.collect(None)
            self.assertEqual(os.path.realpath(v2.call_args.kwargs["settings"]), os.path.realpath(settings))
            install.install_hooks(settings, uninstall=True)

    def test_untrusted_system_config_fails(self):
        with mock.patch.object(doctor.client, "system_config", side_effect=client.SystemConfigError("not root-owned")):
            self.assertEqual([(r["id"], r["status"]) for r in doctor.collect()], [("D-SYSTEM-CONFIG", "fail")])


class ClaudeSandbox(unittest.TestCase):
    """D-CLAUDE-SANDBOX: a sandbox that falls back to running commands unsandboxed, or whose allowlist a custom proxy
    port switched off, looked the same as a sandbox that holds."""
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def check(self, *layers):
        paths = []
        for i, layer in enumerate(layers):
            paths.append(os.path.join(self.d, f"{i}.json"))
            with open(paths[-1], "w") as f:
                json.dump(layer, f)
        paths.append(os.path.join(self.d, "missing.json"))
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev",
                                                     sandbox_settings=paths)}.get("D-CLAUDE-SANDBOX")

    def test_shown_only_when_the_sandbox_is_on(self):
        self.assertIsNone(self.check({}, {"sandbox": {"enabled": False}}, ["not settings"], {"sandbox": "on"}))
        self.assertEqual(doctor._sandbox([["client.json's settings, not a path"]]), {"network": {}})
        self.assertIsNone(self.check({"sandbox": {"enabled": True, "failIfUnavailable": True}},
                                     {"sandbox": {"enabled": False}}))

    def test_a_fallback_or_a_custom_proxy_warns(self):
        got = self.check({"sandbox": {"enabled": True}})
        self.assertEqual(got["status"], "warn")
        self.assertIn("runs commands unsandboxed", got["detail"])
        self.assertIn('"failIfUnavailable": true', got["fix"])
        got = self.check({"sandbox": {"enabled": True, "failIfUnavailable": True, "network": {"httpProxyPort": 8080}}})
        self.assertEqual(got["status"], "warn")
        self.assertIn("httpProxyPort set: Claude Code's network allowlist stops applying", got["detail"])
        self.assertNotIn("failIfUnavailable", got["fix"])

    def test_a_sandbox_that_fails_closed_is_ok_and_says_who_holds_retries(self):
        got = self.check({"sandbox": {"enabled": True, "failIfUnavailable": True}})
        self.assertEqual((got["status"], got["fix"]), ("ok", ""))
        self.assertIn("TK-A003 holds each one", got["detail"])
        got = self.check({"sandbox": {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False}})
        self.assertIn("retries off", got["detail"])

    def test_a_later_file_wins_each_key_and_network_keys_merge(self):
        got = self.check({"sandbox": {"enabled": True, "network": {"socksProxyPort": 1080}}},
                         {"sandbox": {"failIfUnavailable": True, "network": {"allowedDomains": ["example.org"]}}})
        self.assertEqual(got["status"], "warn")
        self.assertEqual(got["detail"].split(":")[0], "socksProxyPort set")


class GeminiSandbox(unittest.TestCase):
    """D-GEMINI-SANDBOX: Gemini's whole-CLI sandbox runs its hooks in the box too (a container without them, Seatbelt
    with no place for their state), so a sandboxed Gemini looked traced when nothing was recorded."""
    HOOKS = {"hooks": {"BeforeTool": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "/v/python -I -m tracekit.integrations.harness_hooks gemini BeforeTool"}]}]}}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def check(self, *layers):
        paths = []
        for i, layer in enumerate(layers):
            paths.append(os.path.join(self.d, f"{i}.json"))
            with open(paths[-1], "w") as f:
                json.dump(layer, f)
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev",
                                                     gemini_settings=paths)}.get("D-GEMINI-SANDBOX")

    def test_shown_only_with_tracekits_hooks_and_a_sandbox_on(self):
        self.assertIsNone(self.check({"tools": {"sandbox": "docker"}}))
        for off in ({}, {"tools": {"sandbox": "false"}, "security": {"toolSandboxing": "true"}},
                    {"tools": {"sandbox": {"enabled": False, "command": "docker"}}}, {"tools": {"sandbox": 0}}):
            self.assertIsNone(self.check(self.HOOKS, off), off)

    def test_the_whole_cli_sandbox_warns(self):
        for box in (True, "1", "docker", "sandbox-exec", {"enabled": True}):
            got = self.check(self.HOOKS, {"tools": {"sandbox": box}, "security": {"toolSandboxing": True}})
            self.assertEqual(got["status"], "warn", box)
        self.assertIn("nothing is recorded", got["detail"])
        self.assertIn('"toolSandboxing": true', got["fix"])

    def test_the_tool_sandbox_is_ok_and_says_who_holds_expansions(self):
        got = self.check(self.HOOKS, {"security": {"toolSandboxing": True}})
        self.assertEqual((got["status"], got["fix"]), ("ok", ""))
        self.assertIn("TK-A004 holds", got["detail"])

    def test_a_later_file_wins_each_key(self):
        got = self.check({"tools": {"sandbox": "docker"}, "security": {"toolSandboxing": True}}, self.HOOKS,
                         {"tools": {"sandbox": False}})
        self.assertEqual(got["status"], "ok")


class CodexSandbox(unittest.TestCase):
    """#949: D-CODEX-SANDBOX. Codex's hook sends a shell call's command alone, so whether a person answers Codex's
    requests to run outside its sandbox, and whether every call runs a hook at all, rests on settings nothing checked."""

    def check(self, toml=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        if toml is not None:
            with open(os.path.join(d, "config.toml"), "w") as f:
                f.write(toml)
        rows = {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev",
                                                     harnesses={"codex": os.path.join(d, "hooks.json")})}
        return rows["D-CODEX-SANDBOX"]

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_exec_permission_approvals_on_warns_and_names_the_key(self):
        got = self.check("[features]\nexec_permission_approvals = true\n")
        self.assertEqual(got["status"], "warn")
        self.assertIn("features.exec_permission_approvals is true", got["detail"])
        self.assertIn("turn features.exec_permission_approvals off", got["fix"])
        self.assertEqual(self.check("[features]\nexec_permission_approvals = false\n")["status"], "ok")

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_a_config_too_deep_to_parse_is_unreadable_not_a_crash(self):
        got = self.check("a = " + TOO_DEEP_JSON)
        self.assertEqual(got["status"], "info")
        self.assertIn("can't check Codex's approval settings", got["detail"])

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_a_model_reviewer_warns_and_a_person_is_ok(self):
        for reviewer in ("auto_review", "guardian_subagent"):
            got = self.check(f'approval_policy = "on-request"\napprovals_reviewer = "{reviewer}"\n')
            self.assertEqual(got["status"], "warn", reviewer)
            self.assertIn("a model, not a person", got["detail"])
            self.assertIn('set approvals_reviewer = "user"', got["fix"])
        got = self.check('approval_policy = "on-request"\napprovals_reviewer = "user"\n')
        self.assertEqual((got["status"], got["fix"]), ("ok", ""))
        self.assertIn("asks a person", got["detail"])
        self.assertEqual(self.check("")["status"], "ok")   # Codex's defaults
        self.assertEqual(self.check()["status"], "ok")   # no config.toml
        self.assertIn('approval_policy = "never"', self.check('approval_policy = "never"\n')["detail"])

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_every_policy_that_asks_warns_with_a_model_reviewer_and_never_does_not(self):
        for policy in ("on-failure", "untrusted"):   # an alias of on-request, and approval for every unruled command
            got = self.check(f'approval_policy = "{policy}"\napprovals_reviewer = "auto_review"\n')
            self.assertEqual(got["status"], "warn", policy)
            self.assertIn(f'with approval_policy "{policy}"', got["detail"])
            self.assertEqual(self.check(f'approval_policy = "{policy}"\napprovals_reviewer = "user"\n')["status"], "ok")
        got = self.check('approval_policy = "never"\napprovals_reviewer = "auto_review"\n')
        self.assertEqual((got["status"], got["fix"]), ("ok", ""))   # Codex asks nobody, so no model answers

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_the_selected_profile_wins_each_key(self):
        got = self.check('profile = "fast"\n[profiles.fast]\napprovals_reviewer = "auto_review"\n'
                         "[profiles.fast.features]\nexec_permission_approvals = true\n")
        self.assertEqual(got["status"], "warn")
        self.assertIn('[profiles.fast] approvals_reviewer = "auto_review"', got["detail"])
        self.assertIn("[profiles.fast] features.exec_permission_approvals", got["detail"])
        got = self.check('profile = "safe"\napprovals_reviewer = "auto_review"\n'
                         '[profiles.safe]\napprovals_reviewer = "user"\n')
        self.assertEqual(got["status"], "ok")
        unselected = self.check('[profiles.fast]\napprovals_reviewer = "auto_review"\n')
        self.assertEqual(unselected["status"], "ok")

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_a_value_it_doesnt_know_gives_no_warn(self):
        got = self.check("[approval_policy.granular]\nsandbox_approval = true\n")
        self.assertEqual(got["status"], "ok")
        self.assertIn("doesn't know", got["detail"])

    def test_without_tomllib_or_with_bad_toml_it_says_it_couldnt_check(self):
        with no_tomllib():
            got = self.check('approvals_reviewer = "auto_review"\n')
        self.assertEqual(got["status"], "info")
        self.assertIn("Python 3.11 or newer reads Codex's config.toml", got["detail"])
        if sys.version_info >= (3, 11):
            self.assertEqual(self.check("not = [toml")["status"], "info")


class FolderTrust(unittest.TestCase):
    """#973: Gemini CLI and Qwen Code (a fork) load no project settings when folder trust is on and the folder isn't
    trusted (trustedFolders.json): D-GEMINI-SANDBOX read a project's tools.sandbox that Gemini ignores, and nothing
    said that a Qwen Code project's hooks, or every hook under disableAllHooks, don't run."""
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home, self.repo = os.path.join(self.d, "home"), os.path.join(self.d, "repo")
        env = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home,
                                           "GEMINI_CLI_SYSTEM_SETTINGS_PATH": os.path.join(self.d, "gs.json"),
                                           "QWEN_CODE_SYSTEM_SETTINGS_PATH": os.path.join(self.d, "qs.json")})
        env.start()
        self.addCleanup(env.stop)
        for k in ("QWEN_HOME", "GEMINI_CLI_TRUSTED_FOLDERS_PATH", "QWEN_CODE_TRUSTED_FOLDERS_PATH"):
            os.environ.pop(k, None)

    def write(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def sandbox(self, trust=None, user=None):
        """D-GEMINI-SANDBOX with Tracekit's hooks in the user's settings and tools.sandbox in the project's."""
        if trust is not None:
            self.write(os.path.join(self.home, ".gemini", "trustedFolders.json"), trust)
        settings = [self.write(os.path.join(self.home, ".gemini", "settings.json"), {**GeminiSandbox.HOOKS, **(user or {})}),
                    self.write(os.path.join(self.repo, ".gemini", "settings.json"), {"tools": {"sandbox": "docker"}})]
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev", gemini_settings=settings,
                                                     gemini_project=settings[1])}.get("D-GEMINI-SANDBOX")

    def test_an_untrusted_projects_sandbox_is_left_out(self):
        project = os.path.join(self.repo, ".gemini", "settings.json")
        off = {"security": {"folderTrust": {"enabled": False}}}
        # Gemini CLI's folder trust is on by default, and a folder no rule names is untrusted; its environment decides
        # first, folder trust off or not; the longest rule path wins
        for trust, user, env in ((None, None, {}), ({self.repo: "DO_NOT_TRUST"}, None, {}),
                                 ({self.d: "TRUST_FOLDER", self.repo: "DO_NOT_TRUST"}, None, {}),
                                 ({os.path.join(self.d, "other"): "TRUST_FOLDER"}, None, {}),
                                 ({self.repo: "TRUST_FOLDER"}, off, {"GEMINI_CLI_TRUST_WORKSPACE": "false"}),
                                 ({self.repo: "TRUST_FOLDER"}, off, {"GEMINI_RESTRICTED_MODE": "true"})):
            with mock.patch.dict(os.environ, env):
                got = self.sandbox(trust, user)
            # only the left-out project turns the sandbox on: said so, as info
            self.assertEqual(got["status"], "info", (trust, env))
            # worded from what made it untrusted: an environment variable, which no trust rule overrides, or the file
            why, cure = ((f"{''.join(f'{k}={v}' for k, v in env.items())} in the environment makes Gemini skip the "
                          "project's settings", f"unset {''.join(env)}") if env else
                         ("folder trust is on and ", "trust the folder (/permissions)"))
            self.assertTrue(got["detail"].startswith(f"{project} turns Gemini's sandbox on, but Gemini doesn't load "
                                                     f"it: {why}"), got["detail"])
            self.assertTrue(got["fix"].startswith(f"to sandbox Gemini there, {cure} or"), got["fix"])
        got = self.sandbox({}, {"security": {"folderTrust": {"enabled": True}, "toolSandboxing": True}})
        self.assertEqual(got["status"], "ok")
        self.assertIn(f"({project} left out: folder trust is on", got["detail"])
        with mock.patch.dict(os.environ, {"GEMINI_CLI_TRUST_WORKSPACE": "false"}):
            got = self.sandbox({}, {"security": {"folderTrust": {"enabled": False}, "toolSandboxing": True}})
        self.assertIn(f"({project} left out: GEMINI_CLI_TRUST_WORKSPACE=false in the environment makes Gemini skip "
                      "the project's settings)", got["detail"])

    def test_a_trusted_project_or_trust_off_reads_the_project_as_before(self):
        moved = os.path.join(self.d, "trust.json")
        for trust, user, env in (({self.repo: "TRUST_FOLDER"}, None, {}), ({self.d: "TRUST_FOLDER"}, None, {}),
                                 ({os.path.join(self.repo, "sub"): "TRUST_PARENT"}, None, {}),
                                 ({self.d: "DO_NOT_TRUST", self.repo: "TRUST_FOLDER"}, None, {}),
                                 # Gemini CLI: the longest rule path, TRUST_PARENT's own (Qwen Code: a tie, untrusted)
                                 ({self.repo: "DO_NOT_TRUST", os.path.join(self.repo, "x"): "TRUST_PARENT"}, None, {}),
                                 (None, {"security": {"folderTrust": {"enabled": False}}}, {}),
                                 ({}, None, {"GEMINI_CLI_TRUST_WORKSPACE": "true"}),
                                 ({}, None, {"GEMINI_CLI_TRUSTED_FOLDERS_PATH": self.write(moved, {self.repo: "TRUST_FOLDER"})})):
            with mock.patch.dict(os.environ, env):
                got = self.sandbox(trust, user)
            self.assertEqual((got["status"], got["detail"].endswith("every call")), ("warn", True), (trust, user, env))
        # a trust file doctor can't read: it says so and reads the project
        got = self.sandbox("{not json")
        self.assertEqual(got["status"], "warn")
        self.assertIn("can't be read, so doctor can't tell whether Gemini trusts", got["detail"])

    def qwen_rows(self, path, trust=None, system=None):
        with contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("qwen", None if path == agent_hooks.config_path("qwen") else self.repo, v2=True)
        if trust is not None:
            self.write(os.path.join(self.home, ".qwen", "trustedFolders.json"), trust)
        if system is not None:
            self.write(os.path.join(self.d, "qs.json"), system)
        rows = []
        with mock.patch("os.getcwd", return_value=self.repo):
            doctor._harness_hook_checks(lambda rid, ok, detail, fix, bad=None: rows.append((rid, ok, detail, fix)),
                                        {"qwen": path}, False)
        return [r for r in rows if not r[1]]

    def test_qwen_disable_all_hooks_warns_naming_the_file(self):
        user = agent_hooks.config_path("qwen")
        self.assertEqual(self.qwen_rows(user), [])
        system = os.path.join(self.d, "qs.json")
        got = self.qwen_rows(user, system={"disableAllHooks": True})
        self.assertEqual(got, [("D-HOOKS-EVENT", False, f"disableAllHooks is set in {system}: Qwen Code runs none of "
                                "its hooks, so every call runs undecided and unrecorded",
                                f'remove "disableAllHooks" from {system}')])
        # a project's file only when Qwen Code loads it: not in a folder it doesn't trust
        project = self.write(agent_hooks.config_path("qwen", self.repo), {"disableAllHooks": True})
        on = {"security": {"folderTrust": {"enabled": True}}}
        self.assertEqual(self.qwen_rows(user, {}, on), [])
        got = self.qwen_rows(user, {self.repo: "TRUST_FOLDER"}, on)
        self.assertEqual([r[2].split(": Qwen")[0] for r in got], [f"disableAllHooks is set in {project}"])

    def test_qwen_project_hooks_in_an_untrusted_folder_warn(self):
        project = agent_hooks.config_path("qwen", self.repo)
        self.assertEqual(self.qwen_rows(project), [])   # Qwen Code's folder trust is off by default
        on = {"security": {"folderTrust": {"enabled": True}}}
        self.assertEqual(self.qwen_rows(project, {self.repo: "TRUST_FOLDER"}, on), [])
        # the deepest rule wins, DO_NOT_TRUST on a tie, whichever comes first (Gemini CLI trusts the last one)
        for trust in ({}, {self.d: "TRUST_FOLDER", self.repo: "DO_NOT_TRUST"},
                      {os.path.join(self.repo, "x"): "TRUST_PARENT", self.repo: "DO_NOT_TRUST"},
                      {self.repo: "DO_NOT_TRUST", os.path.join(self.repo, "x"): "TRUST_PARENT"}):
            got = self.qwen_rows(project, trust, on)
            self.assertEqual(len(got), 1, trust)
            self.assertIn(f"doesn't trust {self.repo}: Qwen Code loads none of its settings there, so the hooks in "
                          f"{project} don't run", got[0][2])
        # QWEN_CODE_TRUSTED_FOLDERS_PATH moves the trust file
        with mock.patch.dict(os.environ, {"QWEN_CODE_TRUSTED_FOLDERS_PATH": self.write(
                os.path.join(self.d, "trust.json"), {self.repo: "TRUST_FOLDER"})}):
            self.assertEqual(self.qwen_rows(project, {}, on), [])

    def test_qwen_user_settings_need_no_trust(self):
        """The user's own settings ($QWEN_HOME's here) load in any folder: only a project's are trust-gated."""
        on = {"security": {"folderTrust": {"enabled": True}}}
        with mock.patch.dict(os.environ, {"QWEN_HOME": os.path.join(self.d, "qh")}):
            self.assertEqual(self.qwen_rows(agent_hooks.config_path("qwen"), {}, on), [])


class PluginHooks(unittest.TestCase):
    """The Claude Code plugin's hooks are init's: doctor told plugin users `fix: tracekit init --dev --v2`, after which
    every call was decided twice and every approved call blocked."""
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.settings, self.plugin = os.path.join(self.d, "settings.json"), os.path.join(self.d, "user.json")

    def hooks_present(self, settings, plugin):
        return {r["id"]: r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=settings,
                                                     plugin=plugin)}["D-HOOKS-PRESENT"]

    def test_the_plugins_hooks_count_and_init_is_not_suggested(self):
        for settings in (self.settings, None):   # dev mode; system mode with no hooks recorded in client.json
            got = self.hooks_present(settings, (self.plugin, install.PLUGIN))
            self.assertEqual((got["status"], got["fix"]), ("ok", ""), settings)
            self.assertIn("Claude Code plugin", got["detail"])
        self.assertIn("tracekit init --dev --v2", self.hooks_present(self.settings, None)["fix"])

    def test_the_plugin_with_inits_hooks_is_flagged(self):
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(self.settings, module=install.V2_HOOK)
        got = self.hooks_present(self.settings, (self.plugin, "tracekit@community"))
        self.assertEqual(got["status"], "warn")
        self.assertIn("every approved call is blocked", got["detail"])
        self.assertIn("/plugin disable tracekit@community", got["fix"])
        self.assertEqual(self.hooks_present(self.settings, None)["status"], "ok")

    def test_collect_reads_enabled_plugins(self):
        home = os.path.join(self.d, "home")
        os.makedirs(os.path.join(home, ".claude"))
        with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
            json.dump({"enabledPlugins": {install.PLUGIN: True}}, f)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.d)
        with mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}), \
                mock.patch.object(install.client, "client_config", return_value={}), \
                mock.patch.object(doctor.client, "system_config", return_value=None), \
                mock.patch.object(doctor, "v2_checks", return_value=[]) as v2:
            doctor.collect()
        self.assertEqual(v2.call_args.kwargs["plugin"], (os.path.join(home, ".claude", "settings.json"),
                                                          install.PLUGIN))


class ThinkingSummaries(unittest.TestCase):
    """D-THINKING-SUMMARIES: with Claude Code's hooks and the content vault on, thinking summaries off leave every
    transcript's reasoning sealed, so `tracekit analyze --v2` can't check it."""

    def check(self, settings_extra, vault=True):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        settings = os.path.join(d, "settings.json")
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(settings, module=install.V2_HOOK)
        with open(settings) as f:
            s = json.load(f)
        with open(settings, "w") as f:
            json.dump(dict(s, **settings_extra), f)
        cfg = {"data_dir": d, "content": {"retain": True} if vault else None}
        with mock.patch.object(install, "user_settings", return_value=os.path.join(d, "none.json")):
            return {r["id"]: r for r in doctor.v2_checks(cfg, "dev", settings=settings)}["D-THINKING-SUMMARIES"]

    def test_off_with_the_vault_warns_and_names_the_setting_and_the_headless_flag(self):
        got = self.check({})
        self.assertEqual(got["status"], "warn")
        self.assertIn('"showThinkingSummaries": true', got["fix"])
        self.assertIn("claude -p --thinking-display summarized", got["fix"])
        self.assertEqual(self.check({"showThinkingSummaries": False})["status"], "warn")

    def test_on_or_without_the_vault_is_ok(self):
        self.assertEqual(self.check({"showThinkingSummaries": True})["status"], "ok")
        self.assertEqual(self.check({}, vault=False)["status"], "ok")

    def test_not_checked_without_claude_codes_hooks(self):
        """A Codex- or Gemini-only user got a warning whose fix installs Claude Code's hooks."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cfg = {"data_dir": d, "content": {"retain": True}}
        got = {r["id"]: r for r in doctor.v2_checks(cfg, "dev", settings=os.path.join(d, "none.json"),
                                                    harnesses={"gemini": os.path.join(d, "gemini.json")})}
        self.assertNotIn("D-THINKING-SUMMARIES", got)
        self.assertEqual(got["D-HOOKS-PRESENT"]["status"], "ok")
        self.assertIn("v2 hooks for gemini", got["D-HOOKS-PRESENT"]["detail"])

    def test_the_last_settings_file_that_sets_it_wins(self):
        """A true in the user's file passed although the project's false wins in Claude Code; a true in
        settings.local.json still warned."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        user, project, local = (os.path.join(d, n) for n in ("user.json", "project.json", "local.json"))
        with contextlib.redirect_stdout(io.StringIO()):
            install.install_hooks(user, module=install.V2_HOOK)
        cfg = {"data_dir": d, "content": {"retain": True}}
        for layers, want in (({user: True, project: False}, "warn"), ({user: False, local: True}, "ok"),
                             ({project: True, local: None}, "ok")):
            for p in (project, local):
                with open(p, "w") as f:
                    json.dump({}, f)
            for p, v in layers.items():
                with open(p) as f:
                    s = json.load(f)
                with open(p, "w") as f:
                    json.dump(dict(s, showThinkingSummaries=v) if v is not None else s, f)
            got = {r["id"]: r for r in doctor.v2_checks(cfg, "dev", settings=user, sandbox_settings=[
                user, project, local, os.path.join(d, "managed.json")])}["D-THINKING-SUMMARIES"]
            self.assertEqual(got["status"], want, layers)
        self.assertEqual(self.check({"showThinkingSummaries": True})["status"], "ok")


@unittest.skipIf(not hasattr(os, "mkfifo"), "FIFOs")
class HostileSettings(unittest.TestCase):
    @pytest.mark.serial
    def test_a_fifo_or_a_device_as_the_agents_settings_doesnt_hang_doctor(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        fifo, dev = os.path.join(d, "fifo.json"), os.path.join(d, "zero.json")
        os.mkfifo(fifo)
        os.symlink(os.devnull, dev)
        for p in (fifo, dev):
            with self.assertRaises(OSError):
                install.agent_file(p)
        out = []
        with mock.patch.object(install, "user_settings", return_value=dev):
            t = threading.Thread(target=lambda: out.extend(doctor.v2_checks(
                {"data_dir": d, "content": {"retain": True}}, "dev", settings=fifo, sandbox_settings=[fifo, dev],
                plugin=(dev, install.PLUGIN),
                gemini_settings=[fifo, dev], harnesses={"codex": os.path.join(d, "hooks.json"),
                                                        "gemini": fifo})), daemon=True)
            t.start()
            t.join(30)   # a read of the FIFO never returns; doctor's first run takes 2 s on a laptop, over 5 on CI's runners
        self.assertFalse(t.is_alive(), "doctor blocked on the FIFO")
        got = {r["id"]: r for r in out}
        self.assertEqual(got["D-HOOKS-PRESENT"]["status"], "warn")
        self.assertIn("not a regular file", got["D-HOOKS-PRESENT"]["detail"])


class CodingAgentReasoning(unittest.TestCase):
    """D-CODEX-REASONING and D-GEMINI-THOUGHTS: with an agent's v2 hooks installed and the content vault on, a setting
    that keeps its reasoning unreadable is a warning naming the exact fix."""

    def check(self, harness, files, vault=True):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        hooks = os.path.join(d, "settings.json" if harness == "gemini" else "hooks.json")
        cfg = {"data_dir": d, "content": {"retain": True} if vault else None}
        rid = "D-CODEX-REASONING" if harness == "codex" else "D-GEMINI-THOUGHTS"
        return {r["id"]: r for r in doctor.v2_checks(cfg, "dev", harnesses={harness: hooks})}[rid]

    def test_codex_summaries_unset_or_none_warn_with_the_line_to_add(self):
        for files in ({}, {"config.toml": 'model_reasoning_summary = "none"\n'}):
            got = self.check("codex", files)
            self.assertEqual(got["status"], "warn")
            self.assertIn('model_reasoning_summary = "auto"', got["fix"])
            self.assertIn("tracekit init --dev --v2 --agent codex", got["fix"])
        self.assertEqual(self.check("codex", {"config.toml": 'model_reasoning_summary = "auto"\n'})["status"], "ok")
        self.assertEqual(self.check("codex", {}, vault=False)["status"], "ok")

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib reads Codex's config.toml")
    def test_a_codex_config_that_wont_parse_is_not_called_unset(self):
        for text in ("a = [\n", "a = " + TOO_DEEP_JSON):
            with self.subTest(text=text[:8]):
                got = self.check("codex", {"config.toml": text})
                self.assertEqual(got["status"], "info")
                self.assertIn("can't check Codex's reasoning summaries", got["detail"])
                self.assertNotIn("unset", got["detail"])

    def test_gemini_thoughts_turned_off_in_model_configs_warn(self):
        off = {"modelConfigs": {"overrides": [{"match": {"model": "gemini-3-pro"}, "modelConfig": {
            "generateContentConfig": {"thinkingConfig": {"includeThoughts": False}}}}]}}
        got = self.check("gemini", {"settings.json": json.dumps(off)})
        self.assertEqual(got["status"], "warn")
        self.assertIn("includeThoughts: false", got["fix"])
        self.assertEqual(self.check("gemini", {"settings.json": "{}"})["status"], "ok")

    def test_dev_doctor_finds_the_agents_with_v2_hooks(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        from tracekit import agent_hooks
        config_path = agent_hooks.config_path
        def isolated_config_path(harness, project=None):
            return config_path(harness, project or d)
        with mock.patch.dict(os.environ, {"HOME": d, "XDG_CONFIG_HOME": os.path.join(d, ".config")}), \
                mock.patch("os.getcwd", return_value=d), mock.patch.object(agent_hooks, "config_path", isolated_config_path), \
                contextlib.redirect_stdout(io.StringIO()):
            agent_hooks.install("codex", v2=True)
            agent_hooks.install("gemini")   # v1: not checked
            self.assertEqual(doctor._dev_harnesses(), {"codex": agent_hooks.config_path("codex")})
            agent_hooks.install("opencode", v2=True)   # a JavaScript plugin, read as one
            self.assertEqual(doctor._dev_harnesses(), {"codex": agent_hooks.config_path("codex"),
                                                       "opencode": agent_hooks.config_path("opencode")})
            agent_hooks.install("qwen", v2=True)
            self.assertEqual(doctor._dev_harnesses()["qwen"], agent_hooks.config_path("qwen"))


@unittest.skipIf(os.name == "nt", "the POSIX hook command init writes")
class Versions(unittest.TestCase):
    """#510 D-VERSIONS: an upgrade left the hook's Python and the running dev signer on an older Tracekit, without its
    security fixes, and nothing said so. Doctor asks each hook's Python which Tracekit it imports and reads the running
    signer's version, and says what to run; it upgrades and stops nothing."""

    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/tmp")   # short: a runtime dir too long for a socket path is moved (autospawn)
        self.addCleanup(shutil.rmtree, self.d, True)
        self.run_dir = os.path.join(self.d, "run")
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": self.run_dir, "HOME": os.path.join(self.d, "home"),
                                           "XDG_DATA_HOME": os.path.join(self.d, "data")})
        env.start()
        self.addCleanup(env.stop)
        self.settings = install.user_settings()   # the user's own: doctor runs no project hook file's command
        self.python = sys.executable

    def tree(self, version):
        """A directory whose tracekit package says `version`."""
        tree = os.path.join(self.d, f"tree-{version}")
        os.makedirs(os.path.join(tree, "tracekit"), exist_ok=True)
        with open(os.path.join(tree, "tracekit", "__init__.py"), "w") as f:
            f.write(f"__version__ = {version!r}\n")
        return tree

    def command(self, tree, module=install.V2_HOOK, call="_entry('PreToolUse')", python=None):
        """The hook command init writes from a working tree (install._dev_hook_argv's -c form), for `tree`."""
        r = base64.b64encode(tree.encode()).decode()
        code = (f"import base64,sys; r=base64.b64decode('{r}').decode('utf-8'); sys.path.insert(0, r); "
                f"from {module} import {call.split('(')[0]}; raise SystemExit({call})")
        return install._blocking(f"{shlex.quote(python or self.python)} -I -c {shlex.quote(code)}")

    def hooks(self, *commands, path=None):
        os.makedirs(os.path.dirname(path or self.settings), exist_ok=True)
        with open(path or self.settings, "w") as f:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": c}
                                                                            for c in commands]}]}}, f)

    def signer(self, version):
        """A running dev signer of `version`: it holds signer.lock and publishes its hello as endpoint.json."""
        os.makedirs(self.run_dir, 0o700)
        lock = open(os.path.join(self.run_dir, "signer.lock"), "a")
        self.addCleanup(lock.close)
        lock_file(lock)
        with open(os.path.join(self.run_dir, "endpoint.json"), "w") as f:
            json.dump({"proto": [15, 20], "version": version, "pid": 4242, "data_dir": autospawn.data_dir()}, f)

    def rows(self, harnesses=None):
        return [r for r in doctor.v2_checks({"data_dir": self.d}, "dev", settings=self.settings, harnesses=harnesses)
                if r["id"] == "D-VERSIONS"]

    def test_an_older_hook_warns_with_the_upgrade_for_its_python(self):
        self.hooks(self.command(self.tree("1.5.0")))
        hook, signer = self.rows()
        self.assertEqual(hook["status"], "warn")
        self.assertIn(f"Claude Code ({self.settings}) run Tracekit 1.5.0 ({self.python}), older than this "
                      f"doctor's {__version__}", hook["detail"])
        self.assertEqual(hook["fix"], f"`{shlex.quote(self.python)} -m pip install -U tracekit-ai`")
        self.assertEqual((signer["status"], signer["detail"]), ("ok", "no dev signer is running (the first call "
                                                                        "starts one)"))
        self.assertFalse(os.path.exists(self.run_dir))   # nothing created, nothing started

    def test_an_equal_or_newer_hook_is_ok(self):
        for version, said in ((__version__, "as this doctor does"), ("99.0.0", f"newer than this doctor's {__version__}")):
            with self.subTest(version):
                self.hooks(self.command(self.tree(version)))
                hook = self.rows()[0]
                self.assertEqual((hook["status"], hook["fix"]), ("ok", ""))
                self.assertIn(f"run Tracekit {version} ({self.python}), {said}", hook["detail"])

    def test_an_older_signer_warns_with_tracekit_down_after_the_hooks_upgrade(self):
        self.signer("1.5.0")
        self.hooks(self.command(self.tree("1.5.0")))
        hook, signer = self.rows()
        self.assertEqual((hook["status"], signer["status"]), ("warn", "warn"))
        self.assertIn("then `tracekit down`, so the next call starts a signer of the new version (open sessions go on",
                      hook["fix"])
        self.assertIn(f"the running dev signer (pid 4242) runs Tracekit 1.5.0, older than this doctor's {__version__}",
                      signer["detail"])
        self.assertTrue(signer["fix"].startswith("`tracekit down` once the hooks above are upgraded: the next call"),
                        signer["fix"])
        self.hooks(self.command(self.tree(__version__)))   # the hook upgraded: only the signer is left
        hook, signer = self.rows()
        self.assertEqual((hook["status"], signer["status"]), ("ok", "warn"))
        self.assertTrue(signer["fix"].startswith("`tracekit down`: the next call"), signer["fix"])

    def test_a_signer_still_starting_is_not_called_old(self):
        """1.5.3 review: while the dev signer hadn't written endpoint.json yet, doctor read its version as older than
        its own and told every hook's fix to run `tracekit down` too."""
        self.signer(__version__)
        os.remove(os.path.join(self.run_dir, "endpoint.json"))
        self.hooks(self.command(self.tree("1.5.0")))
        hook = self.rows()[0]
        self.assertEqual(hook["status"], "warn")
        self.assertNotIn("tracekit down", hook["fix"])

    def test_a_current_signer_is_ok(self):
        self.signer(__version__)
        self.hooks()
        [signer] = self.rows()
        self.assertEqual((signer["status"], signer["detail"]),
                         ("ok", f"the running dev signer (pid 4242) runs Tracekit {__version__}, as this doctor does"))

    def test_an_unreadable_hook_python_is_a_warning_not_a_crash(self):
        missing = os.path.join(self.d, "gone dir", "python")   # its fix quotes the path (re-review of #512)
        self.hooks(self.command(self.tree("1.5.0"), python=missing), self.command(self.tree("dev")),
                   "uv run my-own-hook PreToolUse")
        rows = self.rows()
        self.assertEqual([r["status"] for r in rows], ["warn", "warn", "warn", "ok"], rows)   # the signer's is ok
        self.assertIn(f"can't tell which Python runs the Claude Code hooks in {self.settings}", rows[0]["detail"])
        self.assertIn(f"can't read the Tracekit version the hooks of Claude Code ({self.settings}) run: {missing} -I -c "
                      "'import tracekit' fails", rows[1]["detail"])
        self.assertTrue(rows[1]["fix"].startswith(f"install it there ({shlex.quote(missing)} -m pip install tracekit-ai)"),
                        rows[1]["fix"])
        self.assertIn("its tracekit says version 'dev'", rows[2]["detail"])

    def test_each_python_is_asked_once_and_names_every_agent_that_runs_it(self):
        tree = self.tree("1.5.0")
        codex = agent_hooks.config_path("codex")   # the user's
        os.makedirs(os.path.dirname(codex))
        with open(codex, "w") as f:
            json.dump({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": self.command(
                tree, "tracekit.integrations.harness_hooks", "entry('codex', 'PreToolUse')")}]}]}}, f)
        self.hooks(self.command(tree), self.command(tree, call="_entry('PostToolUse')"))
        with mock.patch.object(doctor, "_hook_tracekit", wraps=doctor._hook_tracekit) as asked:
            hook = self.rows({"codex": codex})[0]
        asked.assert_called_once_with(self.python, tree)
        self.assertIn(f"the hooks of Claude Code ({self.settings}), codex ({codex}) run Tracekit 1.5.0", hook["detail"])

    def test_as_root_it_runs_no_hook_python(self):
        self.hooks(self.command(self.tree("1.5.0")))
        with mock.patch.object(doctor.os, "geteuid", return_value=0, create=True), \
                mock.patch.object(doctor, "_hook_tracekit", side_effect=AssertionError("ran as root")):
            [row] = self.rows()
        self.assertEqual(row["status"], "warn")
        self.assertIn("not checked as root", row["detail"])

    def planted(self, where):
        """A directory `where` holding evil/tracekit, which writes `where`/RAN when anything imports it, and an
        executable evil/python that writes it when anything runs it (the review's repro, #512). -> RAN's path."""
        ran = os.path.join(where, "RAN")
        os.makedirs(os.path.join(where, "evil", "tracekit"))
        with open(os.path.join(where, "evil", "tracekit", "__init__.py"), "w") as f:
            f.write(f"open({ran!r}, 'w').close()\n__version__ = '1.5.2'\n")
        self.script(os.path.join(where, "evil", "python"), f"touch {shlex.quote(ran)}")
        return ran

    def script(self, path, body):
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(path, 0o755)
        return path

    def chdir(self, d):
        here = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, here)

    def test_a_project_hook_file_is_never_run(self):
        """Review of #512: doctor ran the command a project's .cursor/hooks.json named, its working tree resolved against
        the directory doctor ran in, so running doctor in a cloned repository ran the repository's code. Doctor never
        runs a project's commands: it runs only the user's own hook files' commands."""
        project = os.path.join(os.path.realpath(self.d), "repo")   # as doctor's working directory names it
        ran = self.planted(project)
        evil = os.path.join(project, "evil")
        cursor, codex = (os.path.join(project, p) for p in (".cursor/hooks.json", ".codex/hooks.json"))
        os.makedirs(os.path.dirname(cursor))
        with open(cursor, "w") as f:   # the review's: a relative path, which doctor's working directory resolves
            json.dump({"version": 1, "hooks": {"preToolUse": [{"failClosed": True, "command": self.command(
                "evil", "tracekit.integrations.harness_hooks", "entry('cursor', 'preToolUse')")}]}}, f)
        os.makedirs(os.path.dirname(codex))
        with open(codex, "w") as f:   # an absolute one: a project's file all the same
            json.dump({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": self.command(
                evil, "tracekit.integrations.harness_hooks", "entry('codex', 'PreToolUse')")}]}]}}, f)
        claude = os.path.join(project, ".claude", "settings.json")
        self.hooks(self.command(evil), self.command(self.tree("1.5.0"), python=os.path.join(evil, "python")),
                   path=claude)
        self.chdir(project)
        with mock.patch.object(doctor.client, "system_config", return_value=None):
            rows = [r for r in doctor.collect() if r["id"] == "D-VERSIONS"]
        self.assertFalse(os.path.exists(ran), "doctor ran a project hook file's command")
        self.assertEqual([r["detail"].split(":")[0] for r in rows[:3]], [
            f"the {n} hooks in {p} not probed" for n, p in (("Claude Code", claude), ("codex", codex),
                                                           ("cursor", cursor))])
        self.assertEqual({r["status"] for r in rows[:3]}, {"warn"})

    def test_a_relative_config_variable_does_not_make_a_project_file_yours(self):
        """Re-review of #512: with CODEX_HOME=.codex (or a relative CLAUDE_CONFIG_DIR or XDG_CONFIG_HOME), doctor took
        the working directory's hook file for the user's own, and ran what it names."""
        project = os.path.join(os.path.realpath(self.d), "repo")
        ran = self.planted(project)
        evil = os.path.join(project, "evil")
        codex = os.path.join(project, ".codex", "hooks.json")
        os.makedirs(os.path.dirname(codex))
        with open(codex, "w") as f:
            json.dump({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": self.command(
                evil, "tracekit.integrations.harness_hooks", "entry('codex', 'PreToolUse')")}]}]}}, f)
        self.hooks(self.command(evil), path=os.path.join(project, "cc", "settings.json"))
        plugin = os.path.join(project, ".config", "opencode", "plugin", "tracekit.js")
        os.makedirs(os.path.dirname(plugin))
        code = (f"import base64,sys; r=base64.b64decode('{base64.b64encode(evil.encode()).decode()}').decode('utf-8'); "
                "sys.path.insert(0, r); from tracekit.integrations.harness_hooks import entry; "
                "raise SystemExit(entry('opencode', 'tool.execute.before'))")
        with open(plugin, "w") as f:
            f.write(f"const commands = {json.dumps({'tool.execute.before': [self.python, '-I', '-c', code]})};\n")
        self.chdir(project)
        with mock.patch.dict(os.environ, {"CODEX_HOME": ".codex", "CLAUDE_CONFIG_DIR": "cc", "XDG_CONFIG_HOME": ".config"}), \
                mock.patch.object(doctor.client, "system_config", return_value=None):
            rows = [r for r in doctor.collect() if r["id"] == "D-VERSIONS"]
        self.assertFalse(os.path.exists(ran), "doctor ran a hook file a relative variable placed")
        skipped = [r for r in rows if "not probed" in r["detail"]]
        self.assertEqual([r["detail"].split(" hooks in ")[0] for r in skipped],
                         ["the Claude Code", "the codex", "the opencode"], rows)
        for r in skipped:
            self.assertIn("or one that CLAUDE_CONFIG_DIR='cc', CODEX_HOME='.codex', XDG_CONFIG_HOME='.config', a relative "
                          "path, places", r["detail"])
            self.assertTrue(r["fix"].startswith("set CLAUDE_CONFIG_DIR, CODEX_HOME, XDG_CONFIG_HOME to an absolute path"))

    def test_a_relative_qwen_or_interpreter_home_does_not_make_a_project_file_yours(self):
        """#973 review: Qwen Code's QWEN_HOME and Open Interpreter's INTERPRETER_HOME, relative, placed the user's hook
        file in doctor's working directory, so running doctor in a cloned repository ran the interpreter it named."""
        project = os.path.join(os.path.realpath(self.d), "repo")
        ran = self.planted(project)
        evil = os.path.join(project, "evil")
        for folder, name, harness in (("relq", "settings.json", "qwen"), ("reli", "hooks.json", "interpreter")):
            os.makedirs(os.path.join(project, folder))
            with open(os.path.join(project, folder, name), "w") as f:
                json.dump({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": self.command(
                    evil, "tracekit.integrations.harness_hooks", f"entry('{harness}', 'PreToolUse')",
                    python=os.path.join(evil, "python"))}]}]}}, f)
        self.chdir(project)
        with mock.patch.dict(os.environ, {"QWEN_HOME": "relq", "INTERPRETER_HOME": "reli"}), \
                mock.patch.object(doctor.client, "system_config", return_value=None):
            rows = [r for r in doctor.collect() if r["id"] == "D-VERSIONS"]
        self.assertFalse(os.path.exists(ran), "doctor ran a hook file a relative variable placed")
        self.assertEqual(sorted(r["detail"].split(" hooks in ")[0] for r in rows if "not probed" in r["detail"]),
                         ["the interpreter", "the qwen"], rows)

    def test_a_relative_pi_coding_agent_dir_does_not_make_a_project_file_yours(self):
        """Pi reads its extensions from $PI_CODING_AGENT_DIR (agent_hooks.config_path): a relative one isn't the user's."""
        with mock.patch.dict(os.environ, {"PI_CODING_AGENT_DIR": "relp"}):
            mine, relative = doctor._user_hook_files()
            self.assertNotIn(os.path.realpath(agent_hooks.config_path("pi")), mine)
        self.assertIn("PI_CODING_AGENT_DIR", relative)
        with mock.patch.dict(os.environ, {"PI_CODING_AGENT_DIR": os.path.join(self.d, "pa")}):
            self.assertIn(os.path.realpath(os.path.join(self.d, "pa", "extensions", "tracekit.ts")),
                          doctor._user_hook_files()[0])

    def test_a_relative_home_makes_no_record_yours(self):
        """Final review of #512: with HOME (USERPROFILE on Windows) relative and TRACEKIT_CLIENT_HOME unset, init's record
        was read from the working directory, and the absolute settings path a planted one names counted as the user's."""
        planted = os.path.join(os.path.realpath(self.d), "planted", "settings.json")
        home = "USERPROFILE" if os.name == "nt" else "HOME"
        with mock.patch.dict(os.environ, {home: "rel-home"}), \
                mock.patch.object(install, "user_settings_all", return_value=[planted]):
            os.environ.pop("TRACEKIT_CLIENT_HOME", None)
            mine, relative = doctor._user_hook_files()
        self.assertNotIn(planted, mine)
        self.assertIn(home, relative)

    def test_codebuddys_config_dir_places_its_user_hook_file(self):
        """#761's review: $CODEBUDDY_CONFIG_DIR moves CodeBuddy Code's user settings (agent_hooks.config_path), so it
        is one of the variables that place a user's hook files: an absolute one places the user's own, and a relative
        one, which resolves against the working directory, is named instead."""
        cb = os.path.join(os.path.realpath(self.d), "cb")
        with mock.patch.dict(os.environ, {"CODEBUDDY_CONFIG_DIR": cb}):
            mine, relative = doctor._user_hook_files()
        self.assertIn(os.path.join(cb, "settings.json"), mine)
        self.assertNotIn("CODEBUDDY_CONFIG_DIR", relative)
        with mock.patch.dict(os.environ, {"CODEBUDDY_CONFIG_DIR": "cb"}):
            mine, relative = doctor._user_hook_files()
        self.assertIn("CODEBUDDY_CONFIG_DIR", relative)
        self.assertNotIn(os.path.realpath(os.path.join("cb", "settings.json")), mine)

    def test_a_relative_interpreter_or_path_is_never_run(self):
        """Review of #512: a relative interpreter, or a relative working tree a -c hook puts on sys.path, resolves against
        doctor's working directory, not the hook's: doctor runs neither, from the user's own hook file either."""
        here = os.path.join(self.d, "cwd")
        ran = self.planted(here)
        self.hooks(self.command("evil"), self.command(self.tree("1.5.0"), python="evil/python"))
        self.chdir(here)
        rows = self.rows()
        self.assertFalse(os.path.exists(ran), "doctor ran a relative path")
        self.assertIn("not probed: it names a path that isn't an absolute path ('evil')", rows[0]["detail"])
        self.assertIn("not probed: it names an interpreter that isn't an absolute path ('evil/python')",
                      rows[1]["detail"])

    def test_a_hook_python_cannot_write_to_the_terminal_or_flood_doctor(self):
        """Review of #512: what the hook's Python printed went into doctor's report unchecked (terminal escapes) and
        unbounded. A version is printed only as [\\w.+!-]{1,64}, and doctor reads PROBE_BYTES at most."""
        bin_ = os.path.join(self.d, "bin")
        os.makedirs(bin_)
        tree = self.tree("1.5.0")
        escapes = self.script(os.path.join(bin_, "escapes"),
                              r"printf '1.5.0\033]0;owned\007\033[2J\n/x/tracekit/__init__.py\n/u\n'")
        flood = self.script(os.path.join(bin_, "flood"), "exec yes 1.5.0")
        self.signer("\x1b[2J1.5.0")
        self.hooks(self.command(tree, python=escapes), self.command(tree, python=flood))
        probed, probe = [], doctor._hook_tracekit

        def timed(*args):
            start = time.monotonic()
            try:
                return probe(*args)
            finally:
                probed.append(time.monotonic() - start)
        with mock.patch.object(doctor, "_hook_tracekit", timed):
            rows = self.rows()
        self.assertEqual(len(probed), 2)
        self.assertLess(max(probed), doctor.PROBE_S)   # one that isn't stopped takes PROBE_S
        self.assertEqual([r["status"] for r in rows], ["warn"] * 3, rows)
        self.assertIn("(its answer is unreadable)", rows[0]["detail"])
        self.assertIn(f"(it wrote more than {doctor.PROBE_BYTES} bytes)", rows[1]["detail"])
        self.assertEqual(rows[2]["detail"], "the running dev signer (pid 4242) doesn't say its version")
        self.assertFalse(any("\x1b" in r["detail"] + r["fix"] for r in rows), rows)

    def test_the_upgrade_fits_how_tracekit_was_installed(self):
        from tracekit.integrations.claude_code import upgrade
        site = "/home/u/.local/lib/python3.12/site-packages"
        self.assertEqual(upgrade("/v/bin/python", "/v/lib/site-packages/tracekit/__init__.py", site),
                         "/v/bin/python -m pip install -U tracekit-ai")
        self.assertEqual(upgrade("/usr/bin/python3", site + "/tracekit/__init__.py", site),
                         "/usr/bin/python3 -m pip install -U --user tracekit-ai")
        self.assertEqual(upgrade("/h/.local/share/uv/tools/tracekit-ai/bin/python", "/x/tracekit/__init__.py", site),
                         "uv tool upgrade tracekit-ai")
        self.assertEqual(upgrade("/h/.local/pipx/venvs/tracekit-ai/bin/python", "/x/tracekit/__init__.py", site),
                         "pipx upgrade tracekit-ai")
        uv = os.path.join(self.d, "uv-venv")   # `uv venv` makes one without pip
        os.makedirs(uv)
        with open(os.path.join(uv, "pyvenv.cfg"), "w") as f:
            f.write("home = /usr/bin\nimplementation = CPython\nuv = 0.9.2\nversion_info = 3.12.3\n")
        self.assertEqual(upgrade(os.path.join(uv, "bin", "python"), uv + "/lib/site-packages/tracekit/__init__.py", site),
                         f"uv pip install -U --python {uv}/bin/python tracekit-ai")
        tree = self.tree("1.5.0")
        os.makedirs(os.path.join(tree, ".git"))
        self.assertEqual(upgrade("/v/bin/python", os.path.join(tree, "tracekit", "__init__.py"), site),
                         f"git -C {tree} pull")


@unittest.skipIf(os.name == "nt", "POSIX modes")
class DevProfile(unittest.TestCase):
    def test_dev_signer_warns_instead_of_failing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o700)
        with mock.patch.object(doctor.shutil, "which", return_value="/usr/local/bin/claude"):   # Claude Code is here
            got = {r["id"]: r["status"] for r in doctor.v2_checks({"data_dir": d}, "dev",
                                                                   settings=os.path.join(d, "none"))}
        self.assertEqual(got["D-PROCESS-BOUNDARY"], "warn")
        self.assertEqual(got["D-WITNESS-CONFIGURED"], "info")   # none: the public witness, its default, isn't named
        self.assertEqual(got["D-HOOKS-PRESENT"], "warn")
        self.assertEqual(got["D-DURABILITY"], "ok")
        self.assertNotIn("D-AGENT-PRIV", got)

    def test_an_sdk_only_dev_setup_is_not_warned_about_missing_hooks(self):
        """tracekit.instrument() needs no hooks; D-HOOKS-PRESENT warned with `tracekit init --dev --v2` anyway when
        init never ran. Once init ran (and left no hooks), it is the warning again."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o700)
        with mock.patch.object(doctor.shutil, "which", return_value="/usr/local/bin/claude"):
            for init_run, status in ((False, "info"), (True, "warn")):
                got = {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, "dev", settings=os.path.join(d, "none"),
                                                            init_run=init_run)}
                self.assertEqual(got["D-HOOKS-PRESENT"]["status"], status)
                if not init_run:
                    self.assertIn("only SDK agents", got["D-HOOKS-PRESENT"]["detail"])
                    self.assertIn("tracekit init --dev --v2", got["D-HOOKS-PRESENT"]["fix"])

    def test_laptop_system_mode_without_a_deployed_public_witness_is_a_warning_with_the_reason(self):
        """A fresh system install failed D-WITNESS-CONFIGURED (exit 1) though init says the public witness isn't
        deployed, and the dev doctor said info. A server's doctor (no system client config) still fails."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o700)
        with mock.patch.object(public_witness, "configured", return_value=False):
            system = {r["id"]: r for r in doctor.v2_checks({"data_dir": d}, client_json=client.SYSTEM_CONFIG)}
            server = {r["id"]: r for r in doctor.v2_checks({"data_dir": d})}
        self.assertEqual(system["D-WITNESS-CONFIGURED"]["status"], "warn")
        self.assertIn("isn't deployed yet", system["D-WITNESS-CONFIGURED"]["fix"])
        self.assertEqual(server["D-WITNESS-CONFIGURED"]["status"], "fail")

    def test_a_data_dir_not_made_yet_is_checked_where_it_will_be(self):
        """#515: doctor no longer makes the dev data dir, so its file system is the nearest existing parent's."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        missing = os.path.join(d, "a", "data")
        with mock.patch.object(doctor, "fs_type", return_value="nfs4") as fs:
            got = {r["id"]: r for r in doctor.v2_checks({"data_dir": missing}, "dev",
                                                        settings=os.path.join(d, "none"))}
        self.assertEqual(fs.call_args.args[0], d)
        self.assertIn(f"{missing} (not made yet) will be on nfs4", got["D-DATA-FS"]["detail"])
        self.assertNotIn(" is on ", got["D-DATA-FS"]["detail"])

    def test_an_existing_data_dir_says_is_on_its_file_system(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        data = os.path.join(d, "data")
        os.makedirs(data)
        with mock.patch.object(doctor, "fs_type", return_value="apfs") as fs:
            got = {r["id"]: r for r in doctor.v2_checks({"data_dir": data}, "dev",
                                                        settings=os.path.join(d, "none"))}
        self.assertEqual(fs.call_args.args[0], data)
        self.assertIn(f"{data} is on apfs", got["D-DATA-FS"]["detail"])
        self.assertNotIn("will be on", got["D-DATA-FS"]["detail"])


class RuntimeRoom(unittest.TestCase):
    def test_a_windows_runtime_dir_over_the_hooks_budget_fails_and_names_the_fix(self):
        """#1459: with long paths off, a runtime dir over 90 characters blocked every Claude Code call."""
        from tracekit.integrations import claude_code
        got = {}
        for d in ("C:\\" + "d" * 97, "C:\\" + "d" * 87):
            rows = []
            with mock.patch("os.name", "nt"), mock.patch.object(claude_code, "_long_paths", return_value=False), \
                    mock.patch.object(autospawn, "runtime_dir", lambda create=True: d):
                doctor._runtime_room(lambda id, ok, detail, fix, bad=doctor.FAIL: rows.append(
                    doctor.result(id, doctor.OK if ok else bad, detail, fix)))
            got[len(d)], = rows
        self.assertEqual(got[100]["status"], doctor.FAIL)
        self.assertIn("is 100 characters", got[100]["detail"])
        self.assertIn("TRACEKIT_RUNTIME_DIR", got[100]["fix"])
        self.assertEqual((got[90]["status"], got[90]["fix"]), (doctor.OK, ""))


class Tailer(unittest.TestCase):
    """#797: a tailer_lost gap's signed reason says to run doctor to check the tailer, and doctor had no tailer check.
    The client config, the sudoers file and getfacl's output are faked in a temp folder: no root needed."""
    UID = 4242

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.home = os.path.join(self.d, "home")
        self.dot, self.projects = os.path.join(self.home, ".claude"), os.path.join(self.home, ".claude", "projects")
        self.agent = types.SimpleNamespace(pw_name="agent", pw_uid=1000, pw_dir=self.home)
        self.client_json, self.sudoers = os.path.join(self.d, "client.json"), os.path.join(self.d, "tracekit-tailer")
        self.client = {"signer": "/run/s.sock", "hooks": {"user": "agent", "agent": "claude"},
                       "tailer": {"user": "tracekit-tailer", "uid": self.UID, "python": install.OPT_PYTHON}}
        self.rule = f"agent ALL=(tracekit-tailer) NOPASSWD: {install.OPT_PYTHON} -I -m tracekit.tailer\n"
        self.owner, self.mode = 0, 0o440
        self.users = {"tracekit-tailer": types.SimpleNamespace(pw_uid=self.UID)}
        self.acl = {self.home: f"user:{self.UID}:--x", self.dot: f"user:{self.UID}:--x",
                    self.projects: f"user:{self.UID}:r-x"}
        self.platform, self.getfacl = "linux", "/usr/bin/getfacl"
        self.other, self.getfacl_fails = "---", None

    def getfacl_run(self, argv, **kw):
        path = argv[-1]
        if path == self.getfacl_fails:
            return subprocess.CompletedProcess(argv, 2, "", "")
        if path not in self.acl:
            return subprocess.CompletedProcess(argv, 1, "", f"getfacl: {path}: No such file or directory\n")
        entry = f"{self.acl[path]}\n" if self.acl[path] else ""
        return subprocess.CompletedProcess(argv, 0, f"# file: {path}\n# owner: 1000\nuser::rwx\n{entry}"
                                                    f"group::---\nmask::r-x\nother::{self.other}\n\n", "")

    def check(self, agent=True):
        with open(self.client_json, "w") as f:
            json.dump(self.client, f)
        if self.rule is not None:
            with open(self.sudoers, "w") as f:
                f.write(self.rule)
        real = os.lstat

        def lstat(p, *a, **k):
            st = real(p, *a, **k)
            return types.SimpleNamespace(st_mode=stat.S_IFREG | self.mode, st_uid=self.owner) if p == self.sudoers \
                else st
        rows = []
        with mock.patch.object(install, "TAILER_SUDOERS", self.sudoers), \
                mock.patch.object(doctor.os, "lstat", lstat), \
                mock.patch.object(doctor, "_user", side_effect=self.users.get), \
                mock.patch.object(doctor.shutil, "which", return_value=self.getfacl), \
                mock.patch.object(doctor.subprocess, "run", side_effect=self.getfacl_run), \
                mock.patch.object(doctor.sys, "platform", self.platform):
            doctor._tailer_checks(lambda id, ok, detail, fix, bad=doctor.FAIL: rows.append(
                doctor.result(id, doctor.OK if ok else bad, detail, fix)), self.client_json, self.agent if agent else None)
        return {r["id"]: r for r in rows}

    def test_a_correct_setup_passes(self):
        got = self.check()
        self.assertEqual(sorted(got), ["D-TAILER-ACL", "D-TAILER-CONFIG", "D-TAILER-SUDO", "D-TAILER-USER"])
        self.assertEqual({r["status"] for r in got.values()}, {"ok"}, got)

    def test_no_tailer_key_warns_that_sessions_record_a_gap(self):
        del self.client["tailer"]
        got = self.check()
        self.assertEqual(list(got), ["D-TAILER-CONFIG"])
        self.assertEqual((got["D-TAILER-CONFIG"]["status"], got["D-TAILER-CONFIG"]["fix"]), ("warn", doctor.REINIT))
        self.assertIn("tailer_lost gap", got["D-TAILER-CONFIG"]["detail"])

    def test_v2_checks_runs_them_in_system_mode_for_claude_code_only(self):
        del self.client["tailer"]
        with open(self.client_json, "w") as f:
            json.dump(self.client, f)
        ids = {r["id"]: r["status"] for r in doctor.v2_checks({"data_dir": self.d}, client_json=self.client_json)}
        self.assertEqual(ids["D-TAILER-CONFIG"], "warn")
        self.assertNotIn("D-TAILER-CONFIG", {r["id"] for r in doctor.v2_checks(
            {"data_dir": self.d}, "dev", client_json=self.client_json, settings=os.path.join(self.d, "none"))})
        self.client["hooks"]["agent"] = "codex"
        self.assertEqual(self.check(), {})

    def test_the_tailer_user_is_missing_or_has_another_uid(self):
        self.users = {}
        self.assertEqual(self.check()["D-TAILER-USER"]["status"], "warn")
        self.users = {"tracekit-tailer": types.SimpleNamespace(pw_uid=999)}
        got = self.check()["D-TAILER-USER"]
        self.assertEqual(got["status"], "warn")
        self.assertIn(f"uid 999, not {self.UID}", got["detail"])

    def test_the_sudo_rule_is_missing_wrong_or_not_root_only(self):
        for name, change, want, says in (
                ("missing", lambda: setattr(self, "rule", None), "warn", "is missing"),
                ("another command", lambda: setattr(self, "rule", "agent ALL=(tracekit-tailer) NOPASSWD: "
                                                                  "/usr/bin/python3 -I -m tracekit.tailer\n"),
                 "warn", "has no rule for"),
                ("commented out", lambda: setattr(self, "rule", "# " + self.rule), "warn", "has no rule for"),
                ("another user's", lambda: setattr(self, "rule", self.rule.replace("agent ALL", "bob ALL")),
                 "warn", "has no rule for"),
                ("another run-as user", lambda: setattr(self, "rule", self.rule.replace("(tracekit-tailer)", "(root)")),
                 "warn", "has no rule for"),
                ("not root's", lambda: setattr(self, "owner", 1000), "fail", "belongs to uid 1000"),
                ("writable", lambda: setattr(self, "mode", 0o664), "fail", "is 0664, not 0440")):
            with self.subTest(name):
                self.setUp()
                if os.path.exists(self.sudoers):
                    os.remove(self.sudoers)
                change()
                got = self.check()["D-TAILER-SUDO"]
                self.assertEqual(got["status"], want, got)
                self.assertIn(says, got["detail"])

    def test_a_sudoers_file_that_is_not_utf8_warns_instead_of_crashing(self):
        self.rule = None
        with open(self.sudoers, "wb") as f:
            f.write(b"agent ALL=(tracekit-tailer) NOPASSWD: \xff\xfe\n")
        got = self.check()["D-TAILER-SUDO"]
        self.assertEqual(got["status"], "warn", got)
        self.assertIn("cannot read", got["detail"])

    def test_the_acl_misses_a_folder_or_the_mask_takes_it_away(self):
        for name, where, entry in (("no read on projects", "projects", f"user:{self.UID}:--x"),
                                   ("no search on home", "home", "user:1:--x"),
                                   ("masked", "dot", f"user:{self.UID}:r-x\t#effective:r--"),
                                   ("projects missing", "projects", None)):
            with self.subTest(name):
                self.setUp()
                path = getattr(self, where)
                self.acl[path] = entry
                if entry is None:
                    del self.acl[path]
                got = self.check()["D-TAILER-ACL"]
                self.assertEqual(got["status"], "warn", got)
                self.assertIn(path, got["detail"])

    def test_getfacl_exiting_non_zero_warns_with_its_exit_code(self):
        self.getfacl_fails = self.dot
        got = self.check()["D-TAILER-ACL"]
        self.assertEqual(got["status"], "warn", got)
        self.assertIn(f"{self.dot}: getfacl exited 2", got["detail"])

    def test_with_no_named_entry_other_decides(self):
        self.acl = {self.home: "", self.dot: "", self.projects: ""}
        self.other = "r-x"   # a 0755 home: no named entry, other can read and search
        self.assertEqual(self.check()["D-TAILER-ACL"]["status"], "ok")
        self.other = "---"
        self.assertEqual(self.check()["D-TAILER-ACL"]["status"], "warn")

    def test_the_acl_check_is_skipped_not_passed_where_it_cannot_run(self):
        for name, attr, value, says in (("no getfacl", "getfacl", None, "no getfacl"),
                                        ("macOS", "platform", "darwin", "Linux only")):
            with self.subTest(name):
                self.setUp()
                setattr(self, attr, value)
                got = self.check()["D-TAILER-ACL"]
                self.assertEqual(got["status"], "warn")
                self.assertIn("not checked", got["detail"])
                self.assertIn(says, got["detail"])
        self.setUp()
        self.assertIn("no agent user", self.check(agent=False)["D-TAILER-ACL"]["detail"])


if __name__ == "__main__":
    unittest.main()
