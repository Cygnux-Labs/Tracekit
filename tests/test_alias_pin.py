"""A hosted AI-approver answer whose model name is not fixed goes to a person at once (issue 1177). Mocked answers,
no API key."""
import contextlib
import io
import json
import os
import time
import unittest
from unittest import mock

import test_agent_approvers as agents
import test_approver as ta
from tracekit import doctor, reviewer, slack_approvals
from tracekit.policy2 import compile as pc
from tracekit.signer import pipeline


def chat(model, fp="fp_1"):
    """An OpenAI chat answer that names `model`."""
    return {"choices": [{"message": {"content": json.dumps({"decision": "approve", "reason": "ok"})}}],
            "model": model, "system_fingerprint": fp}


def judge(model, fp="fp_1", asked="gpt-4o"):
    _, _, ai = reviewer.judge(lambda tenant, view, name: chat(model, fp), "", {"approval_id": "a"}, True,
                              (asked, asked))
    return ai["answers"]


class TestPinned(unittest.TestCase):
    def test_a_dated_suffix_and_a_gemini_number_are_pinned_and_the_rest_are_not(self):
        for name in ("gpt-4o-2024-08-06", "claude-sonnet-4-5-20250929", "claude-opus-5-5", "models/claude-opus-5-5",
                     "gemini-1.5-pro-002", "gemini-2.0-flash-001", "models/gemini-2.0-flash-001"):
            self.assertTrue(reviewer.pinned(name), name)
        for name in ("gpt-4o", "gpt-4o-latest", "claude-opus-5-5-latest", "gemini-2.0-flash",
                     "gemini-2.0-flash-latest", "my-ft-v3", "gpt-4o-001", "", "gpt-4o-2024-08-06\n",
                     "claude-opus-5-5\n", "gpt-4o-\uff12\uff10\uff12\uff14-\uff10\uff18-\uff10\uff16",
                     "gemini-2.0-flash-\uff10\uff10\uff11"):
            self.assertFalse(reviewer.pinned(name), name)

    def test_a_mocked_answer_is_judged_by_the_model_it_names(self):
        """Ask for an alias. A snapshot in the answer decides; an echo, an unknown shape, is held. Ollama is not."""
        self.assertIsNone(pipeline.hold_alias(judge("gpt-4o-2024-08-06")))
        self.assertIsNone(pipeline.hold_alias(judge("claude-sonnet-4-5-20250929")))
        self.assertIsNone(pipeline.hold_alias(judge("claude-opus-5-5", asked="claude-opus-5-5")))
        self.assertIsNone(pipeline.hold_alias(judge("gemini-1.5-pro-002", asked="gemini-1.5-pro")))
        self.assertIsNone(pipeline.hold_alias(judge("gemini-2.0-flash-001", asked="gemini-2.0-flash")))
        self.assertEqual(pipeline.hold_alias(judge("gpt-4o")), "gpt-4o")
        self.assertEqual(pipeline.hold_alias(judge("my-ft-v3", asked="my-ft-v3")), "my-ft-v3")
        self.assertIsNone(pipeline.hold_alias(judge("gpt-4o"), allow_alias=True))
        self.assertIsNone(pipeline.hold_alias(judge("q", "ollama:sha256:" + "ab" * 32, asked="q")))
        self.assertEqual(pipeline.hold_alias([{"identity": "gpt-4o fp_ollama:abc"}]), "gpt-4o")
        self.assertEqual(pipeline.hold_alias([{"identity": "llama3 fp_x"}]), "llama3")
        self.assertEqual(pipeline.hold_alias([{"identity": "llama3"}]), "llama3")
        self.assertIsNone(pipeline.hold_alias([{"identity": "q ollama:sha256:" + "ab" * 32}]))
        self.assertIsNone(pipeline.hold_alias([{"identity": "ollama:sha256:" + "ab" * 32}]))
        # no readable name: missing, a fingerprint alone, a leading space. allow_alias does not let that through.
        for ident in (None, "fp_abc", " claude-opus-5-5"):
            answers = [{"model": "m", "decision": "approve", **({"identity": ident} if ident else {})}]
            self.assertEqual(pipeline.hold_alias(answers), "", ident)
            self.assertEqual(pipeline.hold_alias(answers, allow_alias=True), "", ident)
        self.assertIsNone(pipeline.hosted_name(None))
        self.assertIsNone(pipeline.hosted_name("fp_abc"))
        self.assertIsNone(pipeline.hosted_name(" claude-opus-5-5"))

    def test_allow_alias_must_be_a_boolean(self):
        self.assertFalse([e for e in pc._lint(ta.laptop(allow_alias=True), "p") if "allow_alias" in e])
        self.assertTrue(any("allow_alias must be true or false" in e
                            for e in pc._lint(ta.laptop(allow_alias="yes"), "p")))


def yaml(case, text):
    d = case.dir if hasattr(case, "dir") else ta.ts.tmpdir(case)
    key = os.path.join(d, "k")
    with open(key, "w") as f:
        f.write("sk-test\n")
    os.chmod(key, 0o600)
    path = os.path.join(d, "reviewer.yaml")
    with open(path, "w") as f:
        f.write("signer: /s.sock\nurl: https://api.openai.com/v1/chat/completions\nkey_file: k\n" + text)
    return path


def signer_yaml(reviewer_yaml, allow):
    """A signer.yaml whose policy extends the dev pack and sets approval_agent.allow_alias to `allow` (None: the key
    is absent). The same directory as reviewer.yaml, so doctor --config and a patched system signer.yaml share it."""
    d = os.path.dirname(reviewer_yaml)
    with open(os.path.join(d, "policy.yaml"), "w") as f:
        f.write(f"extends: {os.path.relpath(ta.DEV, d)}\napproval_agent:\n  mode: enforce\n"
                "  rules: [TK-SHELL-PARSE, TK-A062, TK-A025]\n  run: {clean: [secrets_access]}\n"
                + ("" if allow is None else f"  allow_alias: {'true' if allow else 'false'}\n"))
    path = os.path.join(d, "signer.yaml")
    with open(path, "w") as f:
        f.write(f"data_dir: {json.dumps(d)}\npolicy: policy.yaml\n")
    return path


def status_says(reviewer_yaml, signer):
    """What `tracekit reviewer status --config` prints for this reviewer.yaml when the system signer loads `signer`."""
    with mock.patch("tracekit.client.system_config", return_value={"signer": "/s.sock"}), \
            mock.patch("tracekit.install.V2_CONFIG", signer), \
            contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
        code = reviewer.main(["status", "--config", reviewer_yaml, "--signer", "/no/signer.sock"])
    return code, out.getvalue()


class TestAliasShown(unittest.TestCase):
    def test_doctor_and_status_read_allow_alias_from_the_policy(self):
        """The same reviewer.yaml. The policy's allow_alias decides what doctor and status say; reviewer.yaml has no key."""
        path = yaml(self, "model: my-ft-v3\n")
        off = signer_yaml(path, False)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, off)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("person at once", row["detail"])
        self.assertIn("claude-opus-5-5", row["fix"])
        self.assertIn("approval_agent.allow_alias: true in the policy", row["fix"])
        self.assertNotIn("reviewer.yaml", row["fix"])
        self.assertEqual(status_says(path, off), (2, row["detail"] + "\n"))
        on = signer_yaml(path, True)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, on)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "info")
        self.assertIn("allow_alias is on", row["detail"])
        self.assertEqual(status_says(path, on)[1], row["detail"] + "\n")
        dated = yaml(self, "model: gpt-4o-2024-08-06\n")
        row = {r["id"]: r for r in doctor.reviewer_checks(dated)}["D-REVIEWER-ALIAS"]
        self.assertEqual((row["status"], "fixed snapshot" in row["detail"]), ("ok", True))

    def test_reviewer_yaml_cannot_set_the_switch(self):
        path = yaml(self, "model: gpt-4o\nallow_alias: true\n")
        [row] = doctor.reviewer_checks(path)
        self.assertEqual((row["id"], row["status"]), ("D-REVIEWER-CONFIG", "fail"))

    def test_an_unreadable_policy_does_not_say_which_way_the_switch_is(self):
        path = yaml(self, "model: my-ft-v3\n")
        d = os.path.dirname(path)
        signer = os.path.join(d, "signer.yaml")
        with open(signer, "w") as f:
            f.write(f"data_dir: {json.dumps(d)}\npolicy: missing.yaml\n")
        row = {r["id"]: r for r in doctor.reviewer_checks(path, signer)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("couldn't be loaded", row["detail"])
        self.assertNotIn("person at once", row["detail"])
        self.assertNotIn("allow_alias is on", row["detail"])
        self.assertEqual(status_says(path, signer)[1], row["detail"] + "\n")

    def test_a_signer_yaml_that_is_not_a_mapping_warns(self):
        """load_config raises TypeError for a scalar document and for a non-string policy. That warns, it doesn't crash."""
        path = yaml(self, "model: my-ft-v3\n")
        d = os.path.dirname(path)
        signer = os.path.join(d, "signer.yaml")
        for text in ("true\n", "data_dir: .\npolicy: 5\n"):
            with open(signer, "w") as f:
                f.write(text)
            row = {r["id"]: r for r in doctor.reviewer_checks(path, signer)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "warn", text)
            self.assertIn("couldn't be loaded", row["detail"])
            self.assertEqual(status_says(path, signer)[1], row["detail"] + "\n")

    def test_an_openai_alias_and_a_claude_id_do_not_warn(self):
        """OpenAI answers gpt-4o with a dated snapshot, which decides. claude-opus-5-5 is the id Anthropic publishes."""
        for model in ("gpt-4o", "gpt-4o-mini", "gpt-5", "o3", "claude-opus-5-5"):
            path = yaml(self, f"model: {model}\n")
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "ok", (model, row["detail"]))
            self.assertNotIn("person at once", row["detail"])
        path = yaml(self, "model: gpt-4o-latest\n")
        row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")


def local_yaml(case, model):
    """reviewer.yaml for a loopback server that takes no key. Nothing is listening on port 9."""
    d = case.dir if hasattr(case, "dir") else ta.ts.tmpdir(case)
    path = os.path.join(d, "reviewer.yaml")
    with open(path, "w") as f:
        f.write("signer: /s.sock\nurl: http://127.0.0.1:9/v1/chat/completions\nmodel: " + model + "\n")
    return path


class TestLocalServer(unittest.TestCase):
    def test_a_loopback_server_that_is_not_ollama_warns_like_a_hosted_alias(self):
        """The signer holds llama3 with no digest. Doctor says ok only when /api/show returns one."""
        path = local_yaml(self, "llama3")
        digest = "ollama:sha256:" + "ab" * 32
        with mock.patch.object(reviewer, "show_digest", return_value=(None, True)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("person at once", row["detail"])
        with mock.patch.object(reviewer, "show_digest", return_value=(None, False)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("didn't answer", row["detail"])
        self.assertNotIn("person at once", row["detail"])
        with mock.patch.object(reviewer, "show_digest", return_value=(digest, True)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "ok")
        self.assertIn("/api/show digest", row["detail"])
        path = local_yaml(self, "gpt-4o")
        with mock.patch.object(reviewer, "show_digest", return_value=(None, True)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("person at once", row["detail"])


def answer(case, model, fp="fp_1"):
    """The reviewer's two yeses, the answer's model in the identity, as judge records a mocked chat answer."""
    case.precedent()
    aid, _ = case.ask()
    ident = f"{model} {fp}"
    ai = {"answers": [{"model": "gpt-4o", "decision": "approve", "identity": ident},
                      {"model": "gpt-4o", "decision": "approve", "identity": ident}]}
    return case.ai(aid, ai=ai)


class TestAliasDecides(ta.Case):
    def test_an_alias_the_answer_resolves_decides(self):
        self.assertTrue(reviewer.pinned("gpt-4o-2024-08-06"))
        self.assertEqual(answer(self, "gpt-4o-2024-08-06")["state"], "approved")

    def test_a_dated_snapshot_decides(self):
        self.assertTrue(reviewer.pinned("claude-sonnet-4-5-20250929"))
        self.assertEqual(answer(self, "claude-sonnet-4-5-20250929")["state"], "approved")

    def test_a_gemini_numbered_version_decides(self):
        self.assertTrue(reviewer.pinned("gemini-2.0-flash-001"))
        self.assertEqual(answer(self, "gemini-2.0-flash-001")["state"], "approved")

    def test_a_claude_id_with_no_date_decides(self):
        """The default and the documented reviewer.yaml: Anthropic answers claude-opus-5-5, with no dated id."""
        self.assertEqual(reviewer.DEFAULT_MODEL, "claude-opus-5-5")
        self.assertTrue(reviewer.pinned("claude-opus-5-5"))
        self.assertEqual(answer(self, "claude-opus-5-5")["state"], "approved")

    def test_an_echoed_alias_goes_to_a_person_at_once(self):
        out = answer(self, "gpt-4o")
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertEqual(self.s.log.agent["demoted"], {})
        self.sees("gpt-4o")

    def test_an_unknown_shape_goes_to_a_person_at_once(self):
        self.assertFalse(reviewer.pinned("my-ft-v3"))
        out = answer(self, "my-ft-v3")
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.sees("my-ft-v3")

    def test_an_answer_that_names_no_model_goes_to_a_person(self):
        for ident in (None, "fp_only", " claude-opus-5-5"):
            with self.subTest(ident):
                self.precedent()
                aid, _ = self.ask()
                one = {"model": "m", "decision": "approve", **({"identity": ident} if ident else {})}
                out = self.ai(aid, ai={"answers": [one, dict(one, model="n")]})
                self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
                self.sees("nothing")

    def test_an_ollama_digest_still_decides(self):
        self.assertIsNone(pipeline.hold_alias([{"identity": "q ollama:sha256:" + "ab" * 32}]))
        self.assertEqual(answer(self, "q", "ollama:sha256:" + "ab" * 32)["state"], "approved")

    def sees(self, named):
        """What a person is shown: the list a person asks for, and the Slack message the bridge would post."""
        reason = (f"the answer named {named}, not a fixed model: a person decides; name a fixed model or set "
                  "`approval_agent.allow_alias`")
        rows = self.s.call(ta.ALICE, "approval_list", {"for": "person", "state": "requested"})["approvals"]
        row = rows[-1]
        self.assertNotIn("agent", row)
        self.assertEqual(row["escalation"], {"by": "signer", "reason": reason})
        self.assertEqual(self.s.call(ta.REVIEWER, "approval_list", {"for": "agent", "state": "requested"})["approvals"],
                         [])
        got = self.s.call(ta.ALICE, "approval_get", {"approval_id": row["approval_id"]})
        text = slack_approvals.Bridge.blocks(got, "requested")[0]["text"]["text"]
        self.assertIn("Escalated to people by the signer: " + reason, text)
        self.s.sweep(wall=time.time() + ta.svc.AGENT_TIMEOUT_S + 1)
        self.assertEqual(self.s.log.approvals[row["approval_id"]]["escalation"]["reason"], reason)


class TestAllowAlias(ta.Case):
    policy = {"allow_alias": True}

    def test_the_opt_out_decides_and_doctor_and_status_say_it_is_on(self):
        self.assertEqual(answer(self, "gpt-4o")["state"], "approved")
        path = yaml(self, "model: my-ft-v3\n")
        on = signer_yaml(path, True)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, on)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "info")
        self.assertIn("allow_alias is on", row["detail"])
        self.assertIn("allow_alias is on", status_says(path, on)[1])

    def test_a_missing_name_still_goes_to_a_person(self):
        self.precedent()
        aid, _ = self.ask()
        one = {"model": "m", "decision": "approve"}
        out = self.ai(aid, ai={"answers": [one, dict(one, model="n")]})
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertIn("named nothing", self.s.log.approvals[aid]["escalation"]["reason"])


class TestPerRule(agents.Case):
    def test_a_per_rule_approver_is_not_held_for_an_alias(self):
        """approval.agent on a rule has no allow_alias. An unpinned name in its answer still decides."""
        aid, _ = self.ask()
        out = self.answer(agents.AGENT, aid, ai={"answers": [
            {"model": "m", "decision": "approve", "identity": "gpt-4o"},
            {"model": "m", "decision": "approve", "identity": "gpt-4o"}]})
        self.assertEqual(out["state"], "approved")
