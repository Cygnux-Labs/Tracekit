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
from tracekit import cli, doctor, reviewer, slack_approvals
from tracekit.policy2 import compile as pc
from tracekit.signer import pipeline
from tracekit.signer.rpc_schema import RESPONSES, validate


def chat(model, fp="fp_1"):
    """An OpenAI chat answer that names `model`."""
    return {"choices": [{"message": {"content": json.dumps({"decision": "approve", "reason": "ok"})}}],
            "model": model, "system_fingerprint": fp}


def judge_fp():
    """A yes whose response names no model and whose fingerprint looks dated."""
    bare = {"choices": [{"message": {"content": json.dumps({"decision": "approve", "reason": "ok"})}}],
            "system_fingerprint": "x-20250101"}
    _, _, ai = reviewer.judge(lambda *a: bare, "", {"approval_id": "a"}, True, ("m", "m"))
    return ai["answers"]


def judge(model, fp="fp_1", asked="gpt-4o"):
    _, _, ai = reviewer.judge(lambda tenant, view, name: chat(model, fp), "", {"approval_id": "a"}, True,
                              (asked, asked))
    return ai["answers"]


class TestPinned(unittest.TestCase):
    def test_a_dated_suffix_and_a_gemini_number_are_pinned_and_the_rest_are_not(self):
        for name in ("gpt-4o-2024-08-06", "claude-sonnet-4-5-20250929", "claude-opus-5-5", "models/claude-opus-5-5",
                     "claude-sonnet-4-6", "claude-opus-5", "claude-fable-5-2", "claude-haiku-5-5", "claude-mythos-5",
                     "gemini-1.5-pro-002", "gemini-2.0-flash-001", "models/gemini-2.0-flash-001"):
            self.assertTrue(reviewer.fixed_model(name), name)
        for name in ("gpt-4o", "gpt-4o-latest", "claude-opus-5-5-latest", "claude-sonnet-4-5", "claude-opus-4-5",
                     "claude-haiku-4-5", "anthropic/claude-sonnet-4.5", "claude-2", "claude-best",
                     "claude-\u017fonnet-5-5", "CLAUDE-OPUS-5-5", "gemini-2.0-flash",
                     "gemini-2.0-flash-latest", "my-ft-v3", "gpt-4o-001", "", "gpt-4o-2024-08-06\n",
                     "claude-opus-5-5\n", "gpt-4o-\uff12\uff10\uff12\uff14-\uff10\uff18-\uff10\uff16",
                     "gemini-2.0-flash-\uff10\uff10\uff11"):
            self.assertFalse(reviewer.fixed_model(name), name)

    def test_a_mocked_answer_is_judged_by_the_model_it_names(self):
        """Ask for an alias. A snapshot in the answer decides; an echo, an unknown shape, is held. Ollama is not."""
        self.assertIsNone(pipeline.hold_alias(judge("gpt-4o-2024-08-06")))
        self.assertIsNone(pipeline.hold_alias(judge("claude-sonnet-4-5-20250929")))
        self.assertIsNone(pipeline.hold_alias(judge("claude-opus-5-5", asked="claude-opus-5-5")))
        for name in ("claude-sonnet-4-5", "claude-opus-4-5", "claude-haiku-4-5", "anthropic/claude-sonnet-4.5",
                     "claude-2", "claude-best", "claude-\u017fonnet-5-5", "CLAUDE-OPUS-5-5"):
            self.assertEqual(pipeline.hold_alias([{"identity": name}]), name, name)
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
        # a fingerprint is not a model name, even one that looks dated. The model field still is.
        bare = {"system_fingerprint": "x-20250101"}
        self.assertIsNone(reviewer.identity(bare))
        self.assertIsNone(reviewer.identity({"model": "", "system_fingerprint": "x-20250101"}))
        self.assertEqual(reviewer.identity({"model": "gpt-4o-2024-08-06", "system_fingerprint": "x-20250101"}),
                         "gpt-4o-2024-08-06 x-20250101")
        self.assertEqual(pipeline.hosted_name("gpt-4o-2024-08-06 x-20250101"), "gpt-4o-2024-08-06")
        self.assertEqual(pipeline.hold_alias(judge_fp()), "")
        reason = pipeline.alias_hold_reason("gpt-4o")
        self.assertEqual((pipeline.alias_held(reason), pipeline.alias_name(reason)), (True, "gpt-4o"))
        self.assertFalse(pipeline.alias_held(pipeline.CHANGED))
        self.assertEqual(pipeline.alias_name(pipeline.alias_hold_reason("")), "nothing")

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


class TestAliasShown(unittest.TestCase):
    def test_doctor_reads_allow_alias_from_the_policy(self):
        """The same reviewer.yaml. The policy's allow_alias decides what doctor says; reviewer.yaml has no key.
        With it on, the info row is listed without --verbose. The signer's status reports the switch."""
        path = yaml(self, "model: my-ft-v3\n")
        off = signer_yaml(path, False)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, off)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("person at once", row["detail"])
        self.assertIn("claude-opus-5-5", row["fix"])
        self.assertIn("approval_agent.allow_alias: true in the policy", row["fix"])
        self.assertNotIn("reviewer.yaml", row["fix"])
        on = signer_yaml(path, True)
        checks = doctor.reviewer_checks(path, on)
        row = {r["id"]: r for r in checks}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "info")
        self.assertIn("allow_alias is on", row["detail"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            doctor.report(checks)
        self.assertIn("allow_alias is on", out.getvalue())
        self.assertIn("D-REVIEWER-ALIAS", out.getvalue())
        dated = yaml(self, "model: gpt-4o-2024-08-06\n")
        row = {r["id"]: r for r in doctor.reviewer_checks(dated)}["D-REVIEWER-ALIAS"]
        self.assertEqual((row["status"], "is a fixed snapshot" in row["detail"]), ("ok", True))

    def test_status_takes_no_config(self):
        with self.assertRaises(SystemExit) as cm:
            reviewer.main(["status", "--config", "reviewer.yaml"])
        self.assertEqual(cm.exception.code, 2)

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

    def test_an_openai_alias_and_a_claude_id_do_not_warn(self):
        """OpenAI answers gpt-4o with a dated snapshot, which decides. claude-opus-5-5 is the id Anthropic publishes."""
        for model in ("gpt-4o", "gpt-4o-mini", "gpt-5", "o3", "claude-opus-5-5", "claude-sonnet-4-6"):
            path = yaml(self, f"model: {model}\n")
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "ok", (model, row["detail"]))
            self.assertNotIn("person at once", row["detail"])
        for model in ("claude-sonnet-4-5", "claude-opus-4-5", "claude-haiku-4-5", "anthropic/claude-sonnet-4.5",
                      "claude-2", "claude-best"):
            path = yaml(self, f"model: {model}\n")
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "warn", (model, row["detail"]))
            self.assertNotIn("is a fixed snapshot", row["detail"])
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

    def test_a_loopback_name_that_looks_fixed_warns_without_an_ollama_digest(self):
        """vLLM or LM Studio can serve a dated name or a Claude id. Doctor warns unless /api/show returns a digest."""
        digest = "ollama:sha256:" + "ab" * 32
        for model in ("claude-opus-5-5", "gpt-4o-2024-08-06"):
            path = local_yaml(self, model)
            with mock.patch.object(reviewer, "show_digest", return_value=(None, True)):
                row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "warn", (model, row["detail"]))
            self.assertIn("person at once", row["detail"])
            with mock.patch.object(reviewer, "show_digest", return_value=(digest, True)):
                row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "ok", model)
            self.assertIn("/api/show digest", row["detail"])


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
        self.assertTrue(reviewer.fixed_model("gpt-4o-2024-08-06"))
        self.assertEqual(answer(self, "gpt-4o-2024-08-06")["state"], "approved")

    def test_a_dated_snapshot_decides(self):
        self.assertTrue(reviewer.fixed_model("claude-sonnet-4-5-20250929"))
        self.assertEqual(answer(self, "claude-sonnet-4-5-20250929")["state"], "approved")

    def test_a_gemini_numbered_version_decides(self):
        self.assertTrue(reviewer.fixed_model("gemini-2.0-flash-001"))
        self.assertEqual(answer(self, "gemini-2.0-flash-001")["state"], "approved")

    def test_a_claude_id_with_no_date_decides(self):
        """The default and the documented reviewer.yaml: claude-opus-5-5 is the snapshot Anthropic publishes."""
        self.assertEqual(reviewer.DEFAULT_MODEL, "claude-opus-5-5")
        self.assertTrue(reviewer.fixed_model("claude-opus-5-5"))
        self.assertEqual(answer(self, "claude-opus-5-5")["state"], "approved")

    def test_a_claude_alias_of_a_dated_id_goes_to_a_person(self):
        self.assertFalse(reviewer.fixed_model("claude-sonnet-4-5"))
        out = answer(self, "claude-sonnet-4-5")
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.sees("claude-sonnet-4-5")

    def test_an_echoed_alias_goes_to_a_person_at_once(self):
        out = answer(self, "gpt-4o")
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertEqual(self.s.log.agent["demoted"], {})
        self.sees("gpt-4o")

    def test_the_held_answer_is_a_suggestion_and_an_escalation_and_it_counts(self):
        """The suggestion keeps who answered and what they said; the escalation is the signer's, written with it.
        A person's later answer counts toward agreement, and status lists the answer it held."""
        self.precedent()
        aid, _ = self.ask()
        ident = "gpt-4o fp_1"
        ai = {"answers": [{"model": "gpt-4o", "decision": "approve", "identity": ident},
                          {"model": "gpt-4o", "decision": "approve", "identity": ident}]}
        out = self.ai(aid, ai=ai, reason="the mirror people use")
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        recs = [e for e in (r["event"] for r in ta.ts.records(self.dir))
                if e["data"].get("approval_id") == aid and e["type"] in ("approval.suggested", "approval.escalated")]
        self.assertEqual([e["type"] for e in recs], ["approval.suggested", "approval.escalated"])
        sug, esc = (e["data"] for e in recs)
        self.assertLess(recs[0]["seq"], recs[1]["seq"])
        self.assertEqual(sug["approver_identity"]["subject"], ta.REVIEWER.subject)
        self.assertEqual((sug["asserted"]["model"], sug["asserted"]["attested"]), ("m-a", False))
        self.assertEqual(sug["reason"], "the mirror people use")
        self.assertEqual([a["identity"] for a in sug["relied_on"]["answers"]], [ident, ident])
        self.assertEqual((esc["by"], "gpt-4o" in esc["reason"]), ("signer", True))
        self.person(aid)
        st = self.s.call(ta.ALICE, "approver", {"action": "status"})
        self.assertEqual(validate(RESPONSES["approver"], st), [])
        self.assertFalse(st["allow_alias"])
        self.assertEqual(st["agreement"], [{"rule": "TK-A025", "agreed": 1, "of": 1,
                                            "recent": {"agreed": 1, "of": 1}}])
        [held] = [h for h in st["held"] if h["approval_id"] == aid]
        self.assertEqual((held["by"], held["decision"], held["reason"]),
                         (f"uid:{ta.REVIEWER.subject}", "approve", "the mirror people use"))
        self.assertEqual(held["answers"][0]["identity"], ident)
        text = "\n".join(reviewer.status_lines(st))
        self.assertIn("allow_alias is off", text)
        self.assertIn(aid, text)
        # the list is the suggestion whose mode is still enforce, not the escalation sentence
        self.s.log.approvals[aid]["escalation"]["reason"] = "reworded"
        again = self.s.call(ta.ALICE, "approver", {"action": "status"})
        self.assertIn(aid, [h["approval_id"] for h in again["held"]])

    def test_an_unknown_shape_goes_to_a_person_at_once(self):
        self.assertFalse(reviewer.fixed_model("my-ft-v3"))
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
        self.assertIn("Escalated to people by the signer: " + json.dumps(reason, ensure_ascii=False), text)
        self.s.sweep(wall=time.time() + ta.svc.AGENT_TIMEOUT_S + 1)
        self.assertEqual(self.s.log.approvals[row["approval_id"]]["escalation"]["reason"], reason)


class TestAliasAfterTheWait(ta.Case):
    """person_wait_s decides when an agent may answer. After it, an echoed alias still cannot decide."""
    WAIT = 2
    approvals = dict(ta.Case.approvals, person_wait_s=WAIT)

    def test_an_echoed_alias_after_the_wait_still_cannot_decide(self):
        """Two answers with the same identity, once the wait has passed: the hold stays with a person."""
        self.precedent()
        aid, _ = self.ask()
        ident = "gpt-4o fp_1"
        ai = {"answers": [{"model": "gpt-4o", "decision": "approve", "identity": ident},
                          {"model": "gpt-4o", "decision": "approve", "identity": ident}]}
        time.sleep(self.WAIT + 0.1)
        out = self.ai(aid, ai=ai)
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertEqual(self.s.log.approvals[aid]["escalation"]["reason"], pipeline.alias_hold_reason("gpt-4o"))
        people = self.s.call(ta.ALICE, "approval_list", {"for": "person", "state": "requested"})["approvals"]
        agents = self.s.call(ta.REVIEWER, "approval_list", {"for": "agent", "state": "requested"})["approvals"]
        self.assertIn(aid, [r["approval_id"] for r in people])
        self.assertEqual(agents, [])


class TestAllowAlias(ta.Case):
    policy = {"allow_alias": True}

    def test_the_opt_out_decides_and_doctor_and_status_say_it_is_on(self):
        self.assertEqual(answer(self, "gpt-4o")["state"], "approved")
        path = yaml(self, "model: my-ft-v3\n")
        on = signer_yaml(path, True)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, on)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "info")
        self.assertIn("allow_alias is on", row["detail"])
        st = self.s.call(ta.ALICE, "approver", {"action": "status"})
        self.assertTrue(st["allow_alias"])
        self.assertEqual(st["held"], [])
        self.assertIn("allow_alias is on", "\n".join(reviewer.status_lines(st)))

    def test_a_missing_name_still_goes_to_a_person(self):
        self.precedent()
        aid, _ = self.ask()
        one = {"model": "m", "decision": "approve"}
        out = self.ai(aid, ai={"answers": [one, dict(one, model="n")]})
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertIn("named nothing", self.s.log.approvals[aid]["escalation"]["reason"])


class TestHeldRecord(ta.Case):
    def test_a_held_suggestion_is_shadow_names_the_model_and_leaves_the_rule_unpinned(self):
        """The signed suggestion is mode shadow, demoted names the model, and the rule is not pinned. show says a
        person decides because of the name, not that the rule went to shadow."""
        self.precedent()
        aid, _ = self.ask()
        ident = "gpt-4o fp_1"
        ai = {"answers": [{"model": "gpt-4o", "decision": "approve", "identity": ident},
                          {"model": "gpt-4o", "decision": "approve", "identity": ident}]}
        out = self.ai(aid, ai=ai)
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        [sug] = [e["data"] for e in (r["event"] for r in ta.ts.records(self.dir))
                 if e["data"].get("approval_id") == aid and e["type"] == "approval.suggested"]
        self.assertEqual(sug["relied_on"]["mode"], "shadow")
        self.assertEqual(sug["relied_on"]["demoted"], pipeline.alias_hold_reason("gpt-4o"))
        self.assertIn("gpt-4o", sug["relied_on"]["demoted"])
        self.assertNotIn("default\0TK-A025", self.s.log.agent["pins"])
        self.assertEqual(self.s.log.agent["demoted"], {})
        self.assertEqual(self.s.log.approvals[aid].get("suggestion_mode"), "enforce")
        text = "\n".join(cli._ai_lines(self.s.call(ta.ALICE, "approval_get", {"approval_id": aid})))
        self.assertIn("the AI reviewer suggested approving it; its answer named gpt-4o, not a fixed model, "
                      "so a person decides", text)
        self.assertNotIn("it only suggests for this rule now", text)

    def test_a_yes_that_names_only_a_fingerprint_goes_to_a_person(self):
        self.precedent()
        aid, _ = self.ask()
        out = self.ai(aid, ai={"answers": judge_fp()})
        self.assertEqual((out["state"], out.get("escalated")), ("requested", True))
        self.assertIn("named nothing", self.s.log.approvals[aid]["escalation"]["reason"])
        self.assertNotIn("default\0TK-A025", self.s.log.agent["pins"])
        self.assertEqual(self.s.log.agent["demoted"], {})

    def test_a_reject_that_names_no_model_decides(self):
        """A no fails closed: a fingerprint with no model does not hold it for a person."""
        no = {"choices": [{"message": {"content": json.dumps({"decision": "reject", "reason": "no"})}}],
              "system_fingerprint": "x-20250101"}
        _, _, ai = reviewer.judge(lambda *a: no, "", {"approval_id": "a"}, True, ("m", "m"))
        self.assertNotIn("identity", ai["answers"][0])
        self.precedent()
        aid, _ = self.ask()
        out = self.ai(aid, "reject", ai=ai)
        self.assertEqual((out["state"], out.get("escalated")), ("rejected", None))


class TestPerRule(agents.Case):
    def test_a_per_rule_approver_is_not_held_for_an_alias(self):
        """approval.agent on a rule has no allow_alias. An unpinned name in its answer still decides."""
        aid, _ = self.ask()
        out = self.answer(agents.AGENT, aid, ai={"answers": [
            {"model": "m", "decision": "approve", "identity": "gpt-4o"},
            {"model": "m", "decision": "approve", "identity": "gpt-4o"}]})
        self.assertEqual(out["state"], "approved")
