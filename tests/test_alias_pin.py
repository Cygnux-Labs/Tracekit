"""A hosted answer whose model name is not a fixed snapshot only suggests (issue 1177). Mocked answers, no API key."""
import contextlib
import io
import json
import os
import unittest
from unittest import mock

import test_approver as ta
from tracekit import doctor, reviewer
from tracekit.policy2 import compile as pc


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
        for name in ("gpt-4o-2024-08-06", "claude-sonnet-4-5-20250929", "gemini-1.5-pro-002",
                     "gemini-2.0-flash-001", "models/gemini-2.0-flash-001"):
            self.assertTrue(reviewer.pinned(name), name)
        for name in ("gpt-4o", "gpt-4o-latest", "claude-opus-5-5", "gemini-2.0-flash", "gemini-2.0-flash-latest",
                     "my-ft-v3", "gpt-4o-001", ""):
            self.assertFalse(reviewer.pinned(name), name)

    def test_a_mocked_answer_is_judged_by_the_model_it_names(self):
        """Ask for an alias. A snapshot in the answer decides; an echo, an unknown shape, is held. Ollama is not."""
        self.assertFalse(reviewer.hold_alias(judge("gpt-4o-2024-08-06")))
        self.assertFalse(reviewer.hold_alias(judge("claude-sonnet-4-5-20250929")))
        self.assertFalse(reviewer.hold_alias(judge("gemini-1.5-pro-002", asked="gemini-1.5-pro")))
        self.assertFalse(reviewer.hold_alias(judge("gemini-2.0-flash-001", asked="gemini-2.0-flash")))
        self.assertTrue(reviewer.hold_alias(judge("gpt-4o")))
        self.assertTrue(reviewer.hold_alias(judge("my-ft-v3", asked="my-ft-v3")))
        self.assertFalse(reviewer.hold_alias(judge("gpt-4o"), allow_alias=True))
        self.assertFalse(reviewer.hold_alias(judge("q", "ollama:sha256:" + "ab" * 32, asked="q")))
        self.assertTrue(reviewer.hold_alias([{"identity": "gpt-4o fp_ollama:abc"}]))
        self.assertTrue(reviewer.hold_alias([{"identity": "llama3 fp_x"}]))
        self.assertTrue(reviewer.hold_alias([{"identity": "llama3"}]))
        self.assertFalse(reviewer.hold_alias([{"identity": "q ollama:sha256:" + "ab" * 32}]))
        self.assertFalse(reviewer.hold_alias([{"identity": "ollama:sha256:" + "ab" * 32}]))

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
        path = yaml(self, "model: gpt-4o\n")
        off = signer_yaml(path, False)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, off)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("only suggests", row["detail"])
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
        path = yaml(self, "model: gpt-4o\n")
        d = os.path.dirname(path)
        signer = os.path.join(d, "signer.yaml")
        with open(signer, "w") as f:
            f.write(f"data_dir: {json.dumps(d)}\npolicy: missing.yaml\n")
        row = {r["id"]: r for r in doctor.reviewer_checks(path, signer)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("couldn't be loaded", row["detail"])
        self.assertNotIn("only suggests", row["detail"])
        self.assertNotIn("allow_alias is on", row["detail"])
        self.assertEqual(status_says(path, signer)[1], row["detail"] + "\n")

    def test_a_signer_yaml_that_is_not_a_mapping_warns(self):
        """load_config raises TypeError for a scalar document and for a non-string policy. That warns, it doesn't crash."""
        path = yaml(self, "model: gpt-4o\n")
        d = os.path.dirname(path)
        signer = os.path.join(d, "signer.yaml")
        for text in ("true\n", "data_dir: .\npolicy: 5\n"):
            with open(signer, "w") as f:
                f.write(text)
            row = {r["id"]: r for r in doctor.reviewer_checks(path, signer)}["D-REVIEWER-ALIAS"]
            self.assertEqual(row["status"], "warn", text)
            self.assertIn("couldn't be loaded", row["detail"])
            self.assertEqual(status_says(path, signer)[1], row["detail"] + "\n")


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
        self.assertIn("only suggests", row["detail"])
        with mock.patch.object(reviewer, "show_digest", return_value=(None, False)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "warn")
        self.assertIn("didn't answer", row["detail"])
        self.assertNotIn("only suggests", row["detail"])
        with mock.patch.object(reviewer, "show_digest", return_value=(digest, True)):
            row = {r["id"]: r for r in doctor.reviewer_checks(path)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "ok")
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
        self.assertTrue(reviewer.pinned("gpt-4o-2024-08-06"))
        self.assertEqual(answer(self, "gpt-4o-2024-08-06")["state"], "approved")

    def test_a_dated_snapshot_decides(self):
        self.assertTrue(reviewer.pinned("claude-sonnet-4-5-20250929"))
        self.assertEqual(answer(self, "claude-sonnet-4-5-20250929")["state"], "approved")

    def test_a_gemini_numbered_version_decides(self):
        self.assertTrue(reviewer.pinned("gemini-2.0-flash-001"))
        self.assertEqual(answer(self, "gemini-2.0-flash-001")["state"], "approved")

    def test_an_echoed_alias_only_suggests(self):
        out = answer(self, "gpt-4o")
        self.assertEqual((out["state"], out.get("suggested")), ("requested", True))
        self.assertEqual(self.s.log.agent["demoted"], {})

    def test_an_unknown_shape_only_suggests(self):
        self.assertFalse(reviewer.pinned("my-ft-v3"))
        out = answer(self, "my-ft-v3")
        self.assertEqual((out["state"], out.get("suggested")), ("requested", True))

    def test_an_ollama_digest_still_decides(self):
        self.assertFalse(reviewer.hold_alias([{"identity": "q ollama:sha256:" + "ab" * 32}]))
        self.assertEqual(answer(self, "q", "ollama:sha256:" + "ab" * 32)["state"], "approved")


class TestAllowAlias(ta.Case):
    policy = {"allow_alias": True}

    def test_the_opt_out_decides_and_doctor_and_status_say_it_is_on(self):
        self.assertEqual(answer(self, "gpt-4o")["state"], "approved")
        path = yaml(self, "model: gpt-4o\n")
        on = signer_yaml(path, True)
        row = {r["id"]: r for r in doctor.reviewer_checks(path, on)}["D-REVIEWER-ALIAS"]
        self.assertEqual(row["status"], "info")
        self.assertIn("allow_alias is on", row["detail"])
        self.assertIn("allow_alias is on", status_says(path, on)[1])
