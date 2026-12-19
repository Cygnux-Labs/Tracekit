"""`tracekit export --html`: one verified run as a single offline HTML page, private by default (#1348)."""
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from factories import wait_for  # noqa: E402
from test_signer_service import tmpdir  # noqa: E402
from tracekit import cli, run_page, view  # noqa: E402
from tracekit.sdk.client import Client  # noqa: E402
from tracekit.signer import service as svc  # noqa: E402

# what a person or the agent wrote: none of it may be in the default page
MARKERS = {"command": "LEAKMARK-cmd", "path": "LEAKMARK-path", "prompt": "LEAKMARK-prompt",
           "reason": "LEAKMARK-reason", "constraint": "LEAKMARK-constraint", "file": "LEAKMARK-file"}
POLICY = f"""description: export html test
ask:
  - {{id: T-PAY, tool: pay, pattern: '^', reason: paying money {MARKERS['reason']}}}
flag:
  - {{id: T-NET, tool: Bash, pattern: curl, reason: reaching the network {MARKERS['reason']}}}
"""
EVIL_TOOL = "<img src=x onerror=alert(1)>"


class ExportHtml(unittest.TestCase):
    """A real signer's store with one closed run: a prompt, calls whose arguments carry markers, a hold approved, a
    workspace change, a constraint and a tool whose name is markup."""

    def setUp(self):
        for name in ("TICK_S", "CHECKPOINT_S", "CHECKPOINT_MIN_S"):
            p = mock.patch.object(svc, name, 0.05)
            p.start()
            self.addCleanup(p.stop)
        self.dir = d = tmpdir(self)
        with open(os.path.join(d, "policy.yaml"), "w") as f:
            f.write(POLICY)
        self.cfg = {"data_dir": os.path.join(d, "data"), "socket": os.path.join(d, "s.sock"), "grace_s": 0,
                    "approvals": {"self_approval": "allow"}, "policy": os.path.join(d, "policy.yaml"),
                    **svc.dev_content()}
        self.service = svc.open_service(self.cfg)
        servers = svc.serve(self.cfg, self.service)
        client = Client(self.cfg["socket"])
        run = client.run(agent="claude-code")
        run.observe(f"fix the build {MARKERS['prompt']}", "claude-code" + "\x3aUserPromptSubmit", trust="trusted")
        run.decide("c1", "Bash", {"command": f"curl -s https://example.com/{MARKERS['command']}"})
        run.complete("c1")
        run.decide("c2", "Read", {"file_path": f"/home/me/{MARKERS['path']}/notes.md"})
        run.complete("c2")
        run.decide("c3", EVIL_TOOL, {"x": 1})
        run.complete("c3")
        self.assertEqual(run.decide("c4", "pay", {"cents": 5})["decision"], "ask")
        aid = run.call("approval_request", tool_call_id="c4")["approval_id"]
        client.call("approval_decide", {"approval_id": aid, "decision": "approve"})
        run.call("observe_workspace", tool_call_id="c1", scan="git",
                 changes=[{"op": "created", "path": f"src/{MARKERS['file']}.py", "size": 3}])
        run.call("constraint_add", constraint={"kind": "keep_away", "object": f"{MARKERS['constraint']}.env"})
        run.close()
        self.run_id = run.run_id
        storage = self.service.log.storage
        self.assertTrue(wait_for(lambda: list(storage.iter_run("default", run.run_id))[-1]["event"]["type"] ==
                                 "run.final" and (storage.checkpoint_latest() or (0,))[0] == storage.tree.size, 20))
        client.close()
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        self.service.close()

    def export(self, *args):
        out, err = io.StringIO(), io.StringIO()
        self.bundle, self.html = os.path.join(self.dir, "run.tkb"), os.path.join(self.dir, "run.html")
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["export", "--v2", "--data-dir", self.cfg["data_dir"], "--run", self.run_id,
                             "-o", self.bundle, "--html", self.html, *args])
        with open(self.html, encoding="utf-8") as f:
            return code, f.read(), out.getvalue() + err.getvalue()

    def records(self):
        with open(os.path.join(self.cfg["data_dir"], "store", "records.jsonl"), encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_the_default_page_holds_none_of_what_a_person_or_the_agent_wrote(self):
        code, page, said = self.export()
        self.assertEqual(code, 0, said)
        for what, marker in MARKERS.items():
            self.assertNotIn(marker, page, what)
        self.assertIn("VERIFIED", page)
        self.assertIn("<code>Bash</code>", page)
        self.assertIn("a person", page)
        self.assertIn("it will not show: prompts, commands, file paths", said)
        self.assertIn("run.tkb holds the signed records, which can include file paths", said)

    def approver(self):
        """The approver as the page would name it (view._who of the signed identity)."""
        [d] = [r["event"]["data"] for r in self.records() if r["event"]["type"] == "approval"]
        return view._who(d["approver_identity"]) if d.get("approver_identity") else d["approver"]

    @unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "the content vault is read over a Unix socket")
    def test_the_approver_is_named_only_with_content(self):
        name = self.approver()
        _, page, _ = self.export()
        self.assertNotIn(run_page.esc(name), page)
        _, page, _ = self.export("--content")
        self.assertIn(f"<td>{run_page.esc(name)}</td>", page)   # the check above can fail

    def test_the_page_opens_with_one_sentence_and_says_what_it_checked_against(self):
        _, page, _ = self.export()
        self.assertIn("<p class=lead>claude-code made 4 tool calls in this run, 1 of them held for an answer, and its "
                      "signed record checks out: nothing in it changed after signing.</p>", page)
        self.assertIn("<table class=kv><tr><th>check</th><th>result</th></tr><tr><td>integrity</td><td><span class=ok>VERIFIED</span>",
                      page)
        self.assertRegex(page, r"<td>checked against</td><td>the log key this store holds \(SHA-256 <code>[0-9a-f]{64}"
                               r"</code>\): the records match it")
        self.assertIn("NOT PROOF AGAINST THE AGENT", page)   # the verifier's own line for a same-user signer

    def test_an_open_run_is_amber_not_red(self):
        rep = mock.Mock(log_fingerprint=None, assurance="dev", isolation={}, boxed=(0, []), anchoring=None, checks=[])
        review = {"agent": "a", "first_ts": "t0", "last_ts": "t1", "state": "open", "records": 2, "holds": {},
                  "integrity": "VERIFIED TO HEAD 2 (open)", "assurance": "dev", "gaps": {}, "incidents": [],
                  "constraints": [], "coverage": None}
        with mock.patch.object(run_page.view, "review", return_value=review):
            page = run_page.page("r1", [{"event": {"type": "run.start"}}], rep, 0, "b.tkb", "0" * 64)
        self.assertIn("<span class=warn>VERIFIED TO HEAD 2 (open)</span>", page)
        self.assertIn("checks out so far: the run had not ended", page)

    def test_the_verdict_table_fits_a_390px_screen(self):
        _, page, _ = self.export()
        # long words (the SHA-256, the key's fingerprint) wrap inside their cell instead of widening the table
        self.assertIn("overflow-wrap:anywhere", page)
        self.assertIn("@media (max-width:480px)", page)

    def test_the_page_opens_with_no_network_request(self):
        _, page, _ = self.export()
        # nothing that loads: a URL may appear as text (the witnesses link), never as something fetched
        self.assertIsNone(re.search(r"\bsrc=|\bhref=|@import|url\(|<script|<link|<img|<iframe", page.replace(
            run_page.esc(EVIL_TOOL), "")), page)
        self.assertIn("default-src 'none'", page)

    def test_a_tool_name_that_is_markup_is_escaped(self):
        _, page, _ = self.export()
        self.assertNotIn(EVIL_TOOL, page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)

    def test_the_page_names_the_bundle_it_was_built_from(self):
        _, page, _ = self.export()
        with open(self.bundle, "rb") as f:
            self.assertIn(hashlib.sha256(f.read()).hexdigest(), page)
        self.assertIn("tracekit verify run.tkb --trust trust.json --strict", page)

    @unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "the content vault is read over a Unix socket")
    def test_content_adds_the_calls_arguments_and_each_read_is_signed(self):
        before = sum(r["event"]["type"] == "content.accessed" for r in self.records())
        code, page, said = self.export("--content")
        self.assertEqual(code, 0, said)
        for what in ("command", "path", "file"):
            self.assertIn(MARKERS[what], page, what)
        self.assertGreater(sum(r["event"]["type"] == "content.accessed" for r in self.records()), before)
        self.assertIn("each call's arguments", said)

    @pytest.mark.unverified_bundles
    def test_a_run_with_an_edited_record_gets_a_failed_page_and_nothing_else(self):
        path = os.path.join(self.cfg["data_dir"], "store", "records.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        [i] = [n for n, line in enumerate(lines) if json.loads(line)["event"]["run_id"] == self.run_id
               and json.loads(line)["event"]["type"] == "tool.result"][:1]
        rec = json.loads(lines[i])
        rec["event"]["ts"] = "2001-01-01T00:00:00.000000Z"
        lines[i] = json.dumps(rec, separators=(",", ":"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        code, page, said = self.export()
        self.assertEqual(code, 1, said)
        self.assertIn("FAILED", page)
        self.assertNotIn("will show", said)   # nothing of the run is disclosed, so no disclosure
        self.assertNotIn("Bash", page)
        for marker in MARKERS.values():
            self.assertNotIn(marker, page)

    def test_with_json_stdout_is_only_the_json_object(self):
        self.bundle, self.html = os.path.join(self.dir, "run.tkb"), os.path.join(self.dir, "run.html")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.main(["export", "--v2", "--data-dir", self.cfg["data_dir"], "--run", self.run_id, "-o", self.bundle,
                      "--html", self.html, "--json"])
        got = json.loads(out.getvalue())
        self.assertEqual((got["html"], got["html_verified"]), (self.html, True))
        self.assertIn("run.html will show", err.getvalue())

    def test_html_needs_one_run(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["export", "--v2", "--data-dir", self.cfg["data_dir"], "--run-set",
                                       "--html", "x.html"]), 2)
            self.assertEqual(cli.main(["export", "--v2", "--run", "r", "--content"]), 2)
        self.assertIn("--content goes with --html", err.getvalue())


if __name__ == "__main__":
    unittest.main()
