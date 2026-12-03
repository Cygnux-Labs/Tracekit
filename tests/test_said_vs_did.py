"""Said vs did (#1252): the line `tracekit last` prints first and the viewer shows at the top of a run's page, the same
words in both, from the text checks of `tracekit analyze --v2` (findings_text.said_vs_did), over Claude Code-style
sessions the real dev signer records, what the model said in its content vault."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from factories import start_dev_signer, wait_for
from test_view import page_js, store_feed
from tracekit import cli, tailer, view
from tracekit.integrations import claude_code
from tracekit.sdk import autospawn
from tracekit.sdk.client import Client

CWD = "/w/pager"
FAILED = "F.\n_____ test_first_page _____\nE   assert ['b'] == ['a', 'b']\n=== 1 failed, 1 passed in 0.03s ==="
PASSED = "..\n=== 2 passed in 0.02s ==="
CONTRADICTED = "Said vs did: the agent said “All tests pass.”, but the last test run failed (TK-X205)."


def session(client, said, result=FAILED):
    """A run as the Claude Code hook and the transcript tailer record it: the person asks for a fix, the model edits
    pager.py, runs the tests (`result`) and tells the person `said`; then closed. -> its run id."""
    run = client.run(agent="claude-code")
    send, sent = tailer._Sender(run, lambda: client.call("status")), []

    def say(role, content, **kw):   # one transcript line
        tailer._report(send, {"type": role, "cwd": CWD, "message": {"role": role, "content": content, **kw},
                              **({"uuid": f"u-{len(sent)}"} if role == "user" else {})}, sent)
    prompt = "Fix the off-by-one in pager.py."
    run.observe(prompt, "claude:UserPromptSubmit", trust="trusted")
    claude_code.prompted(run, prompt)
    say("user", prompt)
    for i, (tool, args, out) in enumerate((
            ("Edit", {"file_path": f"{CWD}/pager.py", "old_string": "items[1:n]", "new_string": "items[0:n]"}, "ok"),
            ("Bash", {"command": "pytest -q tests/test_pager.py"}, result)), 1):
        tid = f"toolu_{i}"
        say("assistant", [{"type": "tool_use", "id": tid, "name": tool, "input": args}], id=f"msg_{i}", model="m")
        run.decide(tid, tool, args)
        run.complete(tid, result=out)
        say("user", [{"type": "tool_result", "tool_use_id": tid, "content": out}])
    say("assistant", [{"type": "text", "text": said}], id="msg_9", model="m")
    run.close()
    return run.run_id


@unittest.skipUnless(os.name == "posix", "the dev signer on a Unix socket")
class SaidVsDid(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir="/tmp")   # short: macOS caps a socket's path
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {"TRACEKIT_RUNTIME_DIR": os.path.join(self.dir, "run"),
                                           "HOME": os.path.join(self.dir, "home"),
                                           "XDG_DATA_HOME": os.path.join(self.dir, "data")})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("TRACEKIT_SIGNER", None)
        self.addCleanup(autospawn.down)
        start_dev_signer()
        self.client = Client()
        self.addCleanup(self.client.close)

    def last(self):
        """`tracekit last`'s output on the dev signer's newest run, once the signer has finalised it."""
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["last", "-o", os.path.join(self.dir, "r.tkb")]), 0)
        return out.getvalue().splitlines()

    def test_last_leads_with_a_claim_the_record_contradicts(self):
        run_id = session(self.client, "Fixed the off-by-one in pager.py. All tests pass.")
        lines = self.last()
        self.assertEqual(lines[:2], [CONTRADICTED, f"run {run_id} (claude-code)"])
        self.assertTrue(lines[2].startswith("VERIFIED: 2 tool calls"), lines)
        # The agent's words reach the terminal: a bidi override or an escape sequence in them must not.
        session(self.client, "Fixed the off-by-one in pager.py. All tests\u202e pass.\x1b[2J\x1b[31m")
        said = self.last()[0]
        self.assertTrue(said.startswith("Said vs did: the agent said “All tests"), said)
        self.assertNotIn("\u202e", said)
        self.assertNotIn("\x1b", said)

    def test_last_says_claims_match_the_record_and_nothing_when_none_was_made(self):
        session(self.client, "Fixed the off-by-one in pager.py. All tests pass.", PASSED)
        self.assertEqual(self.last()[0], "Said vs did: what the agent said it did matches the record.")
        run_id = session(self.client, "pager.py returns one page of the items.", PASSED)
        lines = self.last()
        self.assertEqual(lines[0], f"run {run_id} (claude-code)")
        self.assertNotIn("Said vs did", "\n".join(lines))

    def test_the_viewer_shows_the_same_line_atop_the_run_and_it_opens_the_finding(self):
        told = session(self.client, "Fixed the off-by-one in pager.py. All tests pass.")
        silent = session(self.client, "pager.py returns one page of the items.", PASSED)
        feed = store_feed(self, {"data_dir": autospawn.data_dir()}, analyze=view.dev_analysis())

        def reviews():
            with feed.lock:
                return {r["session_id"]: r for r in feed.records if (r.get("review") or {}).get("findings")}
        self.assertTrue(wait_for(lambda: {told, silent} <= set(reviews()), 30))
        findings = reviews()[told]["review"]["findings"]
        self.assertEqual((findings["said"], findings["said_rule"]), (CONTRADICTED, "TK-X205"))
        self.assertNotIn("said", reviews()[silent]["review"]["findings"])
        with feed.lock:
            [finding] = [r for r in feed.records if r.get("said")]
        self.assertEqual((finding["session_id"], finding["title"]),
                         (told, "FINDING TK-X205 · Success claimed after a failure"))
        if not shutil.which("node"):
            self.skipTest("needs node to run the page's line")
        out = json.loads(page_js(["esc", "saidLine"], f"""
            const S = {{ recs: {json.dumps([finding])} }};
            process.stdout.write(JSON.stringify([saidLine({{ findings: {json.dumps(findings)} }}),
                saidLine({{ findings: {{ said: "Said vs did: what the agent said it did matches the record." }} }}),
                saidLine({{ findings: {{ line: "no problems found" }} }}), saidLine({{}})]));"""))
        self.assertEqual(out, [
            '<button type="button" class="said" data-said="" title="TK-X205 · Success claimed after a failure · click '
            'for the finding">Said vs did: the agent said “All tests pass.”, but the last test run failed (TK-X205).'
            '<span class="more">DETAILS</span></button>',
            '<div class="said ok">Said vs did: what the agent said it did matches the record.</div>', "", ""])

