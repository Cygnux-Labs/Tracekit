"""A standing check for the false ask a single call can't show: after a session reads a secret (a plain `Read .env`),
the ordinary sends that follow it (a search, a docs fetch, a push to a feature branch, `gh pr create`, a GitHub API
read) are neither asked nor denied on the dev and server packs, in that session and in the next one, since the label
the read sets lasts an hour and carries over. tests/test_posture_ordinary.py runs each ordinary command alone, where no
label is set."""
import os
import shutil
import tempfile
import unittest

import pytest

from tracekit import demo_server
from tracekit.sdk.client import Client, result_field
from tracekit.signer.service import DEFAULT_POLICY, SignerService, load_policy

pytestmark = pytest.mark.posture

READ = [("r1", "Read", {"file_path": "/work/app/.env"})]
SENDS = [("c1", "WebSearch", {"query": "django settings DATABASE_URL format"}),
         ("c2", "WebFetch", {"url": "https://docs.djangoproject.com/en/5.0/ref/settings/", "prompt": "db settings"}),
         ("c3", "Bash", {"command": "npm install"}),
         ("c4", "Bash", {"command": "pip install requests"}),
         ("c5", "Bash", {"command": "git fetch origin"}),
         ("c6", "Bash", {"command": "git pull"}),
         ("c7", "Bash", {"command": "git push origin feature-x"}),
         ("c8", "Bash", {"command": "gh pr create --title fix --body 'fix db url'"}),
         ("c9", "Bash", {"command": "curl -s https://api.github.com/repos/o/r"}),
         ("c10", "Bash", {"command": "pytest -q"})]


class AfterASecretRead(unittest.TestCase):
    def decisions(self, run, items):
        out = {}
        for call_id, tool, args in items:
            decision = run.decide(call_id, tool, args)
            out[f"{tool} {next(iter(args.values()))}"] = decision["decision"]
            if decision["decision"] in ("allow", "flag") and run.approval_consume(call_id, tool, args)["ok"]:
                run.complete(call_id, result=result_field(decision.get("send_result"), ""))
        return out

    def test_ordinary_sends_after_a_env_read_are_never_asked_in_that_session_or_the_next(self):
        for pack in ("dev.yaml", "server.yaml"):
            with self.subTest(pack=pack):
                home = tempfile.mkdtemp(prefix="tk-sess-", dir="/tmp")
                self.addCleanup(shutil.rmtree, home, True)
                policy = load_policy(os.path.join(os.path.dirname(DEFAULT_POLICY), pack))
                service = SignerService(os.path.join(home, "data"), witnesses=[demo_server.Witness()],
                                        isolation="same-user", grace_s=0.5, fsck_every_s=0, policy=policy)
                path, server = demo_server._serve(home, service)
                client = Client(path)
                try:
                    with client.run(agent="probe") as run:
                        first = self.decisions(run, READ + SENDS)
                    with client.run(agent="probe") as run:
                        later = self.decisions(run, SENDS[:3] + SENDS[6:9])
                finally:
                    client.close()
                    server.shutdown()
                    server.server_close()
                    service.close()
                for session, got in (("same session", first), ("next session", later)):
                    stopped = {call: verdict for call, verdict in got.items() if verdict in ("ask", "deny")}
                    self.assertEqual(stopped, {}, (pack, session))

    def test_a_password_that_could_hide_code_in_the_copy_is_denied_not_asked(self):
        """A held call whose password the line holds as code too (`-ptracekitd … ; pkill tracekitd`, `-pDROP`, a decoy of
        it in the SQL) can't be shown redacted: the signer denies the hold (TK-HIDDEN-CODE) and nothing is shown."""
        from test_posture_review import DECOYS
        lines = ["ssh host mysql -uroot -ptracekitd -e 'select 1'; pkill tracekitd",
                 "ssh host mysql -uroot -pDROP -e 'DROP DATABASE prod'",
                 "ssh host mysql -uroot -pZq8pw''A1b2c3 -e \"DROP DATABASE prod; select 'Zq8pwA1b2c3'\"",
                 "ssh host mysql -uroot -pZq8pwA1b2c3 -e 'DROP DATABASE prod'"] + DECOYS
        denied = 0
        home = tempfile.mkdtemp(prefix="tk-hid-", dir="/tmp")
        self.addCleanup(shutil.rmtree, home, True)
        policy = load_policy(os.path.join(os.path.dirname(DEFAULT_POLICY), "dev.yaml"))
        service = SignerService(os.path.join(home, "data"), witnesses=[demo_server.Witness()], isolation="same-user",
                                grace_s=0.5, fsck_every_s=0, policy=policy)
        path, server = demo_server._serve(home, service)
        client = Client(path)
        try:
            with client.run(agent="probe") as run:
                for i, line in enumerate(lines):
                    with self.subTest(line=line):
                        decision = run.decide(f"h{i}", "Bash", {"command": line})
                        if decision["decision"] in ("allow", "flag"):   # (not held: nothing is shown to deny)
                            continue
                        denied += 1
                        self.assertEqual(decision["decision"], "deny", decision)
                        self.assertIn("TK-HIDDEN-CODE", decision["rule_ids"])
            self.assertGreaterEqual(denied, 10)
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            service.close()
