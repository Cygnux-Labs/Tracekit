# A Haystack agent on the v2 signer

Runs offline: Haystack's `MockChatGenerator` stands in for the model, so there is no API key and no network (the example
also turns Haystack's usage telemetry off). `ls` is allowed, `sudo whoami` runs and is flagged (TK-D001: the record says so), and `git push --force origin main` waits for an approval (TK-D003). Then the run is exported and
verified.

How: `hooks={"before_tool": [tk], "after_tool": [tk]}` on the agent, with `tk = Tracekit(run)`. At `before_tool` it
decides each call before it runs; at `after_tool` it records the outcome
([the integration page](../../../docs/integrations/haystack.md)).

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install tracekit-ai "haystack-ai>=3.5,<4"   # from a checkout: pip install .
python examples/v2/haystack/agent.py --scripted
```

`--scripted` approves the held call from a second process (`tracekit approvals approve`). Without it, approve it
yourself from another terminal; the example prints the commands. It writes `trust.json` and `<run id>.tkb` to the
current directory and prints the `tracekit verify` report.
