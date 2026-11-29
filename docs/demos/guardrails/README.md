# Guardrails: record, label, or ask a person

A coding agent (a mock model, no API key) asks for three shell commands. The dev signer decides each before it runs:
`ls` is allowed, `sudo whoami` runs and is flagged (TK-D001), and `git push --force origin main` is held (TK-D003: it
can't be undone, so a person decides) until it is approved from a second process.

```sh
python examples/v2/custom/agent.py --scripted   # from a checkout, after pip install -e .
tracekit verify run.tkb --trust trust.json       # this folder's bundle
```

**What the record shows.** A signed `policy.decision` per call, with its verdict and rule ids; for the held call an
`approval.request`, `approval` and `approval.consumed` bound to its exact arguments; a `tool.result` for each call. [verify.txt](verify.txt): `Integrity: VERIFIED`, `Assurance: dev; ... approvals: self` (a dev signer
runs as you, so you approved your own agent's call, and the bundle says so).

**Why it matters.** The verdict is made and signed outside the agent, before the call runs: nobody can turn the hold
into an allow afterwards and still have the bundle verify.

[transcript.txt](transcript.txt) · [the example](../../../examples/v2/custom/agent.py) ·
[quickstart](../../quickstarts/custom.md)
