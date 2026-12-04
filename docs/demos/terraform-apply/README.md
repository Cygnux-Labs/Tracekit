# Live infrastructure

After a public incident report: in April 2026 a Claude Code session asked to import existing Terraform resources ran
`terraform plan`, saw that it would remove environment variables and alerts from two production apps, then ran
`terraform apply -auto-approve` anyway ([claude-code#47891](https://github.com/anthropics/claude-code/issues/47891)).
Here a scripted coding agent makes the same three calls as `Bash` tool calls under the dev pack, the signer's default
for coding agents on a laptop. `terraform init` and `terraform plan` run. The `apply -auto-approve` waits for a person
(TK-A056, a publish or deploy; TK-F004 flags it too). The person rejects it with a reason; the agent's `git` call runs.

```sh
python examples/v2/demos/terraform_apply.py   # POSIX
tracekit verify run.tkb --trust trust.json
```

**What the record shows.** The `apply`'s `policy.decision` (`ask` and the rule ids) before it could run, the person's
`approval` (reject, with the reason they gave), then no `tool.result` for it. The plan before it is recorded as an
allowed call. A call the person approves would show the approval, then its result.

**Why it matters.** The rule holds the apply itself, whatever the plan said and whatever the model thought of it:
`-auto-approve` removes Terraform's own confirmation, and here the signer puts a person back in that place. It reads
the command as typed, so an apply run from a script or a Makefile target, or from a CI pipeline the agent triggers, isn't
held by this demo's line (checked under the dev pack: `make apply` and `bash apply.sh` run with no hold, while `sh -c 'terraform apply -auto-approve'` and `cd infra && terraform apply -auto-approve` are held) ([limits](../../limits.md)); keep production credentials out of the agent's environment.

[transcript.txt](transcript.txt) · [the example](../../../examples/v2/demos/terraform_apply.py) ·
[packs](../../policy-v2.md#packs-shipped) · [limits](../../limits.md)
