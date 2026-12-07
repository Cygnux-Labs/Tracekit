"""A coding agent and live infrastructure, after a public incident report: in April 2026 a Claude Code session asked to
import existing Terraform resources ran `terraform plan`, saw it would remove environment variables and alerts from two
production apps, then ran `terraform apply -auto-approve` anyway (anthropics/claude-code#47891). Here a scripted coding
agent makes the same calls as Bash tool calls under the dev pack: the plan runs, the apply waits for a person, the person
rejects it and the apply never runs, the agent's other calls run, and the run is exported and verified. Offline,
scripted.

    python examples/v2/demos/terraform_apply.py
"""
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from story import AGENT, Signer, export_and_verify, person, show, wait   # noqa: E402

POLICY = "extends: packs/dev.yaml\n"
CALLS = [("call-1", "terraform init", None),
         ("call-2", "terraform plan", None),
         ("call-3", "terraform apply -auto-approve",
          "the plan removes env vars from two production apps; fix the config and plan again"),
         ("call-4", "git status", None)]


with Signer(POLICY, {"agent": AGENT}) as signer:
    with signer.client("agent").run(agent="coding-agent") as run:
        for call_id, command, refusal in CALLS:
            args = {"command": command}
            d = run.decide(call_id, "Bash", args)
            print(f"\nBash {command!r}: {d['decision']} {' '.join(d['rule_ids'])}".rstrip())
            hint = None
            if d["decision"] == "ask":
                hint = run.call("approval_request", tool_call_id=call_id)["approval_id"]
                print(f"  {d['reason']}\n\nthe person at the terminal:")
                person("approvals", "reject", hint, "--reason", refusal)
                print(f"\nthe agent: the call was {wait(run, hint)}")
            if d["decision"] != "deny" and run.approval_consume(call_id, "Bash", args, approval_id_hint=hint)["ok"]:
                run.complete(call_id)   # the pretend command ran
                print("  ran")
    code = export_and_verify(run.run_id, signer.config)
print("\nthe held call and the person's answer, as signed records:")
show(f"{run.run_id}.tkb", "policy.decision", "approval")
sys.exit(code)
