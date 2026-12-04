"""OpenAI Agents SDK (Python): every tool call is decided by the signer before it runs and recorded after.

    from tracekit.integrations.openai_agents import TracekitAgents
    run = signer.register_run({"request_id": "r1", "agent": {"name": "my-agent"}})
    tk = TracekitAgents(signer, run)
    agent = Agent(name="payer", model="gpt-6.2-sol", tools=[tk.tool(transfer_funds)])
    result = await Runner.run(agent, "pay acct-42 $15", context={}, hooks=tk)

`deny` gives the model a refusal as the tool output and the run goes on. `ask` interrupts the run; once a person has
decided in the signer, `await tk.apply_decisions(state)` approves or rejects the paused calls and the app resumes with
`Runner.run(agent, state, hooks=tk)`. The RunState JSON is not authenticated, so a dict run context carries the
approval id only as a hint in `context["tracekit"]["approvals"]` (any other context carries none: the signer finds the
approval by the call id): every call that is not denied runs only after the signer's `approval_consume` agrees, and the
SDK does not call `needs_approval` again on resume. The signer's reason for each hold is also a hint, in
`context["tracekit"]["reasons"]`, for the app to show the person (after a load, only what the saved state says). A call
rejected or expired tells the model so and why, without the approval commands, which are the person's; after a resume
in another process, the why is the held rules' reasons only.
An approval with a T2 executor runs a FunctionTool with the arguments the consume returns.

Gated: FunctionTools (a tool input guardrail consumes on the model's raw arguments string), ShellTool with a local
executor, LocalShellTool and ApplyPatchTool (gated in the executor or editor). LocalShellTool cannot wait for an
approval, so an `ask` for it is refused: the SDK has no approval hook for it. An ApplyPatchTool does wait: `needs_approval`
opens the approval and the run pauses, and on resume — where the SDK skips `needs_approval` (`ApplyPatchAction.execute`,
agents 0.23.1) and hands the editor an operation with no call id — the adapter finds the call from the approval a person
gave, exactly on the operation's four fields, and consumes it once. Refused: an operation whose call has no approval of
its own (the SDK resumed on a tool-wide one, or the call carries several operations) and two approved calls carrying the
same patch. Not gated: hosted tools (web and file search, code interpreter, hosted MCP, hosted shell), ComputerTool and
handoffs run outside these hooks; they are recorded (T3) only inside the signed model exchange that
`hooks=tk` records for each model response.

A signer that cannot be reached when a call is decided: the call runs unrecorded if register_run's `fail_modes` say
`open`, else it is refused. Any other failure to decide or approve (a refusal, a run the signer closed after its idle
timeout: register a new run for a long-idle agent) refuses the call. A failure to record an outcome or a model response
warns and changes nothing the SDK sees.
"""
import asyncio
import copy
import dataclasses
import functools
import inspect
import itertools
import json
import threading
import uuid
import warnings

from agents import (ApplyPatchTool, FunctionTool, LocalShellTool, RunHooks, ShellTool, ToolGuardrailFunctionOutput,
                    function_tool, tool_input_guardrail)
from agents.editor import ApplyPatchResult
from agents.tool import maybe_invoke_function_tool_failure_error_function, set_function_tool_failure_error_function

from tracekit import parsers
from tracekit.format.canon import event_hash, loads_strict
from tracekit.integrations import version_check
from tracekit.integrations.claude_code import _rules, stopped
from tracekit.integrations.executor_tools import EXECUTOR
from tracekit.sdk.client import SignerUnavailable, VaultBody, _class_of, fail_open, refusal, result_field
from tracekit.signer.rpc_schema import RPCError

BLOCKED = "Tool call blocked by policy: "
_EVENTS = ("decide", "complete", "model_event")
_FRAMEWORK = version_check.framework("openai-agents")
MAX_OPEN_CALLS = 4096   # per-call entries kept between the SDK's hooks for one call


def _held(head, d, outcome):
    """What the model reads for a call the signer asked about that did not run: `head` (the coding-agent hooks' BLOCKED
    or NOT APPROVED), that nothing ran and why, in their stopped() form, without the approval commands, which are for
    the person."""
    return stopped(f"{head}, nothing ran{_rules(d['rule_ids'])}: {outcome}.", d.get("reason"))


def _keep(d, k, v):
    """Sets d[k]; drops the oldest entry past MAX_OPEN_CALLS."""
    # lean: an entry for a call that never reaches its next hook (a run abandoned mid-call) stays until pushed out;
    # drop a run's entries when it closes if long-lived processes hold many
    d[k] = v
    if len(d) > MAX_OPEN_CALLS:
        d.pop(next(iter(d)))


def _source(args):
    return "raw" if isinstance(args, str) else "parsed"


def _patch_args(op):
    """An apply_patch operation as the signer decides on it: the four fields the editor is handed."""
    return {"type": op.type, "path": op.path, "diff": op.diff, "move_to": op.move_to}


def _patch_sig(args):
    """What an approval for an apply_patch call is bound to, exactly: every field, none defaulted away."""
    return (args.get("type"), args.get("path"), args.get("diff"), args.get("move_to"))


class TracekitAgents(RunHooks):
    def __init__(self, signer, run):
        """`signer` is any `SignerAPI`; `run` is its `register_run` response (`run_id`, `run_token`)."""
        version_check.warn_untested(*_FRAMEWORK)
        self.signer, self.run = signer, {"run_id": run["run_id"], "run_token": run["run_token"]}
        self.fail_modes = run.get("fail_modes")
        # lean: a new stream per instance, so each process that resumes the run opens one (the signer allows 64 per
        # run); persist the stream and its counter with the run if runs resume that often
        self.stream, self._seq, self._lock = "openai-agents-" + uuid.uuid4().hex, itertools.count(), threading.Lock()
        self._decided = {}   # tool_call_id -> its decision, from needs_approval to the gate in this process
        self._passed = {}    # tool_call_id -> (decision, tool, args) of a call the gate let run (None: unrecorded)
        self._patches = {}   # id(operation) -> (operation, call_id): the SDK does not tell the editor the call id
        self._patch_calls = {}   # call_id -> signature of an apply_patch call a person approved: the editor's only
        #                          way to that call id on resume, where the SDK skips needs_approval (#985)
        self._vault = VaultBody(lambda: signer.status({}))   # a response's body, when the signer keeps content

    async def _call(self, method, req):
        def call():
            # lean: one signer call at a time per adapter, so client_seq arrives in order; pipeline if it gets slow
            with self._lock:
                if method in _EVENTS:
                    req.update(stream=self.stream, client_seq=next(self._seq))
                return getattr(self.signer, method)(req)
        return await asyncio.to_thread(call)

    async def _rpc(self, method, **req):
        return await self._call(method, {"request_id": uuid.uuid4().hex, **self.run, **req})

    async def _decide(self, call_id, tool, args):
        return await self._rpc("decide", tool_call_id=call_id, tool=tool, args_source=_source(args), args=args)

    async def _ask(self, ctx, call_id, tool, args):
        """needs_approval: decide; on ask open an approval and keep its id in a dict run context as a hint."""
        try:
            d = await self._decide(call_id, tool, args)
        except (RPCError, SignerUnavailable):
            return False   # the gate decides again, and refuses or follows the fail mode
        _keep(self._decided, call_id, d)
        if d["decision"] != "ask":
            return False   # a deny is refused by the gate, before the call runs
        try:
            apr = await self._rpc("approval_request", tool_call_id=call_id)
        except (RPCError, SignerUnavailable):
            return False   # no approval to wait for: the gate's approval_consume refuses the call
        if isinstance(ctx.context, dict):   # an app's own context object (a dataclass, a pydantic model) gets no hint
            tk = ctx.context.setdefault("tracekit", {})
            tk.setdefault("approvals", {})[call_id] = apr["approval_id"]
            if d.get("reason"):   # why the signer holds it, for the app to show the person
                tk.setdefault("reasons", {})[call_id] = d["reason"]
        return True

    async def _gate(self, ctx, call_id, tool, args, can_wait=True):
        """The refusal the model gets instead of the result, or None when the call may run now."""
        try:
            d = self._decided.pop(call_id, None) or await self._decide(call_id, tool, args)   # resumed elsewhere
        except SignerUnavailable as e:
            if not fail_open(self.fail_modes, _class_of(tool)):
                return BLOCKED + f"signer unavailable: {e}"
            _keep(self._passed, call_id, None)
            return None
        except RPCError as e:
            return BLOCKED + f"signer refused the call: {e}"
        if d["decision"] == "deny":
            return BLOCKED + (refusal(d) or "deny")
        if d["decision"] == "ask" and not can_wait:
            return _held("BLOCKED", d, "approval required, and this tool cannot wait for one")
        try:
            hint = ctx.context["tracekit"]["approvals"][call_id]
        except (AttributeError, KeyError, TypeError, IndexError):
            hint = None   # the signer finds the approval itself
        # every call, allowed or approved: the saved run state can't vouch that no approval is needed
        try:
            c = await self._rpc("approval_consume", tool_call_id=call_id, tool=tool, args_source=_source(args),
                                args=args, **({"approval_id_hint": hint} if hint is not None else {}))
        except (RPCError, SignerUnavailable) as e:   # e.g. a hint that is not an id at all
            c = {"ok": False, "rule_ids": [], "reason": str(e)}
        if not c["ok"]:
            return BLOCKED + refusal(c, c.get("approval_id"))
        # lean: only a FunctionTool runs the signer's copy (T2); a shell or patch tool runs the SDK's action, which the
        # gate read just before; rebuild the action from the copy if those tools get T2 approvals
        _keep(self._passed, call_id, (d, tool, c.get("args", args)))
        return None

    async def _body(self, call_id, fn, *a):
        """Run a call the gate let through and complete it with its outcome."""
        passed = self._passed.pop(call_id)
        try:
            out = fn(*a)
            if inspect.isawaitable(out):
                out = await out
        except Exception as e:
            await self._complete(call_id, passed, status="error", error=f"{type(e).__name__}: {e}"[:4096])
            raise
        await self._complete(call_id, passed, status="ok",
                             result=result_field(passed is not None and passed[0].get("send_result"), str(out)))
        return out

    async def _complete(self, call_id, passed, **fields):
        """Records the outcome; never raises, so the tool's result or exception reaches the SDK unchanged."""
        if passed is None:   # ran unrecorded: the signer was unreachable and the run fails open
            return
        d, tool, args = passed
        try:
            digest = event_hash({"tool": tool, "args": loads_strict(args) if isinstance(args, str) else args})
            await self._rpc("complete", tool_call_id=call_id, decision_id=d["decision_id"], args_digest=digest, **fields)
        except Exception as e:
            warnings.warn(f"tracekit: outcome of tool call {call_id} not recorded: {e}", stacklevel=2)

    async def _run(self, ctx, call_id, tool, args, fn, *a, can_wait=True):
        why = await self._gate(ctx, call_id, tool, args, can_wait)
        return why if why is not None else await self._body(call_id, fn, *a)

    def tool(self, t):
        """The tool gated by the signer: a function, FunctionTool, ShellTool, LocalShellTool or ApplyPatchTool.
        The signer's policy decides approvals: the tool's own `needs_approval` is replaced. A tool executor's tool
        (executor_tools) is returned as it is: the executor decides and records it (T2)."""
        if getattr(t, EXECUTOR, False):
            return t
        if isinstance(t, ShellTool):
            if t.executor is None:
                raise TypeError("a hosted ShellTool runs outside this process; Tracekit records it from the model "
                                "response only")

            async def needs_approval(ctx, action, call_id):
                return await self._ask(ctx, call_id, t.name, dataclasses.asdict(action))

            async def executor(req):
                return await self._run(req.ctx_wrapper, req.data.call_id, t.name, dataclasses.asdict(req.data.action),
                                       t.executor, req)
            return dataclasses.replace(t, executor=executor, needs_approval=needs_approval)
        if isinstance(t, LocalShellTool):
            async def executor(req):
                return await self._run(req.ctx_wrapper, req.data.call_id, t.name, req.data.action.model_dump(mode="json"),
                                       t.executor, req, can_wait=False)
            return dataclasses.replace(t, executor=executor)
        if isinstance(t, ApplyPatchTool):
            async def needs_approval(ctx, op, call_id):
                _keep(self._patches, id(op), (op, call_id))   # the SDK hands the editor this very object next
                return await self._ask(ctx, call_id, t.name, _patch_args(op))   # True on ask: the run pauses
            return dataclasses.replace(t, editor=_Editor(self, t.name, t.editor), needs_approval=needs_approval)
        if not isinstance(t, FunctionTool):
            if not callable(t):
                raise TypeError(f"{type(t).__name__} runs outside this process; Tracekit records it from the model "
                                "response only")
            t = function_tool(t)
        inner, outer = copy.copy(t), copy.copy(t)
        set_function_tool_failure_error_function(inner, None)   # its exceptions reach `invoke`

        async def needs_approval(ctx, params, call_id):
            return await self._ask(ctx, call_id, outer.name, params)

        @tool_input_guardrail
        async def guard(data):   # last, so the approval is consumed only once the app's own guardrails let it pass
            why = await self._gate(data.context, data.context.tool_call_id, outer.name, data.context.tool_arguments)
            return ToolGuardrailFunctionOutput.allow() if why is None else ToolGuardrailFunctionOutput.reject_content(why)

        async def invoke(ctx, raw):
            passed = self._passed.get(ctx.tool_call_id)
            if passed is not None and not isinstance(passed[2], str):   # T2: the signer's copy, parsed
                raw = json.dumps(passed[2])
            try:
                return await self._body(ctx.tool_call_id, inner.on_invoke_tool, ctx, raw)
            except Exception as e:   # the tool's own failure policy, as without Tracekit
                out = await maybe_invoke_function_tool_failure_error_function(function_tool=outer, context=ctx, error=e)
                if out is None:
                    raise
                return out
        outer.on_invoke_tool, outer.needs_approval = invoke, needs_approval
        outer.tool_input_guardrails = [*(t.tool_input_guardrails or []), guard]
        return outer

    async def _patch(self, tool, fn, op):
        args = _patch_args(op)
        op_, call_id = self._patches.pop(id(op), (None, None))
        if op_ is op and any(c == call_id for _, c in self._patches.values()):
            # a call with several operations: needs_approval decided them all under its one call id, so the gate
            # decides this one again just before its consume
            self._decided.pop(call_id, None)
        elif op_ is not op:   # approved earlier: the SDK skipped needs_approval, so the call id comes from the approval
            found = [c for c, sig in self._patch_calls.items() if sig == _patch_sig(args)]
            if len(found) != 1:
                why = ("two approved calls carry this same patch, so this operation cannot be told from the other; "
                       "approve the call itself again" if len(found) > 1 else
                       "no approval for this call: approve the call itself, not the tool; a call with several "
                       "operations can't be approved")
                return ApplyPatchResult(status="failed", output=BLOCKED + why)
            call_id = found[0]
            del self._patch_calls[call_id]   # consumed: one approval, one operation
        why = await self._gate(op.ctx_wrapper, call_id, tool, args)
        return ApplyPatchResult(status="failed", output=why) if why is not None else await self._body(call_id, fn, op)

    def _remember_approved_patch(self, raw, call_id):
        """Keep what an approved apply_patch call will ask the editor to do. On resume the SDK skips
        `needs_approval` (`ApplyPatchAction.execute`), so this is the last place that call id is reachable; the signer
        stays the authority, because `approval_consume` still checks the arguments the call runs with."""
        def field(name):   # the SDK hands a saved run state's interruption as a dict, a live one as a model
            return raw.get(name) if isinstance(raw, dict) else getattr(raw, name, None)

        if not call_id or field("type") != "apply_patch_call":
            return
        ops = field("operations")   # as the SDK reads a call (coerce_apply_patch_operations): a list wins
        ops = ops if isinstance(ops, list) else [field("operation")]
        if len(ops) != 1 or ops[0] is None:   # an approval binds one operation's arguments
            return
        d = ops[0] if isinstance(ops[0], dict) else ops[0].model_dump(mode="json")
        _keep(self._patch_calls, call_id, _patch_sig(d))

    async def apply_decisions(self, state):
        """Approve or reject the paused calls in a RunState as the signer's approvers decided; returns the calls
        still waiting. Resuming with a call approved some other way runs nothing: the signer refuses it."""
        decided, req = {}, {"run_id": self.run["run_id"]}
        while True:   # every page: a call approved after the first page's worth would stay waiting
            listed = await self._call("approval_list", req)
            for a in listed["approvals"]:
                decided.setdefault(a["tool_call_id"], a)
            if not listed["next_cursor"]:
                break
            req = {**req, "cursor": listed["next_cursor"]}
        waiting = []
        for item in state.get_interruptions():
            raw = item.raw_item
            a = decided.get(raw.get("call_id") if isinstance(raw, dict) else getattr(raw, "call_id", None)) or {}
            s = a.get("state")
            if s == "approved":
                self._remember_approved_patch(raw, a["tool_call_id"])
                state.approve(item)
            elif s in ("rejected", "expired"):
                d = {"rule_ids": a["rule_ids"], "reason": await self._reason(a["tool_call_id"])}
                state.reject(item, rejection_message=_held("NOT APPROVED", d, s))
            else:
                waiting.append(item)
        return waiting

    async def _reason(self, call_id):
        """Why the signer held the call: its decision's reason when this process asked; after a resume in another
        process, the held rules' reasons only (call_state), without what decide joins in (a grant's, a constraint's,
        who said no). None when there is none, or when the signer can't say (a warning)."""
        # lean: call_state gives the rules' reasons, not the reason the decision recorded; that is a signer change
        d = self._decided.get(call_id)
        if d is not None:
            return d.get("reason")
        try:
            return (await self._call("call_state", {**self.run, "tool_call_id": call_id})).get("reason")
        except Exception as e:   # e.g. a SignerAPI of the app's own without call_state: the other calls are applied
            warnings.warn(f"tracekit: why tool call {call_id} was held not read: {e}", stacklevel=2)
            return None

    async def on_llm_end(self, context, agent, response):
        """T3: each model response as a commitment, hosted tool calls, computer actions and handoffs included, and
        with the signer's content vault on its output items as the body the vault keeps (reasoning, messages and
        calls, which `tracekit analyze --v2` reads). Never raises: the run goes on without the record."""
        try:
            out = parsers.parse("openai:responses", {"output": response.output, "usage": response.usage})
            model = agent.model if isinstance(agent.model, str) else getattr(agent.model, "model", None)
            # lean: the RPC's cap, as autotrace; send the rest in a second model_event if responses ever carry more
            fields = {"usage": out["usage"], "tool_uses": out["tool_uses"][:128]}
            content = {"output": [i.model_dump(mode="json") for i in response.output]}
            await self._rpc("model_event", provider="openai", phase="response", model=str(model or "")[:128],
                            content_digest=event_hash(content), **await asyncio.to_thread(self._vault, content),
                            **{k: v for k, v in fields.items() if v})
        except Exception as e:
            warnings.warn(f"tracekit: model response not recorded: {e}", stacklevel=2)


class _Editor:
    """An ApplyPatchEditor whose operations run only after the signer agrees."""

    def __init__(self, tk, tool, editor):
        self._tk, self._tool, self._editor = tk, tool, editor

    def __getattr__(self, name):   # create_file, update_file, delete_file
        return functools.partial(self._tk._patch, self._tool, getattr(self._editor, name))
