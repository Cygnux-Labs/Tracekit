# The life of a tool call

Every tool call an agent makes goes through the same steps: the client asks the signer whether the call may run, the
call runs (or doesn't), the client reports the result, and the signer records each step as a signed record. Records
belong to a run, and a run ends with a signed `run.final`. This page follows one call and one run from start to end.

## Sequence

```mermaid
sequenceDiagram
    participant A as Agent's client
    participant S as Signer
    participant P as Approver
    participant W as Witness
    A->>S: register_run
    S-->>A: run_id, run_token (run.registered)
    A->>S: decide(tool, args)
    S-->>A: allow, deny or ask (policy.decision)
    opt ask
        A->>S: approval_request, approval_wait
        P->>S: approval_decide
        A->>S: approval_consume
    end
    Note over A: the tool runs
    A->>S: complete(decision_id, args_digest, result)
    S-->>A: ok (tool.result)
    A->>S: close_run
    Note over A,S: grace window, gaps, reconciliation, run.final
    S->>W: checkpoint + consistency proof
    W-->>S: cosignature
```

## Starting a run

`register_run` returns a `run_id` and a **run token**. The signer writes `run.registered`, which records the agent,
the isolation the signer measured for the caller, the fail modes that apply, the caller's identity, and (when
configured) the harness process and the parent run.

The run token is a capability for that one run: `b64url(payload).b64url(HMAC-SHA256(run_token.key, ...))`, with the
tenant, run id and caller identity in the payload. It is bound to the identity that registered the run, so in system
mode only that OS user can use it. It is an HMAC under its own key, not the evidence signing key, so it can never stand
in for a signature. A run that has gone final refuses every write. Sub-agents register with their parent's token,
which links the runs.

## Deciding a call

The client sends `decide` with the tool name, the arguments, how they were obtained (`args_source`: raw, parsed or
coerced), an optional class hint, the client's call id and attempt number, and a client counter.

The signer then:

1. parses the arguments strictly (canonical JSON rules) and denies arguments that aren't valid (`TK-ARGS-INVALID`);
2. classifies the tool from its own policy; a hint can only make the decision stricter, and a disagreement is a signed
   `class_mismatch` gap;
3. evaluates the policy over the raw arguments ([policy](policy.md));
4. applies the run's own state, which can only make the answer stricter: a call that breaks a live constraint the
   person stated becomes ask `TK-CONSTRAINT` ([live constraints](../policy-v2.md#live-constraints)), and a held or
   quarantined run turns it into ask `TK-HOLD` or deny `TK-QUARANTINE` ([containment](containment.md));
5. signs a `policy.decision` with a fresh `decision_id`, every matching rule id, the policy hash, the regex engine and a
   commitment to the arguments ([commitments](evidence-format.md#commitments)).

It answers `allow`, `deny` or `ask`. A `flag` rule lets the call run and marks it only in the signed record. A deny or
ask is remembered per call id and attempt, so a retry with the same attempt gets the same answer.

## Holding a call

For `ask`, the client asks for an approval, waits, and consumes it just before running the call. The approval is bound
to the exact arguments and used once. The whole flow, and who may answer: [approvals](approvals.md).

## Completing a call

After the tool runs, the client sends `complete` with the `decision_id`, the digest of the arguments it ran, and the
result or error. The signer checks the digest opens the decision's commitment (otherwise `args_mismatch`), redacts the
result, commits to it, and writes `tool.result`. If the call ran against a deny, or after an ask with no consumed
approval, the signer also writes `capture.gap{executed_against_policy}`; when the client says the app's own prompt allowed
the held call (`app_allowed`), a same-user signer writes `ext approval.harness` instead, the app's word and no approval.

Other events a client can record: `observe` (content the agent read, such as a page or a ticket), `state_write`
(digests of saved agent state, to detect tampering with it), `model_event` (model calls, when no gateway records
them) and `constraint_add` (what the person's request says not to do for the rest of the run: the Claude Code hook
sends it from the prompt).

## Closing a run

`close_run`, or an idle timeout of one hour (paused while an approval is pending), writes `run.closing`. A short grace
window follows (5 seconds, longer when a gateway or an egress observer covers the run) in which only late records are
accepted. Then the signer writes:

1. completeness gaps, such as decisions that never got a result;
2. reconciliation findings, comparing what different capture layers saw
   ([capture and completeness](capture-and-completeness.md));
3. `run.final`, with the run's last record and hash, the capture coverage and the coverage matrix.

## Checkpoints and anchors

The signer signs a checkpoint of the whole log after each `run.final`, every 10 seconds while the log grows, and on
request (at most once a second). It sends each checkpoint to its witnesses with a consistency proof, and at most once an
hour anchors one in Rekor. A run's records are covered once a checkpoint includes them.
([Witnesses and monitoring](witnesses-and-monitoring.md).)

## Exporting and verifying

```sh
tracekit export --v2 --run RUN_ID -o run.tkb      # one run as one bundle
tracekit verify run.tkb --trust trust.json         # offline, against the keys and witnesses you pinned
tracekit last                                      # the dev signer's latest run: export, pin and verify in one step
```

What the verifier checks: [verification and assurance](verification.md).

## Who assigns what

| Value | Set by | Why it matters |
|---|---|---|
| `seq`, `prev_hash` (log chain) | Signer | Orders every record in the log |
| `run_seq`, `run_prev_hash` (run chain) | Signer | Orders a run's records; a gap or reorder shows |
| `decision_id`, `approval_id`, commitments, timestamps | Signer | Bind results and approvals to decisions |
| Isolation, fail modes, gaps, tamper records | Signer only | No request field can carry them, so an agent can't claim them |
| `tool_call_id`, `attempt`, `client_seq`, `request_id` | Client | Correlate calls and retries; a skipped `client_seq` becomes a signed gap |

## The RPC surface

Clients and services talk to the signer over a Unix socket, loopback TCP (Windows dev mode) or HTTPS, in JSON frames:
one per line on a socket, one per request over HTTPS. The protocol is versioned, and the signer serves clients from
version 15 up, so older clients keep working ([api](../api.md) lists what each version added). A client refuses a signer that can't
serve its version, so upgrade the signer before its clients ([deploy](../deploy.md#upgrading)).

| Group | Calls |
|---|---|
| Runs and events | `register_run`, `decide`, `complete`, `observe`, `state_write`, `model_event`, `constraint_add`, `close_run`, `status`, `read`, `checkpoint_nudge`, `call_state`, `call_claim` |
| Approvals | `approval_request`, `approval_wait`, `approval_decide`, `approval_decide_on_behalf`, `approval_get`, `approval_consume`, `approval_list`, `approval_abandon`, `approval_review`, `approval_revoke`, `approval_agents`, `passkey_register` |
| Services | `delegate_run`, `tailer_heartbeat`, `tailer_lost`, `observe_effect`, `decision_import` |
| Content and findings | `content_get`, `content_erase`, `why_finding`, `review_finding` |
| Grants and export | `grant_issue`, `grant_list`, `grant_revoke`, `export_run` |
| PCM (experimental) and channels | `pcm_sign`, `pcm_grant`, `pcm_delegate`, `pcm_evidence`, `channel_open` |
| Operators | `incident_list`, `incident_show`, `incident_resolve`, `run_hold`, `run_quarantine`, `run_resume`, `response_pause`, `response_resume`, `suspend`, `unsuspend` |

What the newer versions added: 17 (Tracekit 1.3) the gateway's tool-result digests for
[verified tool results](custody.md#the-llm-gateway); 18 kernel sensor effects on `observe_effect`; 19 `review_finding`
(signed findings of `tracekit analyze --v2`), `constraint_add`, OpenShell's imported events and the gateway's
`amended` fields; 24 `call_state` (what the signer recorded of a call's latest attempt, which the LangChain gate reads
when a ToolNode runs again after a resume) and `call_claim` (the one pass that goes on with an approved call after
its tool paused the run itself).

State-changing calls carry a `request_id`. A retry with the same id and payload returns the original answer; the same id
with a different payload is a `conflict`.

## Reference

[Architecture](../architecture.md) · [quickstart](../quickstart-v2.md) · the signer:
[`tracekit/signer/service.py`](../../tracekit/signer/service.py), the writer:
[`tracekit/signer/pipeline.py`](../../tracekit/signer/pipeline.py), the RPC contract:
[`tracekit/signer/rpc_schema.py`](../../tracekit/signer/rpc_schema.py)

---

Previous: [Overview](overview.md) · [All concepts](README.md) · Next: [The evidence format](evidence-format.md)
