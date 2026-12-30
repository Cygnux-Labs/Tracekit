"""The v2 signer service: `SignerService` implements `SignerAPI` over the record log's single writer (pipeline.py).

    tracekit signer serve --config signer.yaml [--close-on-stop FILE]   # FILE there at SIGTERM: close the log first
    tracekit signer serve --dev               # the same-user dev signer clients auto-spawn (decision S3)
    tracekit signer fsck  --config signer.yaml
    tracekit signer migrate --config signer.yaml     # create the Postgres store's tables (as the migration role)
    tracekit signer close-log --config signer.yaml   # shut the log down for good (log.closed), signer stopped
    tracekit signer vkey  [--dev | --config signer.yaml | --data-dir DIR]               # the log's verifier key
    tracekit signer trust [--dev | --config signer.yaml | --data-dir DIR] -o trust.json  # pins it and the witnesses
    tracekit signer reveal --record SEQ [--dev | --config signer.yaml]  # the salt of one record's commitments
    tracekit signer token add NAME [--ttl 30d] [--tenant T] --config signer.yaml   # prints a token once (http.tokens)
    tracekit signer token list|revoke [NAME] --config signer.yaml
    tracekit signer content get --run R --seq N [N ...] --purpose P [--config signer.yaml]   # retained content (vault)
    tracekit signer content erase --run R [--reason TEXT] [--config signer.yaml]
    tracekit signer incidents list|show|resolve|hold|quarantine|resume|pause|unpause|suspend|unsuspend [ID]
                               [--signer URL ...] [--reason TEXT]   # containment's operator calls (docs/incidents.md)

signer.yaml:
    data_dir: /var/lib/tracekit-signer      # keys/ and store/; relative paths are from the config file
    socket: /run/tracekit/signer.sock        # Unix socket transport (peer uid, per frame on Linux)
    socket_mode: "0666"                      # chmod the socket after bind (default: as the umask leaves it)
    tcp_endpoint: /run/tracekit/endpoint.json   # loopback TCP dev transport (token, mutual HMAC)
    http: {listen: 0.0.0.0:8443, ...}        # HTTPS with k8s_sa, mtls, oidc or token identity (tracekit/transport/http.py)
                                             # port 0: a free one, named on the start line ("serving on host:port")
    durability: ack-on-write                 # or ack-on-fsync
    log_key: {aws_kms: {key_id: alias/tracekit-log, region: eu-west-1}}   # the log key in AWS KMS
                                             # (tracekit.signer.logkey); default keys/log.key
             {slh_dsa: {file: keys/log-slh.key}}   # and/or a hybrid SLH-DSA-SHA2-128s line on every stored note
                                             # (created on first start; tracekit.format.checkpoint), never sent to
                                             # witnesses; about 1 s of signing per note
    record_key: {issuer: {url: https://issuer.internal:8444, vkey: "...", issuance_log_vkey: "...", tenants: [acme],
                          ttl_s: 86400, cert: tls/c.pem, key: tls/c.key, ca: tls/ca.pem, token_file: ...}}
                                             # short-lived record keys certified by a record-key issuer
                                             # (tracekit.issuer, docs/issuer.md); default the file key keys/record.key
    storage: {postgres: {dsn_file: pg.dsn}}  # a Postgres store (tracekit.storage.postgres): the DSN is read from the
                                             # file, never inline (no dsn_file: the libpq PG* variables); default the
                                             # file store in data_dir/store
    tenant: default                          # tenant of callers not in `tenants`
    tenants: {"uid:1001": acme, "k8s_sa:system:serviceaccount:acme:*": acme}   # identity or prefix:* -> tenant (attested)
                                             # (identities, here and in authorize and approvals, also match as
                                             # person:<id> and group:<alias>/<name> when OIDC: tracekit.identity.oidc)
    authorize: {"mtls:spiffe://acme/agent": [register_run, decide, approval_consume, complete, close_run, model_event,
                                             approval_request, approval_wait]}   # identity or prefix:* -> methods
                                             # (docs/limits.md#deployment); uid and token:dev default to all, the
                                             # rest to none
    multi_tenant_apps: ["uid:1002"]          # may assert a tenant per run (recorded as not attested), or a
                                             # bridge's on_behalf person's tenant
    migrators: ["uid:1003"]                  # may register `migrated` runs
    analyzers: ["uid:1004"]                  # may register findings runs, each bound to the run it analyses (for
                                             # `tracekit analyze --v2` and `tracekit why` findings), and `tracekit
                                             # why` replay runs of it (replay_of); never the agent's identity
    importers: ["uid:1005"]                  # log followers (tracekit.follow): the runs they register are imported
                                             # runs (source import, tier T3, fidelity none, not reconciled), watched as
                                             # a transcript tailer's: silent for TAILER_LOST_S, a tailer_lost gap
    gateways: ["mtls:spiffe://acme/gateway"]  # LLM and MCP gateways, tool executors (tracekit.gateway, .mcp_gateway,
                                             # .executor): their calls name the client they authenticated (`caller`):
                                             # model_event, decide, complete, approval_request and observe are
                                             # recorded source gateway (tier T2, naming the gateway in `via`); a
                                             # call a gateway decided takes its later steps from it alone (_hold)
    gateway_mandatory: false                 # true: reconcile decides against gateway L3 only (tracekit.signer.reconcile)
    box_daemons: {"uid:1001": firecracker}   # Tracekit Box daemons (uid: the Unix socket) -> their engine: their box
                                             # runs (register_run `box`) and boxes' agent channels (below)
    posture: {network: enforced, tool_calls: enforced}   # the deployment as the operator asserts it (run.registered
                                             # records it with gateway_mandatory, never attested): the agent reaches
                                             # the outside only through the egress proxy, and acts only through the
                                             # executor and the MCP gateway (the coverage matrix's enforced;
                                             # docs/egress.md#posture)
    observe_grace_s: 120                     # how long a closing run an egress observer covers waits for its last reports
    verify_tool_results: record              # an LLM gateway's digests of the tool results a request sends the model,
                                             # checked against each call's tool.result: one that differs is a signed
                                             # reconcile.result_mismatch; refuse: the gateway also doesn't forward the
                                             # request. Absent: not checked (docs/gateway.md#verified-tool-results)
    fail_modes: {default: closed, fs: open}     # tool class -> fail mode, recorded and returned by register_run
    grace_s: 5                               # reconciliation window between run.closing and run.final
    gateway_wait_s: 600                      # past grace_s, how long a closing run waits for the results of calls a
                                             # gateway holds (each one still open then: a held_call_unresolved gap)
    idle_s: 3600                             # a run without calls for this long is closed
    limits: {events_per_s: 200, burst: 400}  # tracekit.signer.quotas.Limits
    policy: /etc/tracekit/policy.yaml        # policy v2 (YAML or JSON); default tracekit/policy2/packs/dev.yaml
    origin: tracekit.example.org/log/1       # checkpoint origin, the log key's name; default tracekit.local/k<SHA-256 of the log key>
    route: tracekit-central-0                # one replica of a central signer (docs/deploy-kubernetes.md): its run and
                                             # approval ids start with `<route>.`, which clients route by; a client's
                                             # own run_id must start with it too
    metrics: {listen: 127.0.0.1:9464}        # Prometheus GET /metrics on its own port (tracekit.signer.metrics),
                                             # and GET /logs/v0: this signer's logs, for witnesses to poll, and
                                             # the logs' tiles and anchors, for monitors (SignerService.tlog);
                                             # serve_records: true adds the record entries a monitor of the record
                                             # log reads (every tenant's records: keep that port private)
    witnesses:                               # C2SP tlog-witnesses that cosign every new note (tracekit.tlog_witness);
                                             # `- public`: the public witness (tracekit.public_witness), which
                                             # `tracekit init --v2` lists unless --no-witness
      - {url: https://witness.example.org, vkey: "witness.example.org/w1+1234abcd+BA...", class: customer}
    contact: ops@example.org                 # the logs list's contact line; default the origin
    anchors: {rekor: {signing_config: sigstage-signing_config.json, trusted_root: sigstage-trusted_root.json,
                      every_s: 3600}}        # Rekor v2 + RFC 3161 anchors of the record note (tracekit.anchor.rekor2)
    approvals: {self_approval: deny, approvers: ["uid:1001", "mtls:spiffe://acme/ops/*", "group:corp/approvers"],
                break_glass: ["uid:0", "group:corp/oncall"],   # may answer any approval, with a reason; recorded
                                             # break_glass
                webauthn: {rp_id: view.example, origin: "https://view.example"},   # where passkeys sign approvals
                persons: {"slack:T01/U02": alice, "mtls:spiffe://acme/ops/alice": alice}}   # identity -> person id,
                                             # so self-approval holds across channels (docs/approvals.md)
    view: {oidc: {issuer: corp, client_id: tracekit-viewer, redirect_uri: https://view.example/callback,
                  roles: {auditor: ["group:corp/auditors"], approver: ["group:corp/approvers"],
                         operator-admin: ["group:corp/sre"]}},
           signer: https://signer.internal:8443,   # `tracekit view` OIDC login and approval pages (tracekit.view)
           logs: [log-0.dsn, log-1.dsn]}           # a central viewer: each log's DSN file, a SELECT-only role
                                             # (docs/viewer.md)
    webhook: [{url: https://siem.example.org/tracekit, format: ocsf, events: [deny, approval, gap, tamper, incident],
               secret_file: webhook.secret}]  # OCSF events, HMAC-signed, off the writer (tracekit.signer.webhook);
                                             # incident records at least once, also to Slack ({format: slack})
    notices: {events: [ask, deny, doing, did, gap, incident], desktop: true, feed: true,
              view_url: https://view.example.org/,   # optional: base URL for remote channel links (no token)
              slack: {secret_file: slack.url},
              discord: {secret_file: discord.url, events: [ask]},   # chmod 600; holds the Discord webhook URL
              teams: {secret_file: teams.url, events: [ask]},   # chmod 600; holds the Teams Workflows webhook URL
              email: {server: smtp.example.org, port: 587, from: tracekit@example.org, to: ops@example.org,
                      security: starttls, secret_file: smtp.secret}}   # chmod 600; username and password, one per line
    suspensions: /shared/suspensions.json    # the operator-managed suspension list, shared by replicas (default
                                             # data_dir/suspensions.json); read again whenever it changes
    content: {retain: false, retention_days: 30, max_record_bytes: 1048576}   # the content vault (below)
    acknowledge_rollback: false
    lock_timeout_s: 10                    # wait this long for the storage lock, then exit naming its holder's pid
    fsck_every_s: 86400                      # full-chain check in the background (0: off; the dev signer's is off)
    clock_skew_s: 300                        # a witness cosignature this far from the signer's clock: clock_skew gap
    otlp: {max_spans: 512}                   # OTLP/HTTP POST /v1/traces on the `http` listener, for identities
                                             # `authorize` grants otlp_import (tracekit.signer.otel; docs/otel.md)
    decision_keys: {vscode-agent-hooks: "<base64 Ed25519 public key>"}   # external policy systems whose record signatures
                                             # decision_import requires and verifies (others: unverified)
    otel_out: {endpoint: https://otel.example.org/v1/traces, headers: {x-api-key: "..."}}   # each final run's spans
    harness_binding:                         # runs of these identities must come from a registered harness process
      helper: /var/lib/tracekit-signer/harness-helper.sock   # tracekit.harness_helper (default: read /proc here)
      required: ["uid:1001"]                 # identity or prefix:*; other uid callers are attributed when they can be
      harnesses: {claude: /usr/local/bin/claude}   # name -> root-owned executable, or {exe, script} for an interpreter

Startup (04-design §2.6): the storage lock is taken before any socket is touched; the log is replayed, its chain
checked and its tail signatures verified; then the configured witnesses are asked for their latest cosigned checkpoint,
for up to WITNESS_START_S (the dev signer: DEV_WITNESS_START_S, within the time a client waits for it to start). A log a
witness doesn't know yet registers there (its log key, proved by its signed empty checkpoint): the key's first checkpoint.
data_dir/witnessed.json, written at every start, maps each configured witness to the size it holds (0: none yet; null:
no answer), {} with none. A witness is a `tlog_witness.TlogWitness` (or an object with its `name`, `vkey`, `add_checkpoint` and `latest`), and
`latest` raises when it is unreachable. A local log behind the witnessed one is a rollback: a signed `trace.tamper{rollback}`, then client writes are refused until it is
acknowledged. No witness reachable: a signed `degraded_unanchored` gap, and the signer runs. The store opens from its
latest snapshot (written every SNAPSHOT_RECORDS records and on close) and replays only the records after it.
Every `fsck_every_s` a background thread checks the whole store as `tracekit signer fsck` does; new problems are one
signed `trace.tamper{edited}` and refuse client writes (acknowledge_rollback does not cover them). Snapshots carry an
HMAC under keys/snapshot.key; one that fails it is ignored and the logs are replayed in full.

Tenant-level gaps (04-design §2.7): witness_failed, witness_late, clock_skew, degraded_unanchored gaps and rollback
tamper records are signer-level records with a leaf in every tenant's registry, so a run-set over the window shows them.

Run lifecycle (04-design §2.7): run.registered → events → close_run or the idle timeout (paused while an approval is
pending) → run.closing → grace window, where only late records (complete, state_write, model_event, tailer_lost) are
accepted → the run's reconcile.* records (tracekit.signer.reconcile) → run.final{head, coverage}.

Completeness (docs/limits.md): at run.final each open decision that let its call run (allowed, or its call's approval
consumed) with no `complete` is a signed `capture.gap{decided_not_completed}`, unless a later decision of the call
completed (never for the decision a consumed approval names, unless its call completed with the approved arguments);
DECIDED_GAPS_MAX per run, then one with the rest counted; a call a gateway holds gets held_call_unresolved instead. A
run bound to a harness process, registered while another run of the same owner, tenant and harness process is open in
another session (`parent`), gets a `capture.gap{concurrent_run}` naming it once both have recorded an event since: one
harness process drives one session at a time. Unbound runs (SDKs, servers) run several at once by design. A child run (`parent`) bound to a harness process
is a `run.child` record in its parent. close_run's `last_client_seq` turns the values not received by then of each
stream the closer wrote (or that never reached the signer) into a client_counter_gap naming it; values up to there
that arrive later are recorded with no new gap. A gateway's report about a final run goes in the tenant's signer run.
A run's transcript tailer (delegate_run to an identity granted `tailer_heartbeat`: system mode's tailer uid) is
watched from the delegation: TAILER_LOST_S with no call from it while the run is open is a tailer_lost gap, and a
second tailer token for the run a `capture.gap{tailer_redelegated}`. An egress observer (tracekit.egress; an identity
granted `observe_effect`, never the run's owner) is watched the same way: it covers each run of its tenant registered
while it is alive, a silence of TAILER_LOST_S or a restart (a new `instance`) is an `observer_lost` gap in each open
run it covers, and a covered run waits `observe_grace_s` after closing for its last reports (_observe_effect). Writes
refused because their run is final are counted per run (not a close_run, nor each identity's and stream's first one:
that is how a client learns its run ended) and written with the refusal summaries as a `capture.gap{late_activity}` in
the tenant's signer run, which (unlike the run's own records) gets a leaf in the tenant's registry, so a run-set shows
it.

run.registered and run.final also get a leaf in the tenant's registry log (tracekit.format.registry), log.closed and
key.retire one in every tenant's. Gap and tamper records are written by the signer only: no request can carry an event type, source,
isolation or fail mode.

Checkpoints (04-design §1.6, §2.9): a C2SP note of the record tree, signed by the log key (keys/log.key or AWS KMS,
Ed25519, named after the origin, signs notes only) and stored through the storage, after a run.final, on
`checkpoint_nudge` (at most one note per CHECKPOINT_MIN_S), every CHECKPOINT_S while the tree grows, and on close; then,
signed by the same key, a note of each tenant registry that grew, under origin `<origin>/registry/<id of the tenant's
salt>`. The log key's vkey (then the hybrid key's, when configured) is written to <data_dir>/log.vkey on start, and
the log key's through the storage for readers without that dir (Postgres: tracekit_meta); start is refused when the
stored notes were signed by another key. Notes are signed off the writer thread; the writer only reads the heads. A
note the log key fails to sign waits for the next round; an outage of LOG_KEY_GAP_S gets one signed
`capture.gap{degraded_unanchored}`.

Publishing (04-design §2.9, §8): one worker per configured witness sends each tree's latest note to it (add-checkpoint,
off the writer: the writer only computes consistency proofs) and merges the verified cosignature lines into the stored
note, whose body never changes. Per witness and tree, the store keeps the size the witness last cosigned and the retry
state (witness-queue.json), so a restart resumes where it left off; retries back off from BACKOFF_S[0] to BACKOFF_S[1]
(a refusal waits the longest). A log a witness has failed to cosign for WITNESS_GAP_S gets one signed
`capture.gap{witness_failed}` per outage. A cosignature whose timestamp is more than `clock_skew_s` from the signer's
clock starts a clock skew episode: one signed `capture.gap{clock_skew}` until a cosignature within it ends the episode.

Anchoring (04-design §2.9, decision S2): with `anchors.rekor`, one more worker of the same kind, named `rekor`, anchors
the latest record tree note in Rekor v2 with an RFC 3161 timestamp, at most once per `every_s` (>= 3600), signed with
keys/rekor.key (P-256, its public key written to <data_dir>/rekor.pub on start), and stores the anchor through the
storage (anchors.jsonl). It shares the retry queue, backoff and `witness_failed` gap.

Monitoring (04-design §2.9): the metrics port also serves each log read-only as C2SP tlog-tiles, for
`tracekit monitor` (SignerService.tlog).

Policy (04-design §4): the signer classifies the tool and decides with policy2; every decide gets a fresh decision_id
that one `complete` with the same arguments consumes. Only deny and ask are memoised, per (tool_call_id, attempt).

Approvals (04-design §5, decision S6): one per (tenant, run, tool_call_id, attempt), under a random id. The
approval.request record binds it to the call (binding_digest); `approval_consume` lets the call run once, only with the
approved arguments, and records every refusal. Approvals and the index are rebuilt from the log on start; the
signer's copy of a pending call's arguments (what the approver is shown) is kept encrypted under keys/approval_args.key
and deleted once the approval is consumed, rejected or expired. An approval expires after APPROVAL_TTL_S, when its
run ends, or at once when the adapter abandons it (`approval.abandoned`). An ask rule with `approval: {executor: t2}`
makes the consume return the approved arguments from that copy: its caller runs exactly those. Approve, then retry: a
later call of the same run, tool and arguments (the agent's retry, under a new tool_call_id, of a call that was blocked
before anyone answered) whose decision asks for no rule the approval did not, under the same policy, uses the earlier
call's approval once a person approved it, instead of a new one (_reusable): approval_request returns it (`requested`
while an agent's approval is within its veto delay, as approval_wait reads it), and the consume writes its
approval.consumed under the retry's tool_call_id. Still once, and never a rejected, revoked or expired one, nor one
whose blocked call ran anyway. The retry is then the call that ran under it (pipeline.ran): the blocked call, if it ran
anyway, ran against the policy. A retry of a call whose latest answer was a no (rejected, or its agent approval
revoked) asks for a new approval, and its decide's reason says first who said no (_said_no), so the agent asks before
trying again.
Who answers (design §5): with a config (`approvals`), only an approver of the run's tenant or a break-glass identity
(any tenant, a reason required, recorded `break_glass`), never the requester or the run's owner unless
`self_approval: allow`. Without one (the dev signer), any identity of the run's tenant, a self-approval labelled
(`self_approved`). The `approval` record carries the approver's identity as the transport established it. Approvals
are listed and shown only to the run's owner and to those who may answer them. The requester, the run's owner and its
principal count as one person with every identity `persons` maps to the same person id; OIDC identities are compared
by person id (an alias of the requester or the run's owner is the same person), and a run's attested principal never
answers its run's approvals, break-glass or not. A bridge granted `approval_decide_on_behalf` (never a default)
answers for someone else, and the record names both (`via`: the bridge): a chat bridge sees its tenant's approvals and
answers for the Slack user who clicked, who (or a user group the bridge found them in) must be an approver; the
viewer's approval pages (tracekit.view) list, show and answer approvals for the OIDC person their login established
(`on_behalf`), under the same rules as that person, of the bridge's own tenant unless the bridge is in
multi_tenant_apps.
Passkeys: an ask rule with `approval: {passkey: required}` is approved only with a WebAuthn assertion
(tracekit.identity.webauthn) over its approval_id, binding digest and the decision, by the passkey the person
registered through a bridge (`passkey_register`, kept in data_dir/passkeys.json), verified here against
`approvals.webauthn`; the record carries the credential id and that the user was verified.

Live constraints (docs/policy-v2.md#live-constraints): `constraint_add` (any client of the run: the Claude Code hook
sends what the person's prompt states at UserPromptSubmit, tracekit.constraints) writes a constraint.added record with
the kind and, for a file, only the file name's commitment. After the policy engine, a call of the run that breaks one
(the commitment of a file it writes opens it; a push; the network; any write) is raised to an ask (TK-CONSTRAINT) a
person answers as any ask; a deny stays a deny and nothing is ever lowered, so a made-up constraint can only hold more.
The agent is told why with the file name from its own arguments. `constraint_lift` (the hook, when a later prompt of
the person lifts one: constraints.lifts) ends a live constraint of the run: an ext constraint.lifted record naming its
constraint.added and the prompt's record (`cites`), after which the run's calls are decided by the policy alone, as
before the constraint. It is client-reported as the add is, and it loosens: in a run whose agent runs as the hook's
user, the agent can lift a constraint itself (a box's agent channel can't: CHANNEL_METHODS has no constraint_lift).
The record shows every lift, and `tracekit analyze --v2` (TK-X204) reads lifts from the person's own prompts, never
from this record, so a call that breaks a constraint no prompt lifted is still found.

Containment (docs/incidents.md): an incident of a `respond: {mode: enforce}` trigger acts in the writer item of the
record that fired it (_respond): `hold` makes every further call of each live run its scope reaches an ask a person
answers (TK-HOLD, carrying the incident id: never an agent, never self-approval) and expires their live approvals;
`quarantine` denies them (TK-QUARANTINE, QUARANTINE_DENIES recorded, then refused), refuses consumes and a gateway's
model requests, and closes the run with reason quarantine. A run may be held by several incidents at once: it stays
held until a person resolves or resumes each. With no person approver configured a hold is a quarantine;
paused (response_pause), nothing acts. The call that fired a hold is decided again, held. New runs of the same owner
and attested principal (or of a held parent) inherit a hold for `cooldown_s`. A decision the detector can't vouch for
(state unavailable) holds its run when the policy enforces holds. Operators (never-default grants, in their tenant)
list, show and resolve incidents, hold, quarantine and resume runs, pause the response engine and suspend identities;
a resolve or resume needs a person who is not the runs' owner, principal or requester. The state is rebuilt from the
records (pipeline.contain_state). Incident records reach webhooks through a durable outbox (webhook.Outbox).

Tracekit Box (docs/limits.md#tracekit-box-experimental; Box's docs/agent-channel.md): a `box_daemons` identity
registers a box's run with `box` (and no `parent`), which run.registered records as a signer-written `ext.box` {id,
image_digest, allow, engine (from box_daemons, never a request), channel}; no request carries `ext`. `channel_open` on
a connection of the daemon's own, naming that run while it is open, makes the connection's later frames
(transport.Bound) the box's identity `box:<uid>/<box id>`: in the box run's tenant, granted CHANNEL_METHODS only, the
owner (quotas, request ids, cooldowns, approvals it sees) of each run it registers, each a child of the box run (no
`parent` taken) carrying its ext.box. Such a run's run.registered names the daemon's identity, as the transport
established it (the format's identity schemes are closed), and isolation unknown; replay gives a labelled run with
parent_run the box's owner. No config entry names a `box:` identity; suspending the daemon stops its channels too.

Principal (04-design §2.2): register_run's `principal` is app-asserted (principal_attested: false); its
`principal_token`, an end user's token that the `oidc` issuers (http.oidc) verify, records that user's person id with
principal_attested: true. The token itself is never recorded.

Privacy (04-design §1.2, §2.4; docs/privacy.md): a result and the approver's copy of the arguments go through
privacy.redact before they are committed or stored; a result's record carries a `redaction` manifest (the rules that
fired, never the values). A client may say it redacted already; the signer redacts again regardless and flags a secret
it still finds. Every published digest of agent content is an HMAC under a per-record salt derived from
keys/args_salt.key (`salt_label`), which `reveal` prints for one record. Policy decides on the unredacted arguments.

Content vault (docs/privacy.md): with `content.retain`, the signer also keeps what each record commits to, after its
redaction: a decision's arguments (redacted, as the approver sees them: `redacted` when that changed them, so they no
longer open args_commitment), a result, an observed input, a model exchange's `body`. Each is encrypted (AES-256-GCM)
under a random key per run, which keys/content.key wraps, with the record bound in as associated data ({log_id,
run_id, seq: the run_seq, commitment}), and stored through the storage; content over max_record_bytes is not kept, and
the vault says so. `content_get` (the `content_read` grant, never a default) returns it with each record's salt, so the
caller can open the commitment (no salt, `redacted`, for content redaction changed: it opens nothing, or for a model
exchange redaction changed whose tool_uses carry args_commitments, which the salt would open), and writes a signed
`content.accessed` into the tenant's signer run; `content_erase` deletes a run's key and blobs, and retention (checked
at start and every CONTENT_SWEEP_S, deleting at most CONTENT_SWEEP_LIMIT items per sweep) counts retention_days from
when each record's content was written — pruning expired records from a long run while keeping recent ones, and erasing
the run whole (with its replay and findings runs) once nothing newer than retention_days remains — then writes
`content.erased`. Records are never changed.

Provenance (docs/policy-v2.md): each open run has an index, in memory only, of the
values (tracekit.provenance) its untrusted tools' results (the policy's `untrusted` list) and its `observe` inputs
carried, keyed by an HMAC under a key drawn per process, each with the record that first brought it and whether that
content was trusted (an observed input is what the caller says; other tools' results are not indexed: they can echo
the agent's own arguments). Values are read before redaction (only their HMACs are kept). A value once observed as
trusted stays trusted. `decide` answers `send_result` for an untrusted tool, so its adapter completes it with the
result rather than a digest. `from: untrusted` rules match on the index, and every decision records which arguments
carry untrusted-only values (field, kind, source record; never the value). The index is `partial` once an untrusted
tool completes with a digest or no result, an untrusted input is observed as a digest, or a client's events skip a
client_seq (a lost observe or result), from
its start for a run registered with `continues` (a later run of an agent session, whose model may still hold what an
earlier run read; kept in the run state and snapshots, and in the reason its decisions record), `truncated` once a
result carries more values than are read or the run's index is full, and a decision whose values take past its
deadline is `timeout`; in each, `from: untrusted` rules fail closed: they match whenever their pattern does. A
restart rebuilds each open run's index from its records and the content vault (_rebuilt), `partial` where an untrusted
record's content can't be read whole or for a run with no decision that no snapshot holds (after a crash, nothing says
whether it was registered with `continues`), `unavailable` without a vault; a storage recovery keeps the index, `partial`
once records it never read turn out to have reached the store, and a decision during the outage reads it as
`partial`.
"""
import argparse
import base64
import collections
import datetime
import errno
import faulthandler
import functools
import hashlib
import hmac
import itertools
import json
import logging
import traceback
import math
import os
import pathlib
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
import unicodedata
import types

import rfc8785
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tracekit import __version__, bundle_v2, constraints, crypto, harness_helper, merkle, otel_agents, otlp, pcm, privacy, \
    lessons, provenance, public_witness, yamlmini
from tracekit import grants as grantlib
from tracekit import spool
from tracekit.client import remote_url_error
from tracekit.core import now_ts
from tracekit.anchor import rekor2
from tracekit.anchor.rekor2 import RekorAnchor
from tracekit.deploy import files
from tracekit.format import checkpoint, registry, slh_dsa
from tracekit.format.canon import StrictJSONError, canonical, event_hash, loads_strict
from tracekit.format.records import RecordSigner, verify_record
from tracekit.identity.base import CallerIdentity
from tracekit.identity import webauthn
from tracekit.identity.oidc import keys, person
from tracekit.locking import lock_file
from tracekit.policy2 import classes, compile as policy_compile, engine, shell
from tracekit.policy2.engine import Engine
from tracekit.signer import config_keys
from tracekit.signer.config_keys import CONFIG_KEYS, DECISION_IMPORT, ON_BEHALF, OPERATOR
from tracekit.signer import detect, labels, logkey, metrics, notice, reconcile, rpc_schema, webhook
from tracekit.signer import otel as signer_otel
from tracekit.signer.pipeline import (AGREEMENT_MIN, APP_RAN, CHANGED, EXPIRED, LOST, PRECEDENT_S, RESULTS_PER_CALL, SIGNER_RUN,
                                      RecordLog, SPOOL_CALLS, last_seq, approval, constraint_state, cooldown_key, degrade, epoch, final_run, owner,
                                      person_only_keys, pinned, prune_ended, ran, repinned, salt_label, skipped,
                                      subject, writer)
from tracekit.signer.quotas import MAX_LINE, Limits, Quotas, key as quota_key
from tracekit.signer.rpc_schema import INSTEAD, REQUESTS, RPCError
from tracekit.signer.runtoken import RunTokens
from tracekit.storage.base import ACK_ON_WRITE, RECORDS, ZERO_HASH, StorageCorrupt, StorageUnavailable, \
    registry_tree
from tracekit.storage.file import FileStorage, _mkdir, _sync_dir, _write_all
from tracekit.storage.file import fsck as fsck_store
from tracekit.tlog_witness import TlogWitness, WitnessError, log_signed, signed_by
from tracekit.transport import Bound, answering_hello, hello
from tracekit.wiki import wiki_url

DEFAULT_POLICY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "policy2", "packs", "dev.yaml")
APPROVAL_TTL_S = 3600
DECISION_TTL_S = 300
REFUSAL_WINDOW_S = 60
STRICTNESS = ("allow", "flag", "ask", "deny")
HIDDEN_CODE = privacy.HIDDEN_CODE   # a held call whose approver's copy would hide code: denied (_shown)
LIVE = ("requested", "approved")   # approval states that may still lead to a consume
LIST_PAGE = 100
T2 = {"source": "gateway", "tier": "T2"}   # a call a gateway or executor decided, ran and completed for its client
TICK_S = 1.0
WITNESS_START_S = 30.0   # start-up: how long the witnesses, asked at once, have to say how far they cosigned
DEV_WITNESS_START_S = 2.0   # the dev signer's: a client waits 10 s for it to start (autospawn.ensure)
WITNESSED = "witnessed.json"   # in data_dir, at every start: each configured witness -> the size it holds, or null
NO_WITNESS = "no-witness"   # in the dev data dir: `--no-witness` (init --dev --v2, up) until init --public-witness
CLOSE_WAIT_S = 60.0   # serve --close-on-stop: how long the final notes wait for witnesses (within the pod's grace)
CHECKPOINT_S, CHECKPOINT_MIN_S = 10.0, 1.0
WITNESS_GAP_S, LOG_KEY_GAP_S, BACKOFF_S = 300.0, 300.0, (1.0, 300.0)
FSCK_S, CLOCK_SKEW_S, LOCK_TIMEOUT_S, RENEW_RETRY_S = 86400.0, 300.0, 10.0, 60.0
SNAPSHOT_RECORDS = 100_000
PROVENANCE_MAX, PROVENANCE_SHOWN = 20_000, 16   # index entries per run (then truncated); entries a decision records
PROVENANCE_S = engine.REGEX_TIMEOUT_S   # reading a decision's argument values: the same budget as its policy match
CONTINUES = "continues an earlier run of the session"   # register_run `continues`: the index's reason
# the reason of a run rebuilt with no decision, which no snapshot holds: was it registered with `continues`?
CRASHED = ("rebuilt after a signer crash before the run's first decision: whether it continues an earlier run of its "
           "session is unknown")
CLASSES = ("public", "customer", "tracekit", "operator")
GRACE_S, IDLE_S = 5.0, 3600.0
HEARTBEAT_S = 30.0   # how often a transcript tailer sends tailer_heartbeat, and an egress observer observe_effect
TAILER_LOST_S = 3 * HEARTBEAT_S   # a tailer or observer silent this long while its run is open is lost
OBSERVE_GRACE_S = 120.0   # an observer reports a minute's traffic once the minute ends, at its next heartbeat
SENSOR_SKEW_S = 5.0   # how far a kernel sensor's clock may run behind the signer's for an event to find its run
DECIDED_GAPS_MAX = 100   # decided_not_completed gaps per run, then one gap counting the rest
GATEWAY_WAIT_S = 600.0   # the MCP gateway's upstream timeout, the longest of the shipped gateways
FAIL_MODES = {"default": "closed"}
TLOG_PATH = re.compile(r"/(?:registry/([0-9a-f]{32})/)?(?:(checkpoint)|tile/(entries|[0-9]|[1-5][0-9]|6[0-3])/"
                       r"((?:x[0-9]{3}/)*[0-9]{3})(?:\.p/([1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5]))?)")
# signer.yaml sections whose features are experimental (docs/support.md)
EXPERIMENTAL_KEYS = ("http", "storage", "tenants", "multi_tenant_apps", "gateways", "witnesses", "anchors", "record_key",
                     "log_key", "webhook", "notices", "otlp", "otel_out", "harness_binding", "suspensions", "verify_tool_results",
                     "importers", "box_daemons")
# lean: Box's one engine; add the next one here and in the verifiers' ENGINES when Box has it
ENGINES = ("firecracker",)
# what a box's agent channel may call (its coding agent's hooks and transcript tailer), whatever the config grants
CHANNEL_METHODS = frozenset({"register_run", "decide", "complete", "observe", "model_event", "state_write",
                             "approval_request", "approval_wait", "approval_consume", "approval_get",
                             "approval_abandon", "constraint_add", "close_run", "tailer_lost", "status"})
APPROVAL_KEYS = {"self_approval", "approvers", "break_glass", "persons", "webauthn", "agents", "ttl_s",
                 "agent_consume_s", "agent_timeout_s", "person_wait_s"}
# agent approvers (docs/approvals.md#agent-approvers): what an identity in approvals.agents may call, given an authorize
# entry (never by default); how long its approval may wait to be consumed, and an eligible approval for its answer
AGENT_METHODS = frozenset({"approval_list", "approval_review", "approval_decide", "status"})
AGENT_CONSUME_S, AGENT_TIMEOUT_S = 300, 600
# a hold an agent approver may answer is a person's first: the agent may answer after this many seconds with no person's
# answer (0: at once); a minute is time to see a notice where the person works and answer it, and a working agent
# doesn't stall long when they are away
PERSON_WAIT_S = 60
# anti-shopping: approvals routed to agents per run, and per tenant per window; past them, people answer
# lean: fixed caps; make them approvals.* keys if deployments need others
AGENT_REVIEWS_PER_RUN, AGENT_REVIEWS_PER_TENANT, AGENT_REVIEWS_WINDOW_S = 10, 1000, 3600
MAX_LINK_CANDIDATES = 16   # the open calls a parent_link lists when it is ambiguous; `more` counts the rest
# the tool classes whose call can start a process: a shell's, and the ones the policy can't tell (an unlisted tool such
# as PowerShell is `unknown`, an MCP server's exec tool `mcp`)
PROCESS_CLASSES = ("shell", "unknown", "mcp")
RECENT_CALLS = 10   # the run's last calls an AI approver's review shows (tool, decision, rule ids)
# the AI approver (docs/approvals.md#the-ai-approver): the precedents a request or answer names per decision, and the
# playbook's window and the human answers, all one way, a proposal needs
PRECEDENTS_NAMED, PLAYBOOK_S, PLAYBOOK_MIN = 8, 7 * 86400, 3
# a run label of approval_agent's run bound, as the AI approver's reasons say it to people
LABEL_WORDS = {"secrets_access": "the session read a secret",
               "untrusted_content": "the session read untrusted content (a web page, an email or a download)"}
# and one only a call that didn't run set (labels.Sources.tried), and one the held call itself sets when it runs
TRIED_WORDS = {"secrets_access": "the session tried to read a secret"}
CALL_WORDS = {"secrets_access": "this call reads a secret",
              "untrusted_content": "this call reads untrusted content (a web page, an email or a download)"}
# characters a person reading the reviewer view can't see but a model reads: control, format (bidi, zero-width, tags)
# and line/paragraph separators
_HIDDEN = ("Cc", "Cf", "Zl", "Zp")
# and Default_Ignorable_Code_Point (Unicode's DerivedCoreProperties.txt; unicodedata doesn't carry it): variation
# selectors, Hangul fillers and the rest, which a reader doesn't see and a model reads (bytes hidden after a character)
_IGNORABLE = re.compile("[\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f"
                        "\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8]|[\U0001bca0-\U0001bca3]|[\U0001d173-\U0001d17a]"
                        "|[\U000e0000-\U000e0fff]")
OTLP_IMPORT = "otlp_import"   # an `authorize` grant, never a default: OTLP/HTTP import (otlp config section)
OTLP_MAX_SPANS = 512
PASSKEYS = "passkeys.json"   # in data_dir: person id -> {id, key (base64 SPKI), count (last signCount)}
CONTENT_READ = "content_read"   # an `authorize` grant, never a default: content_get (the content vault)
# what an unconfigured uid peer or the dev token may call; every other method is an `authorize` grant only (NEVER_DEFAULT)
NEVER_DEFAULT = config_keys.NEVER_DEFAULT
DEFAULT_GRANTS = config_keys.DEFAULT_GRANTS
EXPORT_CHUNK = (MAX_LINE - 4096) // 4 * 3   # bundle bytes per export_run answer: their base64 fits one frame
# what an identity granted export_run may also call: calls that write nothing, so no agent's identity downloads runs
EXPORT_READS = frozenset({"status", "read", "approval_get", "approval_list", "grant_list", "incident_list",
                          "incident_show"})
# export_run: bundles kept whole in memory for their later chunks, in all and per tenant; one unused for EXPORT_IDLE_S
# may be dropped for another tenant's. Bundles built at once, one per tenant; builds per identity and per tenant.
# lean: fixed sizes and rates; make them config keys, or spill bundles to disk, once tenants download large runs at once
EXPORT_KEPT_BYTES, EXPORT_TENANT_BYTES, EXPORT_IDLE_S = 1 << 30, 1 << 28, 300
EXPORT_BUILDS, EXPORT_RETRY_MS = 2, 1000
EXPORT_RATES = Limits(events_per_s=1 / 6, burst=10), Limits(events_per_s=1 / 2, burst=30)   # per identity, per tenant
CONTENT = {"retain": False, "retention_days": 30, "max_record_bytes": 1 << 20}   # the `content` config section
DEV_RETENTION_DAYS = 7   # how long the dev signer keeps call content for its viewer (dev_content)
# a person's answer to a lesson (tracekit.lessons.PERSON): an observe whose value is only an action, a lesson's id,
# its text's sha256 and, on a retire, the record that disproved it (`because`: RUN:SEQ) (_observe refuses any other).
# On the dev signer, where lessons live, a run of nothing else (at most ANSWERS_KEPT: `tracekit tips` writes one run per
# command) keeps its content past retention (expire_content), as the Claude Code hook reads each answer back before it
# gives a lesson (lessons.verified)
LESSON_ANSWERS = "tracekit:lessons:person"
LESSON_ANSWER = (frozenset(("approve", "retire", "restore", "add")), re.compile(r"L-[0-9a-f]{8}"),
                 re.compile(r"[0-9a-f]{64}"), lessons.SIGNED)
ANSWER_RUN = frozenset(("run.registered", "run.closing", "run.final"))   # what else such a run holds
ANSWERS_KEPT = 64
CONTENT_SWEEP_S = 3600.0
CONTENT_SWEEP_LIMIT = 1000   # max records/runs deleted per sweep pass so backlogs drain across ticks
ERASED = object()   # _data_key of a run whose content was erased
QUARANTINE_DENIES = 100   # TK-QUARANTINE decisions a quarantined run records; later calls are refused unrecorded
MAX_CONSTRAINTS = 32   # live file constraints a run takes (constraint_add); past it every write is held
MAX_NAMES = 256   # distinct files of one call checked against a run's file constraints; past it, the call is held
COOLDOWN_S = 3600   # respond.cooldown_s default: how long new runs of a held owner and principal inherit the hold
MAX_UNMATCHED = 1 << 16   # (decision, result digest) pairs remembered as not matching; forgotten all at once past it
# lean: a fixed cap on a PCM grant's life, as v0 has no revocation; make it a config key when deployments need others
MAX_GRANT_S = 86400


def load_policy(path=DEFAULT_POLICY, backend=None):
    """The policy2 Engine for a policy file; ValueError lists every lint error."""
    pol, errors = policy_compile.build(path)
    if errors:
        raise ValueError("; ".join(errors))
    return Engine(pol, backend)


# a file tool of another harness or framework (Hermes Agent's tools/file_tools.py, LangChain's FileManagementToolkit)
# that the policy doesn't map, and an MCP server's by its own name (the filesystem server's write_file, edit_file,
# create_file, move_file, read_file, search_files; Desktop Commander's edit_block; a copy_file or rename_file; Serena's
# create_text_file; JetBrains' create_new_file), is also decided as the file tool it is (evaluate), on every path it
# names (a move's, copy's or rename's source and destination too): what the file rules protect (a credentials file, a
# startup file, a Git hook, a harness's settings, curl's config file) is read where its own class, unknown or mcp,
# reaches none of them
FILE_TOOLS = {"write_file": "Write", "patch": "Edit", "edit_file": "Edit", "create_file": "Write", "move_file": "Write",
              "copy_file": "Write", "rename_file": "Write", "edit_block": "Edit", "create_text_file": "Write",
              "create_new_file": "Write", "read_file": "Read", "search_files": "Grep"}
# a V4A patch's file headers as Hermes Agent's parser reads them (tools/patch_parser.py: `***`, any blanks, Add, Update
# or Delete File:, and Move File: a -> b, which names both) and as Codex's (Move to:), any blanks before them too
PATCH_FILE = re.compile(r"^\s*\*\*\*\s*(?:(?:Add|Update|Delete|Move)\s+File|Move\s+to)\s*:(.+)$", re.M)
_MOVE_KEYS = ("source", "destination", "source_path", "destination_path", "from", "to", "src", "dst", "sourcePath",
              "destinationPath", "oldPath", "newPath", "old_path", "new_path")
# other servers' spellings of a file's path (a `file://` URI's path follows a `/`, where every path rule may start)
_FILE_KEYS = ("filePath", "filename", "file", "file_name", "target", "uri", "relative_path", "pathInProject")


def _as_file_tool(tool, args):
    """A FILE_TOOLS call's arguments as its file tool reads them: `paths`, every path a path key names (Hermes reads
    `path`, LangChain `file_path`, other servers _FILE_KEYS: a decoy under another is decided too), each file a V4A
    patch's headers name and a move's, copy's or rename's source and destination (the MCP filesystem server's,
    LangChain's, _MOVE_KEYS)."""
    keys = (*classes.PATH_KEYS, *_FILE_KEYS, *(_MOVE_KEYS if tool in ("move_file", "copy_file", "rename_file") else ()))
    files = [v for k in keys if isinstance(v := args.get(k), str)]
    files += [f for f in args["paths"] if isinstance(f, str)] if isinstance(args.get("paths"), list) else []
    if tool == "patch" and isinstance(args.get("patch"), str):
        files += [f.strip() for h in PATCH_FILE.findall(args["patch"]) for f in [h, *h.split("->")]]
    return {**args, "paths": list(dict.fromkeys(files))}


def _stricter(a, b):
    """Two readings of one call as one decision: the stricter (`a` on a tie), with both readings' rule ids and oversized
    subjects, nondeterministic if either was (a rule that ran out of time counts as matched in either)."""
    d = {**max(a, b, key=lambda x: STRICTNESS.index(x["verdict"])),
         "rule_ids": list(dict.fromkeys(a["rule_ids"] + b["rule_ids"]))}
    if a.get("nondeterministic") or b.get("nondeterministic"):
        d["nondeterministic"] = True
    if a.get("oversize") or b.get("oversize"):
        d["oversize"] = list(dict.fromkeys(a.get("oversize", []) + b.get("oversize", [])))
    if a.get("unread") or b.get("unread"):
        d["unread"] = a.get("unread") or b.get("unread")
    if a.get("when") or b.get("when"):   # each reading's run condition rules still waiting (Engine.condition)
        d["when"] = {**a.get("when", {}), **b.get("when", {})}
    if a.get("run_labels") or b.get("run_labels"):
        d["run_labels"] = sorted({*a.get("run_labels", ()), *b.get("run_labels", ())})
    return d


def _carry(policy, d, b):
    """Decision `d` with what a reading `b` that doesn't decide the call still says of the run: its run condition rules
    waiting on labels (`when`) and its rules that set a label a run condition reads (as a flag: the call runs, and the
    label is set when it does), so a send typed into a shell or a PowerShell line counts as one."""
    tracked = frozenset().union(*policy.when.values())
    ids = [i for i in b["rule_ids"] if policy.labels.get(i) in tracked] if tracked else []
    if not (ids or b.get("when")):
        return d
    return _stricter(d, {"verdict": "flag" if ids else "allow", "rule_ids": ids,
                         **({"when": b["when"]} if b.get("when") else {})})


def _snake_mcp(mcp):
    """mcp:<server>/<tool> with its server in lower case and its tool's name in lower case, a camelCase word joined by
    `_` (approvalsApprove: approvals_approve), as the packs' MCP rules name tools; a `-` stays one (a rule reads `_`
    and `-` as it means to: TK-C002 holds grant_permissions, not Wassette's grant-network-permission)."""
    server, _, name = mcp[4:].partition("/")
    return f"mcp:{server.lower()}/{re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name).lower()}"


def _in_workdir(policy, tool, args, d, untrusted, cls=None):
    """`d`, shell call `tool`'s decision (in class `cls`, when the policy maps the tool to another), and each of its
    readings in the working directory and environment it names (classes.in_workdir), the strictest standing; held
    (TK-SHELL-PARSE) where it names more than one, or one it can't place. (Each reading is a decision of its own, never
    looser than it reads, as `d` is: engine.decide's fallback for a spent budget.)"""
    moved = classes.in_workdir(args)
    if moved is classes.UNREAD:
        return _stricter(d, {"verdict": policy.policy.get("on_parse_error", "ask"), "rule_ids": ["TK-SHELL-PARSE"],
                             "policy_hash": policy.policy_hash, "engine": policy.engine, "unread": "workdir"})
    for reading in moved or ():
        d = _stricter(d, policy.decide(tool, reading, cls, untrusted))
    return d


def evaluate(policy, tool, args, hint=None, untrusted=None):
    """Engine `policy`'s reading of a call as the signer decides it (tracekit audit replays it): (policy decision,
    hint disagreed, the rule ids of both readings). A name `tools:` doesn't list that spells one it does
    (Engine.listed) is also decided as that one; the stricter decision stands, with both readings' rule ids. A class
    hint that disagrees with the policy's class gets the stricter of the two decisions; detection sees
    the rules of both, so a mismatch can't hide a step. A tool the policy maps whose own reading is at least as
    strict as the hint's (an MCP adapter's generic `mcp` against the deployment's `sql`) is no disagreement worth a
    gap. An error of the engine itself on these arguments (a bug they reach) is a deny, TK-ENGINE-ERROR (`error`:
    its type), logged with its traceback, never an exception that drops the connection and lets the call run
    unrecorded; a RecursionError is the request's nesting, which call() refuses."""
    tool = classes.DEEP_AGENTS_TOOLS.get(tool, tool)
    try:
        # a shell tool's own working directory (Codex's and OpenCode's workdir, Gemini CLI's dir_path, Cursor's
        # working_directory: classes.in_workdir) is where its command runs: the call is decided as `cd <dir> &&
        # <command>` too, so a relative path it names is read in that folder; a call that names more than one working
        # directory, or one that isn't text, is held, so it is read three times at most
        d, cls = policy.decide(tool, args, untrusted=untrusted), policy.tool_class(tool)
        d = _in_workdir(policy, tool, args, d, untrusted) if cls == "shell" else d
        # a framework's spelling of a tool the policy lists (CrewAI's `bash`) is also checked as that tool, as each
        # one when two listed names share it
        for listed in policy.listed(tool):
            d = _stricter(d, policy.decide(listed, args, untrusted=untrusted))
            d = _in_workdir(policy, listed, args, d, untrusted) if policy.tool_class(listed) == "shell" else d
        name = tool if cls == "unknown" else tool.rpartition("__" if tool.startswith("mcp__") else "/")[2] \
            if cls == "mcp" and tool.startswith(("mcp__", "mcp:")) else None
        if name in FILE_TOOLS:
            d = _stricter(d, policy.decide(FILE_TOOLS[name], _as_file_tool(name, args), untrusted=untrusted))
        # a typed call is also decided as the line a shell there would read it into (`typed_line`: the unfinished text
        # earlier calls typed, then its own; the hooks set it), which counts wherever a deny or ask rule matches it,
        # TK-SHELL-PARSE too: a line keys alone put text into that the hook can't read (completion, history) holds a
        # NUL (agent_hooks.UNKNOWN), unread, and is decided without it too, so a deny the text makes stands. Text typed
        # into a running process (Hermes Agent's process_manage write or submit) is also decided as the shell line it
        # is, where that process is a shell, counting only where a deny or ask rule of the pack matches it: a line a
        # shell can't read (a REPL's) isn't held for that. Both are privacy.typed_lines, which an approver's copy reads
        # as shell lines too
        lines = privacy.typed_lines(tool, args)
        typed = args[privacy.TYPED_LINE] if privacy.TYPED_LINE in lines else None
        for text in [typed, typed.replace("\x00", "")] if typed is not None else []:
            b = policy.decide("Bash", {"command": text}, untrusted=untrusted)
            d = _stricter(d, b) if b["verdict"] in ("ask", "deny") else _carry(policy, d, b)
        flags = policy.flag_ids
        if "data" in lines and cls == "unknown":
            b = policy.decide("Bash", {"command": args["data"]}, untrusted=untrusted)
            d = _stricter(d, b) if set(b["rule_ids"]) - flags - {"TK-SHELL-PARSE"} else _carry(policy, d, b)
        mcps = [tool] if tool.startswith("mcp:") and "/" in tool else []
        if tool.startswith("mcp__") and "__" in tool[5:]:
            # Claude Code's and the Claude Agent SDK's mcp__<server>__<tool> is also checked as mcp:<server>/<tool>
            # (split at the first `__`, as classes.extract reads it), so the server packs' mappings and rules
            # (mcp:postgres/query as sql, mcp:fetch/fetch as http) reach it
            server, _, name = tool[5:].partition("__")
            mcps = [f"mcp:{server}/{name}"]
        elif tool.startswith("mcp__"):
            # Gemini CLI's mcp_<server>_<tool> (agent_hooks names it mcp__<server>_<tool>) doesn't say which `_`
            # ends the server's name, nor Copilot CLI's <server>-<tool> (mcp__<server>-<tool>) which `-`: each of the
            # first eight of either is tried, and the call is also decided as an unknown tool, as before it was named
            # an MCP one (the server packs hold it)
            # lean: a server name of more than seven of its separator reaches the mcp: mappings under no split
            rest = tool[5:]
            mcps = [f"mcp:{rest[:i]}/{rest[i + 1:]}" for sep in "_-"
                    for i in [i for i, c in enumerate(rest) if c == sep][:8]]
            d = _stricter(d, policy.decide(tool, args, "unknown", untrusted))
        elif tool.casefold() == "powershell":
            # Claude Code's PowerShell tool (in any case) is an unknown tool (held on the server packs), and is also read as a
            # shell line, which counts only where a deny or ask rule of the pack matches it: PowerShell's own
            # syntax, which bash can't read, isn't held for that alone (TK-SHELL-PARSE is no pack rule)
            token = shell.POWERSHELL.set(True)   # (rm and rmdir are Remove-Item there)
            try:
                b = policy.decide("Bash", args, untrusted=untrusted)
            finally:
                shell.POWERSHELL.reset(token)
            d = _stricter(d, b) if any(sec != "flag" and r["id"] in b["rule_ids"] for sec, r, *_ in policy.rules) \
                else _carry(policy, d, b)
        # an MCP tool named in another case (approvalsApprove, TRACEKIT/APPROVE) is also checked with its server and
        # name in lower case, a camelCase word joined by `_`, so a rule written for snake_case reads it; a reading only
        # ever makes the decision stricter
        mcps += [m for m in dict.fromkeys(map(_snake_mcp, mcps)) if m not in mcps]
        for mcp in mcps:
            if mcp != tool:
                d = _stricter(d, policy.decide(mcp, args, untrusted=untrusted))
                d = _in_workdir(policy, mcp, args, d, untrusted) if policy.tool_class(mcp) == "shell" else d
            # an MCP tool is also checked under its bare name (the name the model may know it by) and each listed
            # name it spells, in its own class if the policy maps it, else the MCP call's: a rule on that name can't
            # be dodged by naming the call an MCP one; one read as a shell call, in its working directory too
            bare, of = mcp.split("/", 1)[1], policy.tool_class(mcp)
            for name in [bare] + policy.listed(bare):
                as_cls = None if policy.tool_class(name) != "unknown" else of
                d = _stricter(d, policy.decide(name, args, as_cls, untrusted))
                d = _in_workdir(policy, name, args, d, untrusted, as_cls) if (as_cls or policy.tool_class(name)) == \
                    "shell" else d
        # a run condition rule one reading matched, whose label another reading's rule sets; and one on the labels the
        # readings' rules set together, as the verifiers replay it from the decision
        d = policy.condition(d, cls=cls)
        if hint is None or hint == cls:
            return d, False, d["rule_ids"]
        h = policy.decide(tool, args, hint if hint in policy_compile.CLASSES else "unknown", untrusted)
        h = _in_workdir(policy, tool, args, h, untrusted, "shell") if hint == "shell" else h
        strict = max(d, h, key=lambda x: STRICTNESS.index(x["verdict"]))   # d on a tie
        mismatch = cls == "unknown" or strict is not d
        strict = policy.condition(_carry(policy, strict, h if strict is d else d), cls=cls)
        return strict, mismatch, list(dict.fromkeys(d["rule_ids"] + h["rule_ids"]))
    except RecursionError:
        raise
    except Exception as e:
        # the type and frames only: an exception message can carry argument text, which the signer otherwise
        # keeps committed or encrypted; %r keeps an agent-supplied tool name on one log line
        logging.getLogger(__name__).error("tracekit policy: the engine failed (%s) on a %r call\n%s", type(e).__name__,
                                          tool[:256], "".join(traceback.format_tb(e.__traceback__)))
        d = {"verdict": "deny", "rule_ids": ["TK-ENGINE-ERROR"], "policy_hash": policy.policy_hash,
             "engine": policy.engine, "error": type(e).__name__}
        return d, False, d["rule_ids"]


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _waiting(a, now):
    """Whether approval `a` reads `requested` at `now` (a time.time()): unanswered, or an agent's approval within its
    veto delay, which people may still revoke and no consume uses (TK-APPROVAL-VETO)."""
    return a["state"] == "requested" or a["state"] == "approved" and a.get("not_before", "") > _iso(now)


MARK = privacy.MARK


def _salt(key, label):
    return hmac.new(key, label.encode(), "sha256").digest()


def _commitment(salt, digest):
    return "hmac-sha256:" + hmac.new(salt, digest.encode(), "sha256").hexdigest()


def content_config(content):
    """The `content` config section (None: off) with its defaults filled in; ValueError when it is not valid."""
    c = {**CONTENT, **content} if isinstance(content, dict) else content or dict(CONTENT)
    if not (isinstance(c, dict) and set(c) == set(CONTENT) and isinstance(c["retain"], bool)
            and all(type(c[k]) is int and c[k] > 0 for k in ("retention_days", "max_record_bytes"))):
        raise ValueError("content takes retain (true or false), retention_days and max_record_bytes (positive integers)")
    return c


def _committed(e):
    """The commitment of record event `e` that its retained content opens, or None."""
    d = e["data"]
    return {"policy.decision": d.get("args_commitment"), "tool.result": (d.get("output") or {}).get("hash"),
            "input.observed": (d.get("output") or {}).get("hash"),
            "model.exchange": d.get("content_digest"),
            "ext": d.get("paths_commitment") or d.get("args_commitment") or d.get("value_commitment")
            or d.get("result_commitment")}.get(e["type"])


def _redact(value, dotenv, claim=None):
    """(`value` through privacy.redact, its manifest). `claim`: the client's manifest when it says it redacted."""
    fired = collections.Counter()
    out = privacy.redact(value, dotenv, counts=fired)[0]
    manifest = {"rules": sorted(fired), "count": sum(fired.values()), "client_claimed": claim is not None}
    if claim is not None:
        manifest["client"] = claim
        if fired:
            manifest["client_redaction_incomplete"] = True
    return out, manifest


def _dotenv(args):
    """Whether a call touched a .env path, as v1 decides it: from the fields that say which action ran."""
    return isinstance(args, dict) and privacy.mentions_dotenv(*(args.get(k) for k in privacy.ACTION_FIELDS))


_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _digested(v):
    """Whether a result or an observed value a client sent is a digest (a `sha256:` string or a `{hash, size}`
    reference) in place of the content: nothing the provenance index can read."""
    return isinstance(v, str) and bool(_DIGEST.fullmatch(v)) or isinstance(v, dict) and {"hash", "size"} <= v.keys()


def _shown(tool, args, dotenv, unclean=None, noted=True, budget=None):
    """The approver's copy of a call of `tool` with parsed `args`: privacy.approver_copy, each shell line or argv
    under an argument the engine reads as a command (privacy.COMMAND_KEYS, typed_lines) redacted as the shell reads
    it, so a value hides nothing that runs after it, and, `noted`, a string redaction may have hid more than values in
    starting with how much it hid (privacy.NOTE); and each digest under `typed_secrets` (a secret the Browser Use
    adapter typed) hidden, since an approver could test guesses of a weak secret against it. `unclean`, a list: gets
    True when it hides more than clean values, so a held call is denied (TK-HIDDEN-CODE). `budget`: the call's
    privacy.Budget, which another copy of the same call reuses."""
    shown, hides = privacy.approver_copy(args, dotenv, tool, noted, budget)
    if hides and unclean is not None:
        unclean.append(True)
    if isinstance(shown, dict) and isinstance(shown.get("typed_secrets"), dict):
        shown = {**shown, "typed_secrets": {n: [d if not (isinstance(d, str) and _DIGEST.fullmatch(d))
                                                else "[REDACTED:typed_secret]" for d in v] if isinstance(v, list) else v
                                            for n, v in shown["typed_secrets"].items()}}
    return shown


def _write_new(path, data):
    """Create `path` (0600) holding all of `data`, or leave nothing there; FileExistsError when it exists."""
    tmp = f"{path}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(tmp, path)
    finally:
        os.unlink(tmp)
    _sync_dir(os.path.dirname(path))


def _snapshot_key(keys):
    """The key of the store's snapshots, or None before it exists (then the store replays its logs in full). Read
    before the storage lock is taken: a key cut short is ignored, and _secret then stops the start."""
    try:
        with open(os.path.join(keys, "snapshot.key"), "rb") as f:
            key = f.read()
    except FileNotFoundError:
        return None
    return key if len(key) == 32 else None


def _secret(path, make, size=32):
    """The `size`-byte secret in `path`, created (0600) on first use. Called under the storage lock, so never by two
    signers (dev init makes keys/log.key outside it, so one made meanwhile is used). A file of another size stops the
    start: a key is never used cut short."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        data = make()
        try:
            _write_new(path, data)
        except FileExistsError:   # made meanwhile, whole (linked once written): `tracekit init --dev --v2`'s log key
            with open(path, "rb") as f:
                data = f.read()
    if len(data) != size:
        raise ValueError(f"{path} holds {len(data)} bytes, not a {size}-byte key: restore it from a backup")
    logkey.mlock(data)
    return data


def _log_origin(storage, configured, public):
    """The log's checkpoint origin, decided before RecordLog writes its startup records and kept with the store
    (meta "origin"), so a start never renames a live log. In order: signer.yaml's `origin`, checked, which the caller
    keeps once the start has passed its checks (a new log keeps its key-derived name until then); else the kept one,
    unless it names another key and no note was signed under it (the log key changed before the first note), and
    warned about when the latest note carries another (an older Tracekit ran the log under that name since); else, for
    a log an older Tracekit started, the origin its latest note carries, or None for the caller's
    tracekit.local/<log id>, the name it always had; else, a new log, its key-derived one (checkpoint.key_origin). Kept
    here, but for a configured one."""
    kept, latest = storage.meta("origin"), storage.checkpoint_latest()
    noted = latest and latest[1].split("\n", 1)[0]   # another key's note is refused by the start's key check
    warn = logging.getLogger(__name__).warning
    if configured:
        try:
            checkpoint.vkey(configured, checkpoint.ED25519, public)
        except checkpoint.NoteError as e:
            raise ValueError(f"signer.yaml's origin is not a log name ({e}): use a name like host/path") from None
        if checkpoint.names_other_key(configured, public):
            raise ValueError(f"signer.yaml's origin {configured} is named after another log key: remove it (a new log "
                             "is then named after its own key; an existing one keeps its origin)")
        if not kept and not storage.tail_state()["tree_size"]:   # a new log: its own name until this start passes,
            storage.meta_put("origin", checkpoint.key_origin(public))   # so an interrupted one keeps that
        name = configured
    elif kept and not latest and checkpoint.names_other_key(kept, public):
        name = checkpoint.key_origin(public)
        warn("tracekit signer: this log's origin %s is named after another log key and no note was signed under it: "
             "it is now %s, named after the log key", kept, name)
    elif kept:
        if noted and noted != kept:
            warn("tracekit signer: this log's latest note is under %s, but its origin is %s (an older Tracekit ran it "
                 "since?): its next note is under %s; to keep %s, set it as origin in signer.yaml", noted, kept, kept,
                 noted)
        name = kept
    elif storage.tail_state()["tree_size"]:
        name = noted or None
    else:
        name = checkpoint.key_origin(public)
    if name and name != kept and not configured:   # a configured one is kept once the start has passed every check
        storage.meta_put("origin", name)
    return name


PREFIX_ENDS = (":*", "/*")


def lookup(table, sub, default=None):
    """table[sub], else the entry of the longest prefix key (ending in `:*` or `/*`) that `sub` starts with, else
    `default`."""
    if sub in table:
        return table[sub]
    # lean: scans every key per call; a prefix trie if maps grow past a few hundred entries
    best = max((k for k in table if k.endswith(PREFIX_ENDS) and sub.startswith(k[:-1])), key=len, default=None)
    return default if best is None else table[best]


def _agents(approvals, authorize, multi_tenant_apps):
    """approvals.agents as a set, after checking that an agent is nothing else: no prefix or group, in no approver,
    break-glass, persons or multi_tenant_apps entry, holding no approval_decide_on_behalf; and that people answer
    what agents can't: at least one approver, each one a person (persons, an OIDC person or group)."""
    agents = approvals.get("agents", [])
    if not agents:
        return frozenset()
    tables = {"approvers": {k: True for k in approvals.get("approvers", ())},
              "break_glass": {k: True for k in approvals.get("break_glass", ())},
              "persons": dict(approvals.get("persons", {})), "multi_tenant_apps": dict.fromkeys(multi_tenant_apps, True)}
    for a in agents:
        if not (isinstance(a, str) and re.fullmatch(r"[a-z0-9_]+:.+", a) and "*" not in a
                and not a.startswith(("group:", "person:"))):
            raise ValueError(f"approvals.agents: {a!r}: an agent is one exact identity (scheme:subject), no prefix or "
                             "group")
        where = [n for n, t in tables.items() if lookup(t, a, False)]
        if ON_BEHALF in (lookup(authorize, a) or ()):
            where.append(f"authorize ({ON_BEHALF})")
        if where:
            raise ValueError(f"approvals.agents: {a} is also in {', '.join(where)}: an agent identity is an agent only")
    people = approvals.get("approvers", [])
    if not people:
        raise ValueError("approvals.agents needs approvers: people answer every call an agent may not")
    for p in people:
        if p not in tables["persons"] and p.split(":")[0] not in ("oidc", "person", "group"):
            raise ValueError(f"approvals.approvers: {p}: with agents, every approver is a person: map it in persons, "
                             "or name an OIDC person or group")
    return frozenset(agents)


def _acl(path):
    """Whether `path` (a link not followed) carries an ACL, which may let a user in that its mode keeps out: Linux's
    POSIX and NFSv4 ACL attributes, macOS's extended ACL (one it can't read counts as one)."""
    # lean: ACLs are read on Linux and macOS only; read another system's when a signer runs there
    if hasattr(os, "listxattr"):   # Linux
        try:
            return bool({"system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl"} & set(
                os.listxattr(path, follow_symlinks=False)))
        except OSError:   # a file system without extended attributes has no ACL either
            return False
    if sys.platform != "darwin":
        return False
    import ctypes
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    libc.acl_get_link_np.restype, libc.acl_get_link_np.argtypes = ctypes.c_void_p, (ctypes.c_char_p, ctypes.c_int)
    libc.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
    libc.acl_free.argtypes = (ctypes.c_void_p,)
    acl = libc.acl_get_link_np(os.fsencode(path), 0x100)   # ACL_TYPE_EXTENDED
    if not acl:
        return ctypes.get_errno() != errno.ENOENT   # ENOENT: none
    try:
        return libc.acl_get_entry(acl, 0, ctypes.byref(ctypes.c_void_p())) == 0   # ACL_FIRST_ENTRY: one at least
    finally:
        libc.acl_free(acl)


def agent_key_access(agents, data_dir, signer_uid=None):
    """Why an agent approver that is a local user (`uid:N` in approvals.agents) could answer as the signer or read its
    data, or None: N is the signer's own user (`signer_uid`, default this process's), root or a member of an admin
    group (install._privileges), or it can open the data dir, its keys dir or a key in it (it owns it, the mode lets its
    groups or every user read it, or enter it for a directory, or any of them carries an ACL), or one of them is a
    symbolic link (whose target's owner, mode and ACLs this doesn't read). The signer refuses to start then, and
    `tracekit doctor` fails D-REVIEWER-USER: the reviewer runs as an unprivileged user of its own
    (docs/approvals.md#the-ai-approver)."""
    if not hasattr(os, "getuid"):
        return None
    import pwd   # POSIX only: Windows has no uid to compare
    from tracekit import install
    me = os.getuid() if signer_uid is None else signer_uid
    keys = os.path.join(data_dir, "keys")
    paths = [p for p in (data_dir, keys) if os.path.isdir(p)] + (
        [os.path.join(keys, n) for n in sorted(os.listdir(keys))] if os.path.isdir(keys) else [])
    acl = next((p for p in paths if _acl(p)), None)
    link = next((p for p in paths if os.path.islink(p)), None)
    for a in sorted(agents):
        if not re.fullmatch(r"uid:[0-9]{1,10}", a):
            continue
        uid = int(a[4:])
        if uid == me:
            return (f"approvals.agents: {a} is the signer's own user, which can read its keys: run the reviewer as a "
                    "user of its own (docs/approvals.md#the-ai-approver)")
        try:
            pw = pwd.getpwuid(uid)
            groups = set(os.getgrouplist(pw.pw_name, pw.pw_gid))   # as the system resolves them (macOS's staff too)
            privileged = install._privileges(pw)
        except KeyError:   # no such user here (root always is): only the bits for every user can let it in
            groups, privileged = set(), []
        if privileged:
            return (f"approvals.agents: {a}: {privileged[0]}, so it can read the signer's keys: run the reviewer as an "
                    "unprivileged user of its own (docs/approvals.md#the-ai-approver)")
        if acl:
            return (f"approvals.agents: {acl} carries an ACL, which may let {a} in: remove it (macOS: chmod -N; Linux: "
                    "setfacl -b) and keep the signer's data dir its user's alone")
        if link:
            return (f"approvals.agents: {link} is a symbolic link, whose target may let {a} in: make the data dir, its "
                    "keys dir and its keys plain folders and files")
        for p in paths:
            st = os.lstat(p)
            other, group = ((stat.S_IROTH | stat.S_IXOTH, stat.S_IRGRP | stat.S_IXGRP) if stat.S_ISDIR(st.st_mode)
                            else (stat.S_IROTH, stat.S_IRGRP))
            if st.st_uid == uid or st.st_mode & other or st.st_mode & group and st.st_gid in groups:
                return (f"approvals.agents: {a} can open {p}: make the signer's data dir its user's alone (chmod -R "
                        "go-rwx on it, owned by the signer's user), and run the reviewer as a user of its own")
    return None


def _shown_target(target, dotenv, tool):
    """What an approval request's `ai.key` shows of each target: TK-A025's sources as how they were selected and the
    source's scheme, host and port (a path can hold a token; engine._source leaves no space in it); the others' calls
    (their arguments, as canonical JSON) redacted as the approver's copy is (_shown: dotenv values too, redacted before
    JSON escapes a line break), at most 16 of 256 characters each. The full target is in the key's committed digest
    only."""
    def one(rule, k):
        if rule == "TK-A025":
            how, _, url = k.rpartition(" ")
            return f"{how} {'/'.join(url.split('/', 3)[:3])}/…"
        return policy_compile.canonical(_shown(tool, json.loads(k), dotenv))[:256]
    return {r: [one(r, k) for k in v[:16]] for r, v in target.items()}


def _project(path):
    """A project as the AI approver's precedent key names it: its folder's name and 8 hex digits of its path's sha256
    (two folders of the same name stay apart), or None."""
    if not path:
        return None
    name = re.split(r"[\\/]", path.rstrip("/\\"))[-1][:64] or path[:1]
    return f"{name} ({hashlib.sha256(path.encode('utf-8', 'surrogatepass')).hexdigest()[:8]})"


def precedent_key(tool, target, project):
    """(key, its digest) of a call the AI approver may answer: the rules, the tool, what each rule read of the call
    (Engine.target: {rule: [kinds]}) and the project the agent's client named (_project). A precedent matches a call
    by this digest, its tenant and its requester. The project is the agent's process's word, so it only narrows the
    match: two calls whose keys match with their projects match without them (tests/test_approver.py)."""
    key = {"rules": sorted(target), "tool": tool, "target": target, "project": _project(project)}
    return key, "sha256:" + hashlib.sha256(canonical(key)).hexdigest()


def list_cursor(cursor):
    """(phase, the place approval_list's page starts after) of its `cursor`, a place, never an approval, so it holds
    while that approval's run ends: ("L", None) for the first page; "L" and (requested_at, approval id) in the live
    approvals; "E" and (when its run ended, approval id) in the ended ones; ("?", None) for a cursor this signer didn't
    give, which lists nothing."""
    if cursor is None:
        return "L", None
    phase, _, rest = cursor.partition(":")
    key, _, aid = rest.rpartition(":")
    try:
        return ("L", (key, aid)) if phase == "L" and aid else ("E", (float(key), aid)) if phase == "E" and aid else (
            "?", None)
    except ValueError:
        return "?", None


def wide_key(tool, target):
    """The digest of precedent_key's key of a call of `tool` with `target` in any project, each TK-A025 source as the
    same source however it is spelled (engine._source has the scheme and host in lower case already; here a default
    port and a path's trailing slashes go too): an accepted no binds a call of this key (SignerService._bound_by_lesson),
    as the project is the agent's word and a source's spelling its choice. Precedents never match by it."""
    def same(rule, kind):
        how, _, url = kind.rpartition(" ")
        m = re.fullmatch(r"(https?)://(\[[^\]/]*\]|[^/:]*)(?::([0-9]+))?(/.*)?", url) if rule == "TK-A025" else None
        if not m:
            return kind
        port = "" if m[3] is None or int(m[3]) == {"https": 443, "http": 80}[m[1]] else f":{int(m[3])}"
        return f"{how} {m[1]}://{m[2]}{port}{(m[4] or '').rstrip('/')}"
    return precedent_key(tool, {r: sorted({same(r, k) for k in v}) for r, v in target.items()}, None)[1]


def wants_agents(policy):
    """Whether loaded policy `policy` (an Engine) lets agent approvers answer (approval_agent, or a rule's
    approval.agent): the signer refuses to start then unless signer.yaml's approvals.agents names one."""
    return bool(policy.policy.get("approval_agent")) or any("agent" in (r.get("approval") or {})
                                                             for _, r, *_ in policy.rules)


def binds(entry):
    """Whether playbook entry `entry` binds the AI reviewer (SignerService._bound_by_lesson): people said no to calls
    like it, so the signer holds them for a person. Else it is advice the reviewer reads."""
    return entry.get("decision") == "reject"


def _playbook_ref(book):
    """{version, digest} of a tenant's playbook in force (pipeline.approver_state; None: none yet): the digest is over
    its entries, [{id, text}] by id."""
    entries = sorted((book or {"entries": {}})["entries"].items())
    return {"version": (book or {"version": 0})["version"],
            "digest": "sha256:" + hashlib.sha256(canonical([{"id": k, "text": v["text"]} for k, v in entries])).hexdigest()}


def check_identities(approvals, authorize, multi_tenant_apps=(), required=(), tenants=None):
    """The checks of signer.yaml's identity sections that need no store, run by the signer at startup and by
    `tracekit init` on the file it is about to write: the methods `authorize` may grant, register_run apart from
    containment's operator calls, approval_decide_on_behalf and export_run's other calls, and export_run's tenant;
    approvals.agents (_agents); and no harness_binding.required identity among the approvers, break_glass or agents.
    Returns approvals.agents as a set."""
    approvals, authorize = approvals or {}, dict(authorize or {})
    grants = {*REQUESTS, OTLP_IMPORT, CONTENT_READ} - {"content_get"}
    if not all(isinstance(m, list) and set(m) <= grants for m in authorize.values()):
        raise ValueError(f"authorize maps identities to lists of methods out of {sorted(grants)} "
                         "(content_get is granted as content_read)")
    both = sorted(k for k, m in authorize.items() if "register_run" in m and OPERATOR & set(m))
    if both:
        raise ValueError(f"authorize grants {', '.join(both)} both register_run and containment's operator calls: "
                         "an agent's identity can't operate its own containment; give operators an identity of "
                         f"their own ({wiki_url('docs/incidents.md')})")
    exporters = [k for k, m in authorize.items() if "export_run" in m]
    both = [f"{k} ({', '.join(sorted(w))})" for k in sorted(exporters)
            if (w := set(authorize[k]) - EXPORT_READS - {"export_run"})]
    if both:
        raise ValueError(f"authorize grants export_run with calls that write: {'; '.join(both)}. An identity an "
                         "agent writes through would download every run of its tenant and the policy they cite; "
                         f"export_run goes with {', '.join(sorted(EXPORT_READS))} only, so give the people who "
                         f"download runs an identity of their own ({wiki_url('docs/remote-ingest.md')})")
    # a token or OIDC identity can carry its tenant (a token's --tenant, an issuer's tenant claim): checked per call
    loose = sorted(k for k in exporters if k.split(":", 1)[0] not in ("token", "oidc", "person", "group")
                   and lookup(dict(tenants or {}), k) is None)
    if loose:
        raise ValueError(f"authorize grants export_run to {', '.join(loose)}, which `tenants` gives no tenant: "
                         "export_run reads the caller's own tenant, never the default one; map each in `tenants`")
    agents = _agents(approvals, authorize, set(multi_tenant_apps))
    both = sorted(k for k, m in authorize.items() if "register_run" in m and ON_BEHALF in m)
    if both:
        raise ValueError(f"authorize grants {', '.join(both)} both register_run and {ON_BEHALF}: one identity can't "
                         "both run agents and decide approvals on someone's behalf. Remove register_run from its "
                         f"authorize entry, or give {ON_BEHALF} to an identity of its own (the bridge's)")
    for name in ("approvers", "break_glass", "agents"):
        table = {k: True for k in approvals.get(name, ()) if isinstance(k, str)}
        clash = sorted(str(r) for r in required if isinstance(r, str) and lookup(table, r, False))
        if clash:
            raise ValueError(f"harness_binding.required: {', '.join(clash)} is also in approvals.{name}: an identity "
                             "whose runs are bound to a harness is an agent, not an approver")
    return agents


def _escaped(value):
    """`value` with control, format (bidirectional overrides, TAG characters) and default-ignorable characters
    (variation selectors, Hangul fillers) in its strings (and keys) written as \\uXXXX text."""
    if isinstance(value, str):
        return "".join(c if unicodedata.category(c) not in _HIDDEN and not _IGNORABLE.match(c) else
                       f"\\u{ord(c):04x}" if ord(c) <= 0xFFFF else f"\\U{ord(c):08x}" for c in value)
    if isinstance(value, list):
        return [_escaped(v) for v in value]
    return {_escaped(k): _escaped(v) for k, v in value.items()} if isinstance(value, dict) else value


def _unjudged(e):
    """Record `e`'s data as the run's own token reads it: without what agent approvers judged of its calls (an approval
    request's `agent` and `ai`, an AI answer's reason and `relied_on`), which would coach the agent whose call it is.
    People, and a bundle export, read the records whole."""
    d, t = e["data"], e["type"]
    if t == "approval.request":
        return {k: v for k, v in d.items() if k not in ("agent", "ai")}
    if t == "approval.suggested" or t in ("approval", "approval.escalated") and (
            d.get("approver_kind") == "agent" or d.get("by") == "agent" or "relied_on" in d):
        return {k: v for k, v in d.items() if k not in ("reason", "relied_on")}
    return d


def _recorded(identity):
    """An identity as run.registered and approval records carry it."""
    who = person(identity)
    return {"scheme": identity.scheme, "subject": identity.subject[:256], "attested": identity.attested,
            **({"person": who} if who else {})}


def _holder(gw, req):
    """Who holds a call a request decides or answers: (the gateway, the caller it names), or (None, None) for the run's
    client itself (SignerService._hold)."""
    return (subject(gw), req["caller"]) if gw else (None, None)


def _agent(agent_id):
    """A call's event fields for the sub-agent decide named (`agent_id`, as the harness reported it: descriptive, never
    an identity, which the run token's caller is), spawned by the main agent; none for the main agent's own call."""
    return {"agent_id": agent_id, "parent_id": "main"} if agent_id and agent_id != "main" else {}


def _process_identity():
    return CallerIdentity("uid", str(os.getuid()) if hasattr(os, "getuid") else "0", True)


def _person_like(p, persons):
    """Whether approver entry `p` names a person: mapped in `persons`, or an OIDC person or group."""
    return p in persons or p.split(":")[0] in ("oidc", "person", "group")


class Suspensions:
    """The operator-managed suspension list a central signer's replicas share: a JSON file {tenant: {identity or prefix
    (`:*`, `/*`): {by, at, reason?}}}, read again whenever it changes (TokenStore's model). Unreadable:
    calls are refused (`unavailable`), never let through."""

    def __init__(self, path):
        self.path, self.entries, self._stamp, self._lock = path, {}, None, threading.Lock()

    def _read(self):
        try:
            data = json.loads(pathlib.Path(self.path).read_bytes())
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            raise RPCError("unavailable", f"the suspension list is unreadable: {e}") from None
        if not isinstance(data, dict) or not all(isinstance(t, dict) and all(isinstance(v, dict) for v in t.values())
                                                 for t in data.values()):
            raise RPCError("unavailable", f"{self.path} is not a suspension list")
        return data

    def load(self):
        """(the entries, whether they changed since the last load)."""
        try:
            st = os.stat(self.path)
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            stamp = None
        except OSError as e:
            raise RPCError("unavailable", f"the suspension list is unreadable: {e}") from None
        with self._lock:
            if stamp == self._stamp:
                return self.entries, False
            self.entries, self._stamp = self._read(), stamp
            return self.entries, True

    def forget(self):
        """Read the list again on the next load, as if it changed."""
        with self._lock:
            self._stamp = None

    def change(self, tenant, identity, entry):
        """Add (or with `entry` None, lift) the suspension of `identity` in `tenant`; whether the list changed."""
        # lean: read-modify-write under a per-process lock; two replicas changing the list at the same instant can lose
        # one change (the record of it stays): keep the list in Postgres if operators race
        with self._lock:
            data = self._read()
            mine = data.setdefault(tenant, {})
            if (identity in mine) == (entry is not None):
                return False
            if entry is None:
                del mine[identity]
                if not mine:
                    del data[tenant]
            else:
                mine[identity] = entry
            files.write_json(self.path, data)
            return True


class SignerService:
    def __init__(self, data_dir, policy=None, identity=None, tenant="default", tenants=None, limits=Limits(),
                 durability=ACK_ON_WRITE, witnesses=(), acknowledge_rollback=False, open_storage=None, isolation=None,
                 multi_tenant_apps=(), migrators=(), analyzers=(), importers=(), fail_modes=None, grace_s=GRACE_S,
                 idle_s=IDLE_S, bridge=None, origin=None, authorize=None, contact=None, approvals=None,
                 lock_timeout_s=0, fsck_every_s=FSCK_S, clock_skew_s=CLOCK_SKEW_S, rekor=None, otlp=None, otel_out=None,
                 storage_config=None, gateways=(), gateway_mandatory=False, log_key=None, slh_dsa_file=None,
                 harness_binding=None, record_key=None, route=None, oidc=None, decision_keys=None, webhooks=(),
                 notices=None, content=None, gateway_wait_s=GATEWAY_WAIT_S, suspensions=None, posture=None,
                 observe_grace_s=OBSERVE_GRACE_S, verify_tool_results=None, box_daemons=None,
                 witness_start_s=None, grants=None, content_only=False):
        """`identity` answers the in-process SignerAPI calls (default: this process's uid); transports call
        handle_frame with the identity they established. `policy` is a policy2 Engine (default: load_policy()).
        `open_storage()` defaults to the store `storage_config` (the `storage` config section) names, else file storage
        in data_dir/store. `origin` names the log in its checkpoints, `contact` its operator in the logs list.
        `witnesses` cosign its notes (see the module docstring); at start they have `witness_start_s` to answer.
        `multi_tenant_apps`, `migrators`, `analyzers` and `importers` are identities ("scheme:subject"); `tenants` and `authorize` map identities or prefixes (`...:*`, `.../*`) to a tenant and to the methods they may call.
        `isolation` fixes the signer_isolation label of every run (a dev signer: same-user). `bridge`: see RecordLog.
        `approvals`: who answers approvals (the `approvals` config section); None for the dev signer's rules.
        `lock_timeout_s`, `fsck_every_s` (0: no background check) and `clock_skew_s`: see the config keys.
        `rekor`: the `anchors.rekor` config section ({signing_config, trusted_root, every_s}), or None.
        `otlp` ({max_spans}) and `otel_out` ({endpoint, headers}): the config sections, or None.
        `gateways` (identities or prefixes), `gateway_mandatory` and `gateway_wait_s`: see the config keys.
        `log_key`: a signer.logkey key (default: the file key in keys/log.key); it must be the key of the log's notes.
        `slh_dsa_file`: the SLH-DSA secret key file (created on first use) that adds a hybrid line to every note.
        `harness_binding` ({helper, required, harnesses}): the config section, or None.
        `oidc`: the identity.oidc.OidcAuthenticator that checks register_run's principal_token, or None.
        `record_key`: the `record_key` config section: a fresh record key, certified by its issuer, at every start and
        once two thirds of its certificate's validity have passed (else the file key in keys/record.key).
        `route`: the prefix (before a dot) of this signer's run and approval ids, or None.
        `decision_keys`: external system -> its base64 Ed25519 public key (the `decision_keys` config section).
        `webhooks`: the `webhook` config section as webhook.load gives it ({url, events, secret, format?}).
        `content`: the `content` config section (the content vault; see the module docstring), or None (off).
        `suspensions`: the shared suspension list's path (default data_dir/suspensions.json).
        `posture` ({network, tool_calls}), `observe_grace_s` and `verify_tool_results`: see the config keys.
        `box_daemons`: Tracekit Box daemon identity (uid:<n>) -> its engine (see the module docstring).
        `content_only`: internal flag for content-only store readers (`view.store_content_source`): skips startup
        maintenance/sweeps/rebuilds, background threads, refusal flushes, and close snapshots so reads write only
        `content.accessed` records and their checkpoint note."""
        self._content_only = bool(content_only)
        self.box_daemons = dict(box_daemons or {})
        self.grant_ceilings = grantlib.ceilings(grants)   # signer.yaml's grants section: {intent: {currency: max}}
        if not all(isinstance(k, str) and re.fullmatch(r"uid:[0-9]+", k) and v in ENGINES
                   for k, v in self.box_daemons.items()):
            raise ValueError("box_daemons maps a Tracekit Box daemon's uid (uid:<n>: it connects over the Unix socket) "
                             f"to its engine, one of {', '.join(ENGINES)}")
        fail_modes = dict(fail_modes or FAIL_MODES)
        if not all(isinstance(k, str) and v in ("open", "closed") for k, v in fail_modes.items()):
            raise ValueError("fail_modes maps tool classes to open or closed")
        if approvals is not None and not (
                isinstance(approvals, dict) and set(approvals) <= APPROVAL_KEYS
                and approvals.get("self_approval", "deny") in ("allow", "deny")
                and all(isinstance(approvals.get(k, []), list) for k in ("approvers", "break_glass"))
                and isinstance(approvals.get("persons", {}), dict)
                and all(isinstance(v, str) for v in approvals.get("persons", {}).values())
                and isinstance(approvals.get("agents", []), list)
                and all(type(approvals.get(k, 1)) is int and approvals.get(k, 1) > 0
                        for k in ("ttl_s", "agent_consume_s", "agent_timeout_s"))
                and type(approvals.get("person_wait_s", 0)) is int and approvals.get("person_wait_s", 0) >= 0):
            raise ValueError("approvals takes self_approval (allow|deny), approvers, break_glass and agents (identity "
                             "lists), persons (identity -> person id) and ttl_s, agent_consume_s, agent_timeout_s, "
                             "person_wait_s (seconds; person_wait_s 0 or more)")
        required = harness_binding.get("required", ()) if isinstance(harness_binding, dict) else ()
        self._agents = check_identities(approvals, authorize, multi_tenant_apps, required if isinstance(
            required, list) else (), tenants)
        policy = policy or load_policy()
        respond = policy.policy.get("respond", [])
        if any(r["mode"] == "enforce" and r["action"] == "notify" for r in respond) and \
                not any("incident" in w["events"] for w in webhooks):
            raise ValueError("the policy's respond notifies (action notify, mode enforce) but no webhook subscribes to "
                             f"incident events: add `incident` to a webhook's events ({wiki_url('docs/webhooks.md')})")
        # a hold no person can answer is a quarantine (_respond)
        self._people = any(_person_like(p, (approvals or {}).get("persons", {}))
                           for p in (approvals or {}).get("approvers", ()))
        self._fail_closed = any(r["mode"] == "enforce" and r["action"] in ("hold", "quarantine") for r in respond)
        if not self._agents and wants_agents(policy):
            raise ValueError("the policy lets agent approvers answer (approval.agent or approval_agent) but "
                             "approvals.agents names none: add the reviewer's identity there, or take them out of the "
                             "policy")
        unbound = policy_compile.unbound_payments(policy.policy)
        if unbound and any(a.startswith("uid:") for a in self._agents):
            raise ValueError(f"ask rule {unbound[0]}: approval.agent on a payment tool without executor t2, and an agent "
                             "approver that is a local user (a laptop): its approval would bind the arguments the agent "
                             "reported, not what runs. Add executor: t2 to the rule, or take approval.agent off it")
        self._webauthn = (approvals or {}).get("webauthn")
        if self._webauthn is not None and not (
                isinstance(self._webauthn, dict) and set(self._webauthn) == {"rp_id", "origin"}
                and isinstance(self._webauthn["rp_id"], str) and isinstance(self._webauthn["origin"], str)
                and self._webauthn["origin"].startswith(("https://", "http://localhost"))):
            raise ValueError("approvals.webauthn takes rp_id and origin (https://, or http://localhost)")
        otlp = {} if otlp is None else otlp
        if not (isinstance(otlp, dict) and set(otlp) <= {"max_spans"} and isinstance(
                otlp.get("max_spans", 1), int) and otlp.get("max_spans", 1) > 0):
            raise ValueError("otlp takes max_spans (a positive integer)")
        if otel_out is not None and not (
                isinstance(otel_out, dict) and set(otel_out) <= {"endpoint", "headers"}
                and isinstance(otel_out.get("endpoint"), str) and not remote_url_error(otel_out["endpoint"])
                and isinstance(otel_out.get("headers", {}), dict)
                and all(isinstance(v, str) for v in otel_out.get("headers", {}).values())):
            raise ValueError("otel_out takes endpoint (https, or http to loopback) and headers (a string mapping)")
        hb = {} if harness_binding is None else harness_binding
        hs = hb.get("harnesses", {}) if isinstance(hb, dict) else None
        harnesses = harness_helper.normalize_harnesses(
            [{"name": n, **(h if isinstance(h, dict) else {"exe": h})} for n, h in hs.items()]
            if isinstance(hs, dict) else ())
        if not (isinstance(hs, dict) and set(hb) <= {"helper", "required", "harnesses"} and len(harnesses) == len(hs)
                and isinstance(hb.get("helper", ""), str) and isinstance(hb.get("required", []), list)):
            raise ValueError("harness_binding takes helper (a socket path), required (identities) and harnesses "
                             "(name -> an absolute executable path, or {exe, script})")
        named = [*(tenants or ()), *(authorize or ()), *gateways, *multi_tenant_apps, *migrators, *analyzers,
                 *importers, *hb.get("required", ()),
                 *(k for t in ("approvers", "break_glass", "persons", "agents") for k in (approvals or {}).get(t, ()))]
        if any(str(k).startswith("box:") for k in named):
            raise ValueError("a box: identity is a box's agent channel, which gets only the channel's methods "
                             "(channel_open): no other config entry names one")
        try:
            self._decision_keys = {k: crypto.spki(base64.b64decode(v, validate=True))
                                   for k, v in (decision_keys or {}).items()}
        except (AttributeError, TypeError, ValueError):
            self._decision_keys = None
        if self._decision_keys is None or any(crypto.key_alg(v) != "ed25519" for v in self._decision_keys.values()):
            raise ValueError("decision_keys maps system names to base64 Ed25519 public keys")
        self.content = content_config(content)
        self._answer_runs = {}   # expire_content's verdict on each closed run: a run of a person's answers or not
        self._vault_links = {}   # (tenant, run_id) -> (tenant, replay_of or analyzes) | None; cached for _vault_replays
        if posture is not None and not (isinstance(posture, dict) and set(posture) <= {"network", "tool_calls"}
                                        and all(v in ("enforced", "open") for v in posture.values())):
            raise ValueError("posture takes network and tool_calls, each enforced or open (gateway_mandatory is a "
                             "setting of its own)")
        # recorded in each run.registered when the operator asserts anything
        self.posture = {"network": "open", "tool_calls": "open", **(posture or {}), "gateway_mandatory": bool(
            gateway_mandatory)} if posture is not None or gateway_mandatory else None
        self.observe_grace_s = observe_grace_s
        if verify_tool_results not in (None, "record", "refuse"):
            raise ValueError("verify_tool_results is record or refuse")
        self.verify_tool_results = verify_tool_results
        self._unmatched = set()   # (decision_id, result_digest) of a gateway's forms that open no tool.result of it
        self.metrics = metrics.SignerMetrics()
        self._prov_key = os.urandom(32)   # the provenance index's key: per process, as the index is
        self._kept = {}   # policy_hash -> the policy kept in <data_dir>/policies, None if not (_kept_policy)
        self.data_dir = data_dir   # (_kept_policy reads it as the records are replayed, labels.Sources.under)
        authorize = dict(authorize or {})
        keys = os.path.join(data_dir, "keys")
        if open_storage is None and storage_config:
            from tracekit.storage import postgres
            section = storage_config["postgres"]
            open_storage = lambda: postgres.PostgresStorage(postgres.read_dsn(section), durability,  # noqa: E731
                                                            lock_timeout_s, _snapshot_key(keys), self.content["retain"])
        open_storage = open_storage or (lambda: FileStorage(os.path.join(data_dir, "store"), durability,
                                                            self.metrics.fsync_seconds.observe, lock_timeout_s,
                                                            _snapshot_key(keys)))
        storage = open_storage()   # takes the storage lock before anything else
        try:
            _mkdir(keys)
            os.chmod(keys, 0o700)
            storage.snapshot_key = _secret(os.path.join(keys, "snapshot.key"), lambda: os.urandom(32))
            certify = None
            if record_key:
                from tracekit import issuer
                certify, sign = functools.partial(issuer.certify, record_key["issuer"]), None
            else:
                sign = RecordSigner(_secret(os.path.join(keys, "record.key"), lambda: crypto.generate()[0]))
            self.tokens = RunTokens(_secret(os.path.join(keys, "run_token.key"), lambda: os.urandom(32)))
            self._salt_key = _secret(os.path.join(keys, "args_salt.key"), lambda: os.urandom(32))
            self._args_key = AESGCM(_secret(os.path.join(keys, "approval_args.key"), lambda: os.urandom(32)))
            path = os.path.join(keys, "content.key")   # kept once made: what the vault holds stays readable and erasable
            self._content_key = AESGCM(_secret(path, lambda: os.urandom(32))) if (
                self.content["retain"] or os.path.exists(path)) else None
            self.quotas = Quotas(limits)
            salt = _secret(os.path.join(keys, "registry_salt.key"), lambda: os.urandom(32))
            self._log_key = log_key or logkey.FileKey(_secret(os.path.join(keys, "log.key"),
                                                              lambda: crypto.generate()[0]))
            self._slh = slh_dsa_file and _secret(slh_dsa_file, lambda: slh_dsa.keygen()[0], 2 * slh_dsa.PK_SIZE)
            self.anchors = [] if rekor is None else [RekorAnchor(
                rekor["signing_config"], rekor["trusted_root"],
                _secret(os.path.join(keys, "rekor.key"), rekor2.new_key), rekor.get("every_s", rekor2.MIN_EVERY_S))]
            why = agent_key_access(self._agents, data_dir)   # the keys made: what an agent approver could open
            if why:
                raise ValueError(why)
            name = _log_origin(storage, origin, self._log_key.public)
            self.log = RecordLog(storage, open_storage, sign, self.quotas, salt, self.metrics, bridge, certify,
                                 detect.Detector.of(policy), labels.Sources.of(policy, self._kept_policy))
        except BaseException:
            storage.close()
            raise
        self.log.respond = self._respond
        # where the log stood when this process started: a consume before it may have run under a claim this process
        # never saw (_call_claim)
        self._started_at = self.log.head["seq"]
        # (tenant, run) -> (index, key): the key at the index a spool's records reached when a call last stepped to it. One
        # entry for each run the signer holds a spool for, which it never drops from memory (a run's final record replaces
        # its state, never removes it): no cap and no eviction. Memory only: no record or snapshot holds a key.
        self._spool_keys = {}
        self._up_since = now_ts()   # a spool window says whether this process was running when it began (_spool)
        self._suspensions = Suspensions(suspensions or os.path.join(data_dir, "suspensions.json"))
        start = storage.tail_state()["tree_size"]
        self._webhooks = [webhook.Sender(w["url"], set(w["events"]) - {"incident"}, w["secret"],
                                         dropped=self.metrics.webhook_dropped) for w in webhooks
                          if set(w["events"]) - {"incident"}]
        self._webhooks += [webhook.Outbox(
            w["url"], w["secret"], w.get("format", "ocsf"),
            os.path.join(data_dir, f"outbox-{hashlib.sha256(w['url'].encode()).hexdigest()[:16]}.json"),
            lambda lo, hi: self.log.storage.iter_range(lo, hi), self._cited, start, self.metrics.outbox_failures)
            for w in webhooks if "incident" in w["events"]]
        self._webhooks += [webhook.Sender(address, events, None, self.metrics.webhook_dropped, fmt=fmt, home=data_dir,
                                           person_wait_s=(approvals or {}).get("person_wait_s", PERSON_WAIT_S),
                                           holds=self._notice_info, view_url=(notices or {}).get("view_url"))
                           for fmt, address, events in notice.targets(notices, data_dir)]   # what the person is told
        # before the startup checks, so their records go out too; then the containment's own follow-up
        self.log.observers += [w.put for w in self._webhooks] + [self._after_write]
        self.policy, self.isolation = policy, isolation
        # neither a handoff nor a structured-output tool is a missing decide, live or at run.final
        self.log.handoff = lambda tool: self.policy.is_handoff(tool) or self.policy.is_structured_output(tool)
        self.identity = identity or _process_identity()
        self.tenant, self.tenants, self.authorize = tenant, dict(tenants or {}), authorize
        self.multi_tenant_apps, self.migrators, self.analyzers = set(multi_tenant_apps), set(migrators), set(analyzers)
        self.importers = set(importers)
        # run key -> monotonic time of its tailer's last heartbeat (a restart's open runs were tailed until now);
        # (*run key, observer) -> its observer's
        self._beats = {k: time.monotonic() for k in self.log.live if self.log.runs[k].get("tailed")}
        self._beats_lock = threading.Lock()
        # (tenant, observer) -> (monotonic time of its last observe_effect, its process `instance`, a sensor's name, the
        # identities whose runs a sensor covers), under _beats_lock
        self._observers = {}
        # (tenant, observer) -> the instances another took over from: one calling again is a second live process
        self._superseded = collections.defaultdict(lambda: collections.deque(maxlen=64))
        # (*run key, observer) -> whether a kernel sensor's import may say it observed the run: True once it recorded
        # an event of it (with an import per node, only the run's node's does), False for good once it reported a loss
        self._sensed = {}
        self._gateways, self.gateway_mandatory = {k: True for k in gateways}, bool(gateway_mandatory)
        self.gateway_wait_s = gateway_wait_s
        self.fail_modes, self.grace_s, self.idle_s = fail_modes, grace_s, idle_s
        self.otlp_max_spans = otlp.get("max_spans", OTLP_MAX_SPANS)
        self.approvals, self.storage_config, self.oidc = approvals, storage_config, oidc
        self.id_prefix = f"{route}." if route else ""
        self._harnesses, self._helper = harnesses, hb.get("helper")
        self._harness_required = {k: True for k in hb.get("required", ())}
        self._chains, self._chains_lock = {}, threading.Lock()   # pid -> (start time, its chain)
        self.record_key, self._renew_at = record_key, self._renewal()
        self.fsck_every_s, self.clock_skew_s, self._skewed, self._fsck_seen = fsck_every_s, clock_skew_s, set(), set()
        self._snapped = storage.tail_state()["tree_size"]
        self._approvers, self._break_glass = ({k: True for k in (approvals or {}).get(name, ())}
                                              for name in ("approvers", "break_glass"))
        self._persons = dict((approvals or {}).get("persons", {}))
        # the call that set each label, for a person (labels.what; decide's `noted`): log.said. lean: memory, the newest
        # SAID_KEPT: after a restart, or for an approved call, a note says "read a secret"; keep it in the run's state
        # if notes of older labels matter
        self._said = self.log.said
        self.ttl_s, self.agent_consume_s, self.agent_timeout_s, self.person_wait_s = (
            (approvals or {}).get(k, d) for k, d in (("ttl_s", APPROVAL_TTL_S), ("agent_consume_s", AGENT_CONSUME_S),
                                                     ("agent_timeout_s", AGENT_TIMEOUT_S),
                                                     ("person_wait_s", PERSON_WAIT_S)))
        veto = max([r["approval"]["agent"].get("veto_s", 0) for _, r, *_ in policy.rules
                    if "agent" in (r.get("approval") or {})] + [policy.policy.get("approval_agent", {}).get("veto_s", 0)])
        if veto >= self.ttl_s:
            raise ValueError(f"an approval.agent veto_s of {veto} s is not under approvals.ttl_s ({self.ttl_s} s): "
                             "every agent approval would expire before it may run")
        if self._agents and self.person_wait_s >= self.ttl_s:
            raise ValueError(f"approvals.person_wait_s ({self.person_wait_s} s) is not under approvals.ttl_s "
                             f"({self.ttl_s} s): every approval would expire before an agent approver may answer it")
        if self._agents and self.person_wait_s + self.agent_timeout_s > self.ttl_s:
            logging.getLogger(__name__).warning(
                "tracekit signer: approvals.person_wait_s + agent_timeout_s (%s s) is over approvals.ttl_s (%s s): an "
                "approval no agent answers expires before it is handed back to people", self.person_wait_s +
                self.agent_timeout_s, self.ttl_s)
        self._swept = self._noted = time.monotonic()
        self._args_dir = os.path.join(data_dir, "approvals")   # approval_id -> the encrypted args of a live approval
        # lean: passkeys live in this signer's data_dir; one store shared by replicas once a central signer has several
        self._passkeys = json.loads(files.read(data_dir, PASSKEYS) or "{}")
        self._passkeys_lock = threading.Lock()
        self._cond = threading.Condition()
        self._refusals, self._refusals_lock = {}, threading.Lock()
        # export_run: run key -> {latest: the latest note's size when built, sha, data, used: monotonic}, least recently
        # used first; tenant -> the run it is building; and the build rates per identity and per tenant (EXPORT_RATES)
        self._exports, self._exports_lock, self._building = collections.OrderedDict(), threading.Lock(), {}
        self._export_quotas = tuple(Quotas(r) for r in EXPORT_RATES)
        self._stop, self._nudged, self._checkpointing = threading.Event(), threading.Event(), threading.Lock()
        # None: a log an older Tracekit started that had no note yet, under the name it always had
        self.origin = name or f"tracekit.local/{self.log.log_id}"
        self.contact, self.witnesses = contact or self.origin, list(witnesses)
        self._queue, self._queue_lock = storage.witness_queue(), threading.Lock()
        self._anchor = next(((a.pop("size"), a) for a in storage.anchors()[-1:]), None)   # (size, the latest anchor)
        self._wake = {w.name: threading.Event() for w in self.witnesses + self.anchors}
        self._key_down = None   # (since, gapped) while the log key fails to sign
        try:
            self.vkey = checkpoint.vkey(self.origin, checkpoint.ED25519, self._log_key.public)
            vkeys = [self.vkey] + ([checkpoint.vkey(self.origin, checkpoint.HYBRID, self._slh_public)]
                                   if self._slh else [])
            latest = storage.checkpoint_latest()
            if latest:   # the log key is stable: another key (a backend switch, a replaced log.key) never takes over
                origin = latest[1].split("\n", 1)[0]   # signature checks of the note are the rollback check's job
                if (origin, checkpoint.key_id(origin, checkpoint.ED25519, self._log_key.public)) \
                        not in checkpoint.signers(latest[1]):
                    raise ValueError("the configured log key did not sign this log's notes: a log keeps its log key, "
                                     "so switch backends only to a key with the same public key")
                hybrid = [line for line in latest[1].partition("\n\n")[2].splitlines()
                          if len(line) > 4096 and line.startswith(f"{checkpoint.DASH}{origin} ")]   # SLH-DSA lines only
                mine = self._slh and checkpoint.key_id(origin, checkpoint.HYBRID, self._slh_public)
                if hybrid and not any(base64.b64decode(line.rsplit(" ", 1)[1])[:4] == mine for line in hybrid):
                    raise ValueError("this log's notes carry a hybrid line from another SLH-DSA key, or the hybrid key "
                                     "is no longer configured: restore the log's log-slh.key (pinned by verifiers)")
            if not self._content_only:
                d = files.open_dir(data_dir)
                try:
                    files.write(d, "log.vkey", "".join(k + "\n" for k in vkeys).encode("ascii"), 0o644)
                    storage.meta_put("log_vkey", self.vkey)
                    if logkey.HYGIENE.get("core_limit") is not None:   # a serving signer (harden() ran), not a CLI command
                        files.write(d, "hygiene.json", json.dumps(logkey.HYGIENE).encode("ascii"), 0o644)
                    for a in self.anchors:
                        files.write(d, "rekor.pub", (base64.b64encode(a.spki).decode("ascii") + "\n").encode("ascii"), 0o644)
                finally:
                    files.close(d)
                _mkdir(self._args_dir)
                os.chmod(self._args_dir, 0o700)
                # the compiled policy, named by its policy_hash, for `tracekit export --v2` to bundle (the verifier
                # recomputes a run's incidents from it)
                _mkdir(os.path.join(data_dir, "policies"))
                try:
                    _write_new(os.path.join(data_dir, "policies", policy.policy_hash[len("sha256:"):] + ".json"),
                               policy_compile.canonical(policy.policy).encode("utf-8"))
                except FileExistsError:
                    pass
                for aid in os.listdir(self._args_dir):   # left by a crash, or by an approval_request that was rolled back
                    if self.log.approvals.get(aid, {}).get("state") not in LIVE:
                        self._drop_args(aid)
            self._check_notes(acknowledge_rollback)
            self._check_witnesses(witnesses, acknowledge_rollback,
                                  WITNESS_START_S if witness_start_s is None else witness_start_s)
            if self.log.storage.meta("origin") != self.origin:   # past every check of the start: a refused one keeps
                latest = self.log.storage.checkpoint_latest()      # the log's name as it was
                noted = latest and latest[1].split("\n", 1)[0]
                if noted and noted != self.origin:
                    logging.getLogger(__name__).warning("tracekit signer: this log's origin changes from %s to %s "
                                                        "(signer.yaml): its witnesses see a new log", noted, self.origin)
                self.log.storage.meta_put("origin", self.origin)
        except BaseException:
            self.log.close()
            for w in self._webhooks:
                w.close()
            raise
        for name, help, fn in (
                ("tracekit_signer_queue_depth", "Items waiting for the writer.", self.log.queue_depth),
                ("tracekit_signer_fsync_lag_seconds", "Seconds the oldest written but unsynced record has waited.",
                 lambda: self.log.storage.unsynced_s()),
                ("tracekit_signer_open_runs", "Runs registered and not yet closing.",
                 lambda: sum(list(self.log.open_runs.values()))),
                ("tracekit_signer_pending_approvals", "Approvals requested and not yet answered.",
                 lambda: sum(a["state"] == "requested" for a in list(self.log.approvals.values()))),
                ("tracekit_signer_checkpoint_age_seconds", "Seconds since this signer last wrote a checkpoint note "
                 "(since start when it has written none).", lambda: time.monotonic() - self._noted)):
            self.metrics.add(metrics.Gauge(name, help, fn))
        for name, help, fn in (
                ("tracekit_signer_held_runs", "Runs held by an incident (each call asked of a person).",
                 lambda: sum(bool(r.get("held")) for r in list(self.log.runs.values()) if not r["final"])),
                ("tracekit_signer_quarantined_runs", "Runs quarantined by an incident, not yet final.",
                 lambda: sum(bool(r.get("quarantined")) for r in list(self.log.runs.values()) if not r["final"])),
                ("tracekit_signer_suspended_identities", "Suspension list entries this signer enforces.",
                 lambda: sum(list(self.log.contain["enforcing"].values()))),
                ("tracekit_signer_detector_unavailable", "1 while the detector can't vouch for decisions (a restart "
                 "without its state, until the longest window has passed), else 0.",
                 lambda: int(bool(self.log.detector) and time.time() < self.log.det["until"]))):
            self.metrics.add(metrics.Gauge(name, help, fn))
        self.metrics.add(metrics.Gauge(
            "tracekit_signer_witness_lag_records", "Records in the latest record tree note that the witness has not "
            "cosigned yet.", lambda: self._lag(self.witnesses), "witness"))
        self.metrics.add(metrics.Gauge(
            "tracekit_signer_anchor_lag_records", "Records in the latest record tree note not anchored yet.",
            lambda: self._lag(self.anchors), "anchor"))
        self._exporter = None if self._content_only else (otel_out and signer_otel.Exporter(
            otel_out["endpoint"], otel_out.get("headers", {}), lambda key: list(self.log.storage.iter_run(*key)),
            self.metrics.otel_dropped))
        self._ticker = self._checkpointer = self._fsck = None
        self._publishers = []
        if not self._content_only:
            try:   # a run idle past idle_s while the signer was down closes before a call can go on with it: the call that
                self.sweep()   # wakes a dev signer (which exits with no client connected) lands before the ticker's first sweep
            except RPCError:   # storage down: the ticker retries
                pass
            except Exception:   # as the ticker: the signer still starts
                self._loop_error("ticker")
            self._rebuild()   # after the sweep: a run it closed decides nothing more
            self._ticker = threading.Thread(target=self._tick_loop, name="tracekit-signer-ticker", daemon=True)
            self._ticker.start()
            self._checkpointer = threading.Thread(target=self._checkpoint_loop, name="tracekit-signer-checkpointer",
                                                  daemon=True)
            self._checkpointer.start()
            if fsck_every_s:
                self._fsck = threading.Thread(target=self._fsck_loop, name="tracekit-signer-fsck", daemon=True)
                self._fsck.start()
            self._publishers = [threading.Thread(target=self._publish_loop, args=(w,), name=f"tracekit-witness-{i}",
                                                 daemon=True) for i, w in enumerate(self.witnesses + self.anchors)]
            for t in self._publishers:
                t.start()

    def _tamper(self, kind, path, before, after, acknowledged, why):
        """A signed trace.tamper (a rollback is tenant-level); unless acknowledged, client writes are refused."""
        data = {"path": path, "kind": kind, "before": before, "after": after,
                **({"tenant_level": True} if kind == "rollback" else {})}
        if not acknowledged:   # first: client writes stay refused even when the record can't be written now
            self.log.refuse_writes = why + ("; restart with acknowledge_rollback once investigated" if kind == "rollback"
                                            else "; repair the store (tracekit signer fsck) and restart")
        self.log.write(lambda tx: tx.emit(self.log.signer_run(tx), "trace.tamper", data, source="signer"))

    def _check_notes(self, acknowledged):
        """The latest stored note of each tree (the record tree, every registry tree) against the tree: a note of more
        leaves, or of another root at its size, means the log was rolled back or forked."""
        s = self.log.storage
        trees = [(RECORDS, s.tree)] + [(registry_tree(t), s.registry_merkle(t))
                                       for t in sorted(self.log.tenants | set(s.tail_state()["registry"]))]
        for name, tree in trees:
            latest = s.checkpoint_latest(name)
            if latest is None:
                continue
            size, note = latest
            origin, _, root = note.split("\n", 3)[:3]
            path, root = "records" if name == RECORDS else origin, base64.b64decode(root)   # no tenant name in clear
            local = tree.size if tree else 0
            if size > local or tree.root_at(size) != root:
                self._tamper("rollback", path, {"length": size, "hash": "sha256:" + root.hex()},
                               {"length": local, "hash": "sha256:" + (tree.root() if tree else merkle.root([])).hex()},
                               acknowledged, f"the local {path} log ({local} leaves) does not extend its stored "
                                             f"checkpoint ({size}): rolled back")

    def _check_witnesses(self, witnesses, acknowledged, wait_s):
        text, heads, asks = checkpoint.body(self.origin, 0, merkle.root([])), [], []
        try:
            empty = self._note(text, self.origin) if witnesses else None
        except Exception:   # the log key can't sign now (KMS down): no witness can be asked, as when none answers
            empty = None

        def ask(w):
            try:
                heads.append((w.name, w.latest(empty, self.vkey)))
            except Exception:   # unreachable or unreadable: counted as no answer
                pass
        if empty is not None:
            asks = [threading.Thread(target=ask, args=(w,), name="tracekit-witness-start", daemon=True)
                    for w in witnesses]
        for t in asks:
            t.start()
        end = time.monotonic() + wait_s
        for t in asks:   # one that has not answered by then counts as no answer
            t.join(max(0.0, end - time.monotonic()))
        heads = list(heads)   # a late answer goes to the list the threads hold, not this copy
        held = {name: h[0] for name, h in heads}
        files.write_json(os.path.join(self.data_dir, WITNESSED), {w.name: held.get(w.name) for w in witnesses}, 0o644)
        if not witnesses:
            return
        if not heads:
            self.log.write(lambda tx: tx.gap("degraded_unanchored", "no configured witness answered at startup"))
            return
        size, root = max((h for _, h in heads), key=lambda h: h[0])
        local = self.log.storage.tail_state()
        if local["tree_size"] >= size:
            return
        self._tamper("rollback", "records", {"length": size, **({"hash": "sha256:" + root.hex()} if root else {})},
                       {"length": local["tree_size"], "hash": "sha256:" + local["tree_root"].hex()}, acknowledged,
                       f"the local log ({local['tree_size']} records) is behind the witnessed checkpoint ({size}): "
                       "rolled back, or a new store under an old log key and origin (a new log needs a new log key: "
                       "a new data_dir, or with log_key aws_kms a new KMS key; or a new origin in signer.yaml)")

    # --- dispatch ---

    def handle_frame(self, identity, frame):
        req = dict(frame)
        return self.call(identity, req.pop("method", None), req)

    def call(self, identity, method, req):
        try:
            if not isinstance(method, str) or method not in REQUESTS:
                raise RPCError("invalid_request", f"unknown method {str(method)[:64]}")
            if self._is_agent(identity) and method not in AGENT_METHODS:
                raise RPCError("forbidden", f"{subject(identity)[:256]} is an agent approver: it may call "
                                            f"{', '.join(sorted(AGENT_METHODS))} only")
            self._grant(identity, CONTENT_READ if method == "content_get" else method)
            if method not in OPERATOR or not self._in(self._break_glass, identity):   # break-glass can always unsuspend
                self._check_suspended(identity)
            if identity.scheme == "box":   # a box's channel stops with its daemon
                self._check_suspended(identity.claims["daemon"])
            errs = rpc_schema.validate(REQUESTS[method], req)
            if errs:
                raise RPCError("invalid_request", "; ".join(errs))
            self.quotas.check_strings(req)
            return getattr(self, "_" + method)(identity, req)
        except RecursionError:   # nested close to the parser's limit, which checking, hashing or copying exceeds
            e = RPCError("invalid_request", "the request nests too deeply")
            self._refused(identity, e)
            raise e from None
        except rfc8785.CanonicalizationError:   # hashing a record on the writer (rolled back): the same, one level deeper
            e = RPCError("invalid_request", "the request can't be canonicalized (nested too deeply, or a number out of "
                                            "range)")
            self._refused(identity, e)
            raise e from None
        except RPCError as e:
            self._refused(identity, e)
            raise

    def _grant(self, identity, method):
        if self._is_agent(identity) and method not in AGENT_METHODS:   # whatever its groups or prefixes are granted
            raise RPCError("forbidden", f"{subject(identity)[:256]} is an agent approver: it is not authorized for "
                                        f"{method}")
        granted = self._granted(identity)
        if method == "channel_open" and identity.scheme != "box":   # a Box daemon's, never an authorize grant
            granted = {method} if subject(identity) in self.box_daemons else ()
        if method == "run_label_clear" and self.approvals is None and "register_run" in granted:
            return   # a dev signer's: the run's own owner clears its label, self_cleared (_run_label_clear)
        if method == "run_label_clear" and method not in granted:
            raise RPCError("forbidden", f"{subject(identity)[:256]} is not authorized for run_label_clear: on this "
                                        "signer a person clears a run label as an operator (an identity that runs no "
                                        "agent, its authorize entry listing run_label_clear: docs/incidents.md#operators)"
                                        "; without one, the label ends label_inherit_s after the run that set it does")
        if method not in granted:
            raise RPCError("forbidden", f"{subject(identity)[:256]} is not authorized for {method}")

    def _granted(self, identity):
        """What `identity` may call: its `authorize` entries together; unconfigured, a uid's or the dev token's
        defaults (DevToken scopes the token); a box's agent channel, its methods whatever the config says."""
        if identity.scheme == "box":
            return CHANNEL_METHODS
        found = [g for k in keys(identity) if (g := lookup(self.authorize, k)) is not None]
        if not found and not self._is_agent(identity):
            return DEFAULT_GRANTS if identity.scheme == "uid" or subject(identity) == "token:dev" else frozenset()
        return {m for g in found for m in g}

    def _is_agent(self, identity):
        return subject(identity) in self._agents

    def _refused(self, identity, e):
        """Count refusal `e` for the metrics and the next refusal.summary."""
        self.metrics.refusals.inc(e.code)
        now, k = time.time(), (identity.scheme, identity.subject, e.code)
        with self._refusals_lock:
            first, _, n = self._refusals.get(k, (now, now, 0))
            self._refusals[k] = (first, now, n + 1)

    def _loop_error(self, loop):
        """Count and log an unexpected error of a background loop, which carries on with its next round."""
        self.metrics.loop_errors.inc(loop)
        logging.getLogger(__name__).exception("tracekit signer: the %s loop failed; retrying", loop)

    def _renewal(self):
        """Unix time to replace a certified record key: two thirds into its certificate's validity (None: no issuer)."""
        c = self.log.cert and self.log.cert["certificate"]["cert"]
        return c and c["not_after"] - (c["not_after"] - c["not_before"]) / 3

    def rotate_key(self):
        """A fresh record key, certified by the issuer, takes over from the current one (signer.epoch, key.retire)."""
        sign, cert = self.log.certify(self.log.log_id)
        self.log.write(lambda tx: self.log.epoch(tx, sign, cert))
        self._renew_at = self._renewal()
        if self.log.refuse_writes == EXPIRED:   # writes refused only for the expiry resume with the new key
            self.log.refuse_writes = None

    def _renew(self):
        """Replace the record key; while the issuer can't, the current key stays, until its certificate expires: then
        client writes are refused until a renewal succeeds (a key never signs past its certificate)."""
        try:
            self.rotate_key()
        except Exception:   # issuer or storage down
            self._renew_at = time.time() + RENEW_RETRY_S
            self._loop_error("record key renewal")
            c = self.log.cert and self.log.cert["certificate"]["cert"]
            if c and time.time() >= c["not_after"] and not self.log.refuse_writes:
                self.log.refuse_writes = EXPIRED

    def _tick_loop(self):
        flushed, vaulted = time.monotonic(), -math.inf   # retention: on the first tick, then every CONTENT_SWEEP_S
        while not self._stop.wait(TICK_S):
            if self._content_key and time.monotonic() - vaulted >= CONTENT_SWEEP_S:
                try:
                    more = self.expire_content()
                except Exception:   # storage down: the next sweep retries
                    vaulted = time.monotonic()
                    self._loop_error("content retention")
                else:
                    if not more:
                        vaulted = time.monotonic()
            try:
                self.sweep()
            except RPCError:   # storage down: the next tick retries
                pass
            except Exception:
                self._loop_error("ticker")
            if self._renew_at and time.time() >= self._renew_at:
                self._renew()
            if time.monotonic() - flushed >= REFUSAL_WINDOW_S:
                flushed = time.monotonic()
                try:
                    self.flush_refusals()
                except Exception:
                    self._loop_error("ticker")

    def _checkpoint_loop(self):
        """A note after each nudge (a run.final nudges too), at most one per CHECKPOINT_MIN_S, and every CHECKPOINT_S."""
        while True:
            self._nudged.wait(CHECKPOINT_S)
            if self._stop.is_set():   # close() writes the last note
                return
            self._nudged.clear()
            try:
                self.checkpoint()
                if self.log.storage.tree.size - self._snapped >= SNAPSHOT_RECORDS:
                    self.snapshot()
            except (RPCError, StorageUnavailable, OSError):   # storage down: the next round retries
                pass
            except Exception:
                self._loop_error("checkpointer")
            self._stop.wait(CHECKPOINT_MIN_S)

    def snapshot(self):
        """Snapshot the store and the run state, so the next start replays only the records after it."""
        with self._checkpointing:   # no note is stored while the storage snapshots its note index
            size = self.log.storage.tree.size
            self.log.snapshot()
            self._snapped = size

    def _fsck_loop(self):
        while not self._stop.wait(self.fsck_every_s):
            try:
                self.check_store()
            except Exception:
                self._loop_error("fsck")

    def check_store(self):
        """Check the store as `tracekit signer fsck` does, up to the records and registry leaves written so far; new
        problems get one signed trace.tamper{edited} and refuse client writes until a restart."""
        def written(tx):
            t = self.log.storage.tail_state()
            return {"records.jsonl": t["tree_size"], "registry.jsonl": sum(n for n, _ in t["registry"].values())}
        problems = fsck(self.data_dir, self.log.write(written), self.storage_config, record_key=self.record_key)
        new = [p for p in problems if p not in self._fsck_seen]
        if new:   # acknowledge_rollback covers the rollback found at start, never a later finding
            self._fsck_seen.update(new)
            self._tamper("edited", new[0].split(": ")[0][:256], {}, {}, False,
                         f"the background fsck found {len(new)} new problem(s), first: {new[0][:512]}")
        return problems

    def checkpoint(self):
        """Sign and store a note of the record tree when it grew since the latest stored one, then one of each
        tenant's registry tree that grew (its leaves point to records the record note covers). A log key that fails to
        sign leaves the rest unsigned until the next call. Returns whether every tree that grew got its note."""
        def heads(tx):
            s = self.log.storage
            return [(RECORDS, self.origin, s.tree.size, s.tree.root())] + [
                (registry_tree(t), registry.origin(self.origin, self.log.tenant_salt(t)), m.size, m.root())
                for t in sorted(self.log.tenants) if (m := s.registry_merkle(t))]
        with self._checkpointing:   # the checkpointer thread, close_log and close may all call this
            for tree, origin, size, root in self.log.write(heads):
                latest = self.log.storage.checkpoint_latest(tree)
                if size and (latest is None or size > latest[0]):
                    text = checkpoint.body(origin, size, root)
                    try:
                        note = self._note(text, origin)
                    except logkey.KeyUnavailable as e:
                        self._key_failed(e)
                        return False
                    self.log.storage.checkpoint_put(size, note, tree)
                    if tree == RECORDS:
                        self.metrics.checkpoints.inc()
                        self._noted = time.monotonic()
            self._key_down = None
        for wake in self._wake.values():
            wake.set()
        return True

    @property
    def _slh_public(self):
        return checkpoint.SLH_DSA + slh_dsa.public(self._slh)

    def _note(self, text, origin):
        data = text.encode("utf-8")
        note = text + "\n" + checkpoint.log_line(origin, self._log_key.public, self._log_key.sign(data))
        if self._slh:   # lean: pure-Python SLH-DSA, about 1 s per note and tree, one at a time; sign the trees in a
            # process pool (or a native FIPS 205 library) once many tenants' registries grow every round
            note += checkpoint.log_line(origin, self._slh_public, slh_dsa.sign(self._slh, data), checkpoint.HYBRID)
        return note

    def _key_failed(self, e):
        """Count a failed signature of the log key; an outage of LOG_KEY_GAP_S gets one signed degraded_unanchored gap
        (the records since the latest note are in no note)."""
        self.metrics.log_key_failures.inc()
        now = time.time()
        since, gapped = self._key_down or (now, False)
        if not gapped and now - since >= LOG_KEY_GAP_S:
            self.log.write(lambda tx: tx.gap("degraded_unanchored", f"the log key has signed no note since "
                                                                    f"{_iso(since)}: {e}"))
            gapped = True
        self._key_down = since, gapped

    # --- witness publishing ---

    def _publish_loop(self, w):
        wake = self._wake[w.name]
        while True:
            wake.wait(TICK_S)
            if self._stop.is_set():
                return
            wake.clear()
            try:
                trees = self.log.write(lambda tx: [(RECORDS, self.log.storage.tree)] + [
                    (registry_tree(t), self.log.storage.registry_merkle(t)) for t in sorted(self.log.tenants)])
                for tree, merkle_tree in trees[:1] if w in self.anchors else trees:   # anchors: the record tree only
                    self._publish(w, tree, merkle_tree)
            except (RPCError, StorageUnavailable, OSError):   # storage down: the next round retries
                pass
            except Exception:
                self._loop_error("publisher")

    def _check_skew(self, w, ts):
        now = time.time()
        if abs(ts - now) <= self.clock_skew_s:
            self._skewed.discard(w.name)
        elif w.name not in self._skewed:   # one gap per episode, however many notes it spans
            self.log.write(lambda tx: tx.gap("clock_skew", f"witness {w.name} cosigned at {_iso(ts)}, "
                                                           f"{abs(ts - now):.0f} s from the signer's clock ({_iso(now)})"))
            self._skewed.add(w.name)

    def _publish(self, w, tree, merkle_tree):
        latest = self.log.storage.checkpoint_latest(tree)
        with self._queue_lock:
            st = self._queue.setdefault(w.name, {}).setdefault(tree, {"size": 0, "attempts": 0, "next": 0,
                                                                      "since": None, "gapped": False})
            if latest is None or latest[0] <= st["size"] or time.time() < st["next"]:
                return
            old = st["size"]
        size, note = latest
        origin = note.split("\n", 1)[0]
        log_vkey = checkpoint.vkey(origin, checkpoint.ED25519, self._log_key.public)
        try:
            lines = w.add_checkpoint(note, log_vkey, old,
                                     lambda n: self.log.write(lambda tx: merkle_tree.consistency_proof(n, size)))
        except (RPCError, StorageUnavailable):   # storage down: the publish loop retries
            raise
        except Exception as e:   # any other failure is the witness's, and not worth a quick retry
            if not isinstance(e, WitnessError):
                e = WitnessError(f"{w.name}: {type(e).__name__}: {e}", False)
            self.metrics.witness_failures.inc(w.name)
            with self._queue_lock:
                st["attempts"] += 1
                st["since"] = st["since"] or time.time()
                st["next"] = time.time() + (w.every_s if getattr(e, "written", False)   # an anchor Rekor may hold
                                            else BACKOFF_S[1] if not e.retryable
                                            else min(BACKOFF_S[1], BACKOFF_S[0] * 2 ** (st["attempts"] - 1)))
                gap = not st["gapped"] and time.time() - st["since"] >= WITNESS_GAP_S
                reason = f"witness {w.name} has not cosigned {origin} since {_iso(st['since'])}: {str(e)[:512]}"
                self.log.storage.witness_queue_put(self._queue)
            if gap:
                self.log.write(lambda tx: tx.gap("witness_failed", reason))
                with self._queue_lock:
                    st["gapped"] = True
                    self.log.storage.witness_queue_put(self._queue)
            return
        with self._checkpointing:   # merged into the stored note unless a newer note replaced it meanwhile
            stored = self.log.storage.checkpoint_latest(tree)
            if w in self.anchors:   # the stored copy, with the cosignatures merged since
                self._anchor = size, {"note": stored[1] if stored and stored[0] == size else note, **lines}
                self.log.storage.anchor_put(*self._anchor)
            else:
                if stored and stored[0] == size and not signed_by(stored[1].split("\n\n", 1)[1], w.vkey):
                    self.log.storage.checkpoint_put(size, stored[1] + lines, tree)
                a = self._anchor   # and into the anchored copy, which exports use once a newer note replaces it
                if tree == RECORDS and a and a[0] == size and not signed_by(a[1]["note"].split("\n\n", 1)[1], w.vkey):
                    self._anchor = size, dict(a[1], note=a[1]["note"] + lines)
                    self.log.storage.anchor_put(*self._anchor)
        with self._queue_lock:
            st.update(size=size, attempts=0, next=time.time() + getattr(w, "every_s", 0), since=None, gapped=False)
            self.log.storage.witness_queue_put(self._queue)
        if w not in self.anchors:   # a Rekor anchor's time is its TSA's, checked by the verifier
            self._check_skew(w, checkpoint.open_note(log_signed(note, log_vkey) + lines, [log_vkey], [w.vkey])[3][0][1])
        self._wake[w.name].set()   # a newer note may be waiting

    def _lag(self, publishers):
        latest = self.log.storage.checkpoint_latest()
        with self._queue_lock:
            return {w.name: max(0, (latest[0] if latest else 0) - self._queue.get(w.name, {}).get(RECORDS, {}).get(
                "size", 0)) for w in publishers}

    def logs_list(self):
        """This signer's logs (the record log and each tenant's registry log) in the witness network's `logs/v0`
        format, for a witness to register them from."""
        tenants = sorted(self.log.tenants)   # a set of str: copied under the GIL, no writer needed
        public = self._log_key.public
        out = ["logs/v0", ""]
        for origin in [self.origin] + [registry.origin(self.origin, self.log.tenant_salt(t)) for t in tenants]:
            out += [f"vkey {checkpoint.vkey(origin, checkpoint.ED25519, public)}",
                    f"qpd {int(86400 / CHECKPOINT_MIN_S)}", f"contact {self.contact}", ""]
        return "".join(line + "\n" for line in out)

    def tlog(self, path, records=False):
        """The bytes at `path` of the logs' read-only C2SP tlog-tiles API, or None: the record log at /, each tenant's
        registry log at /registry/<id>/ (its origin's suffix), each with `checkpoint` (the latest note), hash tiles
        `tile/<L>/<N>[.p/<W>]` and entry bundles `tile/entries/<N>[.p/<W>]`; and /anchors, the stored Rekor anchors
        as JSON lines. A registry bundle is C2SP's (uint16 length ‖ leaf, per leaf); a record log bundle is JSON lines,
        one record per line, as a record can be longer than a uint16 length. The record log's entry bundles (every
        tenant's records: run ids, tool names, commitments) only with `records` (metrics.serve_records: true); its
        checkpoint and hash tiles, and the registry logs (salted leaves), always."""
        if path == "/anchors":
            return "".join(json.dumps(a) + "\n" for a in self.log.storage.anchors()).encode("utf-8")
        m = TLOG_PATH.fullmatch(path)
        if not m:
            return None
        reg, note, kind, index, width = m.groups()
        tenant = reg and next((t for t in sorted(self.log.tenants)
                               if registry.origin(self.origin, self.log.tenant_salt(t)).endswith("/" + reg)), None)
        if reg and tenant is None:
            return None
        if note:
            latest = self.log.storage.checkpoint_latest(RECORDS if tenant is None else registry_tree(tenant))
            return latest and latest[1].encode("utf-8")
        n, w = int(index.replace("x", "").replace("/", "")), int(width or 256)

        def read(tx):   # lean: on the writer thread, which owns the trees' edges; read tiles off it if monitors poll often
            s = self.log.storage
            tree, lo = s.tree if tenant is None else s.registry_merkle(tenant), n * 256
            level = 0 if kind == "entries" else int(kind)
            count = tree.size >> (8 * level)
            if count < lo + w:
                return None
            if kind == "entries" and tenant is None:
                if not records:
                    return None
                return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in s.iter_range(lo, lo + w)).encode()
            if kind == "entries":
                return b"".join(len(x).to_bytes(2, "big") + x for x in itertools.islice(s.registry_iter(tenant, lo), w))
            return (b"".join(tree.edge[level]) if n == count // 256 else tree.store.get(level, n, 256))[:32 * w]
        return self.log.write(read)

    def close_log(self, wait_s=0):
        """Close the log for good: a signed log.closed{final_seq: its own seq} (a leaf in every tenant's registry),
        then the final notes. Every later write is refused, after a restart too. Waits up to `wait_s` for every witness
        to cosign the final notes; returns whether they all did. A run still open gets a log_closed gap and ends
        first."""
        def fn(tx):
            expired, mine = [], self._approvals_by_run()
            for key in list(self.log.live):
                run = self.log.runs[key]
                tx.emit(run, "capture.gap", {"kind": "log_closed", "reason": "the log was closed while the run was "
                                                                             "open"}, source="signer")
                if not run["closed"]:
                    tx.closing(run, "close_run", source="signer")
                expired += self._finish_run(tx, key, run, mine.get(key, ()))
            tx.emit(self.log.signer_run(tx), "log.closed", {"final_seq": self.log.head["seq"]}, source="signer")
            return expired
        for aid in self.log.write(fn):
            self._drop_args(aid)
        if not self.checkpoint():
            raise RPCError("unavailable", "the log is closed but the log key signed no final note: start the signer once "
                                          "the log key is reachable, and it writes the note")
        deadline = time.monotonic() + wait_s
        while not self._cosigned():
            if time.monotonic() >= deadline:
                return False
            time.sleep(TICK_S / 10)
        return True

    def _cosigned(self):
        """Whether every witness has cosigned the latest note of every tree."""
        trees = [RECORDS] + [registry_tree(t) for t in sorted(self.log.tenants)]
        sizes = {tree: (self.log.storage.checkpoint_latest(tree) or (0,))[0] for tree in trees}
        with self._queue_lock:
            return all(self._queue.get(w.name, {}).get(tree, {}).get("size", 0) >= size
                       for w in self.witnesses for tree, size in sizes.items())

    def _approvals_by_run(self):
        """run key -> the ids of its approvals (on the writer)."""
        # lean: visits every approval on each tick; keep deadline heaps once a signer holds ~100k of them
        mine = {}
        for aid, a in self.log.approvals.items():
            mine.setdefault(a["run_key"], []).append(aid)
        return mine

    def _expire(self, tx, run, aid, reason="ttl"):
        """approval.expired, with why (`reason`: ttl, consume_window, run_final, hold or quarantine), so the person is
        told what happened."""
        a = self.log.approvals[aid]
        tx.set(a, "state", "expired")
        tx.emit(run, "approval.expired", {"approval_id": aid, "reason": reason}, source="signer")
        return aid

    def _held_open(self, key, run):
        """The calls of `run` a gateway decided and may be running (_open_calls)."""
        return [c for c in self._open_calls(key, run) if c.get("via")]

    def _finish_run(self, tx, key, run, aids, now=None):
        """run.final for closing `run`, whose approvals are `aids`, after a gap for each call a gateway holds that has
        no result, one for each other call decided to run that never completed and one for each observer that went
        silent (`now`: a monotonic time); returns the ids of the approvals that expired with it."""
        consumed = {ran(a)[:2]: ran(a)[2] for a in map(self.log.approvals.get, aids) if a["state"] == "consumed"}
        held = self._held_open(key, run)
        for c in held[:DECIDED_GAPS_MAX]:
            tx.emit(run, "capture.gap", {
                "kind": "held_call_unresolved", "tool_use_id": c["tool_call_id"],
                "reason": f"{c['via'][:256]} decided {c['tool_call_id'][:128]} for {str(c.get('caller'))[:256]} and "
                          "recorded no result before the run ended: it may have run"},
                    source="signer", tool_call_id=c["tool_call_id"], attempt=c["attempt"])
        if len(held) > DECIDED_GAPS_MAX:
            n = len(held) - DECIDED_GAPS_MAX
            tx.emit(run, "capture.gap", {"kind": "held_call_unresolved", "missed_events": n,
                                         "reason": f"{n} more calls a gateway decided recorded no result before the "
                                                   f"run ended (the first {DECIDED_GAPS_MAX} have a gap each): they "
                                                   "may have run"}, source="signer")
        expired = [self._expire(tx, run, aid, "run_final") for aid in aids   # nothing consumes them once it is final
                   if self.log.approvals[aid]["state"] in LIVE]

        def superseded(did, c):   # a later decision of the same call completed
            # lean: only the call's latest decision counts as later, so an open decision before a completed one and
            # an open one after it is a gap too; keep each call's completed decisions if calls are decided that often
            last = (run["calls"].get(c["tool_call_id"]) or {}).get("decision_id")
            return last != did and last not in run["decisions"]
        # each open decision that let its call run (allowed, or its call's approval consumed) with no `complete`; the
        # decision a consumed approval names always counts. A call a gateway holds had its held_call_unresolved above
        open_calls = [c for did, c in run["decisions"].items() if c and not c.get("via") and (
            consumed.get((c["tool_call_id"], c["attempt"])) == did
            or (c["decision"] in ("allow", "flag") or (c["tool_call_id"], c["attempt"]) in consumed)
            and not superseded(did, c))]
        for c in open_calls[:DECIDED_GAPS_MAX]:
            tcid = c["tool_call_id"]
            tx.emit(run, "capture.gap", {
                "kind": "decided_not_completed", "tool_use_id": tcid,
                "reason": f"{tcid} ({str(c.get('tool') or '?')[:200]}) was "
                          f"{'approved' if c['decision'] == 'ask' else 'allowed'} and never completed: " + (
                              "the transcript shows its result went back to the model, so it ran; the hook never "
                              "sent its result (its post-call hook did not run, or a client dropped the result); run "
                              "`tracekit doctor` to check the hooks" if tcid in (run.get("rec") or {}).get("sent", ())
                              else "no result reached the signer (the agent stopped or was interrupted, its post-call "
                                   "hook did not run, or a client dropped the result); read the harness's transcript "
                                   "or the app's log for whether it ran, and run `tracekit doctor` to check the hooks")},
                    source="signer", tool_call_id=tcid, attempt=c["attempt"])
        if len(open_calls) > DECIDED_GAPS_MAX:
            n = len(open_calls) - DECIDED_GAPS_MAX
            tx.emit(run, "capture.gap", {"kind": "decided_not_completed", "missed_events": n,
                                         "reason": f"{n} more allowed or approved calls never completed (the first "
                                                   f"{DECIDED_GAPS_MAX} have a gap each): read the run's decisions "
                                                   "with no tool.result next to the harness's transcript or the "
                                                   "app's log for whether they ran"},
                    source="signer")
        observed, sensors = False, set()   # an egress observer, the kernel sensors, covering the run throughout
        for obs, at in self._covering(key).items():
            if (time.monotonic() if now is None else now) - at >= TAILER_LOST_S:
                self._observer_lost(tx, run, obs, at, now)
            elif self._observers.get((key[0], obs), (0, None, None))[2] is None:
                observed = True
            elif self._observers[(key[0], obs)][2] != "openshell" and self._sensed.get((*key, obs)):
                sensors.add(self._observers[(key[0], obs)][2])   # OpenShell reports the sandbox's entrypoint only
        coverage = reconcile.finish(tx, run, self.gateway_mandatory, self.policy.is_handoff,
                                    self.policy.is_structured_output)
        provider = len(reconcile.counted(run["rec"], self.gateway_mandatory, "provider")) if run.get("rec") else 0
        paired = coverage and coverage.pop("paired_by_args", 0)
        tx.set(run, "final", True)
        tx.emit(run, "run.final", {"head_run_seq": run["run_seq"] - 1, "head_hash": run["head"],
                                   **({"coverage": coverage,
                                       "matrix": reconcile.matrix(run["rec"], self.posture or {}, observed,
                                                                  sorted(sensors))}
                                      if coverage else {}),
                                   **({"provider_executed": provider} if provider else {}),
                                   **({"paired_by_args": paired} if paired else {})}, source="signer")
        tx.set(self.log.runs, key, final_run(run))   # its calls, decisions and arguments go
        tx.pop(self.log.live, key)
        for aid in aids:   # all ended now: nothing can use them; people still read them for a while (ENDED_S)
            a = self.log.approvals[aid]
            tx.pop(self.log.approval_index, (*key, a["tool_call_id"], a["attempt"]))
            if a.get("used_by"):
                tx.pop(self.log.approval_index, (*key, *ran(a)[:2]))
            tx.pop(self.log.approvals, aid)
            tx.set(self.log.ended, aid, dict(a, ended=time.time()))
        return expired

    def sweep(self, now=None, wall=None):
        """Close idle runs, write run.final for runs whose grace window has passed, expire approvals and write the
        tailer_lost gap of runs whose tailer stopped its heartbeats. `now`: a monotonic time; `wall`: a time.time()
        for approval expiry."""
        finals, lost = [], []

        def fn(tx):
            t = time.monotonic() if now is None else now
            paused = max(0.0, t - self._swept)
            self._swept = max(self._swept, t)
            w = time.time() if wall is None else wall
            expired, mine, deadline = [], self._approvals_by_run(), _iso(w)
            prune_ended(tx.pop, self.log.ended, w)
            for aid, u in list(self.log.agent["uses"].items()):   # past every budget's window
                if max(u["requested"], u["approved"] or 0) < w - policy_compile.MAX_WINDOW_S:
                    tx.pop(self.log.agent["uses"], aid)
            with self._beats_lock:
                beats = dict(self._beats)
            watched = {}   # run key -> {observer: its last heartbeat}
            for k, at in beats.items():
                if len(k) == 3:
                    watched.setdefault(k[:2], {})[k[2]] = at
            for key in list(self.log.live):
                run, live = self.log.runs[key], [aid for aid in mine.get(key, ())
                                                 if self.log.approvals[aid]["state"] in LIVE]
                waited = t - run["closing_at"] if run["closed"] else -1
                # a call a gateway holds may still complete: wait for it up to gateway_wait_s past the grace window;
                # an observer's last reports, up to observe_grace_s
                if waited >= self.grace_s and (waited >= self.grace_s + self.gateway_wait_s
                                               or not self._held_open(key, run)) and (
                        waited >= self.observe_grace_s or key not in watched):
                    expired += self._finish_run(tx, key, run, mine.get(key, ()), t)
                    finals.append(key)
                    continue
                for aid in live:
                    a = self.log.approvals[aid]
                    if a["expires_at"] <= deadline:
                        expired.append(self._expire(tx, run, aid))
                    elif a.get("consume_by", "~") <= deadline:
                        expired.append(self._expire(tx, run, aid, "consume_window"))
                    elif a["state"] == "requested" and (a.get("agent") or {}).get("eligible") and \
                            not a.get("escalated") and epoch(a["requested_at"]) + self._wait_s(a) \
                            + self.agent_timeout_s <= w:
                        tx.emit(run, "approval.escalated", {
                            "approval_id": aid, "by": "signer",
                            "reason": f"no agent answered within {self.agent_timeout_s} s (agent_timeout_s) of its turn"},
                                source="signer", tool_call_id=a["tool_call_id"])
                if run["closed"]:
                    continue
                if key in beats and t - beats[key] >= TAILER_LOST_S:
                    tx.emit(run, "capture.gap", {"kind": "tailer_lost", "reason": f"no tailer_heartbeat for "
                            f"{t - beats[key]:.0f}s while the run was open: " + (
                                "the log follower stopped or was killed; what the log says after that is not "
                                "recorded: read the log itself for it, and restart `tracekit follow`"
                                if run["source"] == "import" else
                                "the transcript tailer stopped, was killed or never started; what the transcript says "
                                "after that is not recorded: read the transcript itself for it, and run `sudo "
                                "/opt/tracekit/bin/python -I -m tracekit doctor` to check the tailer")},
                            source="signer")
                    lost.append(key)
                for obs, at in watched.get(key, {}).items():
                    if t - at >= TAILER_LOST_S:
                        self._observer_lost(tx, run, obs, at, t)
                        lost.append((*key, obs))
                if any(self.log.approvals[aid]["state"] == "requested" for aid in live):
                    tx.set(run, "active", run["active"] + paused)   # the idle clock pauses while an approval is pending
                elif t - run["active"] >= self.idle_s:
                    tx.closing(run, "idle_timeout", source="signer")
            return expired
        expired = self.log.write(fn)
        with self._beats_lock:   # a lost tailer's or observer's run expects no more heartbeats, a final run none at all
            done = set(finals)
            for k in [k for k in self._beats if k in lost or k[:2] in done]:
                self._beats.pop(k)
            for k in [k for k in self._sensed if k[:2] in done]:
                self._sensed.pop(k)
        if finals:
            self._nudged.set()
        for key in finals if self._exporter else ():
            self._exporter.put(key)
        for aid in expired:
            self._drop_args(aid)
        if expired:
            with self._cond:
                self._cond.notify_all()

    def flush_refusals(self):
        """Write the refusals counted since the last flush as `refusal.summary` records, one per identity and code."""
        with self._refusals_lock:
            counted, self._refusals = self._refusals, {}
        if not counted and not self.log.late:
            return

        def write(tx):
            run = self.log.signer_run(tx)
            for (scheme, subj, code), (first, last, n) in counted.items():
                tx.emit(run, "refusal.summary", {"code": code, "count": n, "from_ts": _iso(first), "to_ts": _iso(last),
                                                 "identity": f"{scheme}:{subj}"[:256]}, source="signer")
            late = self.log.late
            tx.set(vars(self.log), "late", {})   # the writer's counts since the last flush (kept if this write fails)
            for (tenant, run_id), (first, last, by) in late.items():
                n = sum(by.values())
                tx.emit(self.log.signer_run(tx, tenant), "capture.gap", {
                    "kind": "late_activity", "run_id": run_id, "missed_events": n, "from_ts": _iso(first),
                    "to_ts": _iso(last), "reason": f"{n} write(s) to run {run_id} came after its run.final and were "
                    "refused, so the run does not hold them (" + ", ".join(f"{m} {k}" for m, k in sorted(by.items()))
                    + "; a client's first one, from which it learns that the run ended, is not counted): if this "
                    "recurs, check that each client registers a new run once its run ends"}, source="signer")
        try:
            self.log.write(write)
        except RPCError:   # storage down: keep the counts for the next flush
            with self._refusals_lock:
                for k, (first, last, n) in counted.items():
                    f2, l2, n2 = self._refusals.get(k, (first, last, 0))
                    self._refusals[k] = (min(first, f2), max(last, l2), n + n2)

    def close(self):
        if self._stop.is_set():
            return
        self._stop.set()
        self._nudged.set()
        for wake in self._wake.values():
            wake.set()
        if self._ticker:
            self._ticker.join()
        if self._exporter:
            self._exporter.close()
        if self._checkpointer:
            self._checkpointer.join()
        if self._fsck:
            self._fsck.join()
        for t in self._publishers:
            t.join()
        if not self._content_only:
            self.flush_refusals()
        try:
            self.checkpoint()
            if not self._content_only:
                self.snapshot()
        except (RPCError, StorageUnavailable, OSError):   # storage down: the next start's notes cover these records
            pass
        self.log.close()
        for w in self._webhooks:
            w.close()

    # --- helpers ---

    def _authorize(self, identity, req, gw=None):
        """The (tenant, run_id) of a per-run call, after checking its capability token. `gw`: the gateway making the
        call for `identity` (_as_caller), which its own authentication vouches for, so no harness process binds it."""
        tenant = self.tokens.claims(req["run_token"])["tenant"]
        key = (tenant, req["run_id"])
        if key not in self.log.runs:
            raise RPCError("unknown_run", req["run_id"])
        self.tokens.verify(req["run_token"], tenant, req["run_id"], identity)
        run = self.log.runs[key]   # a box's channel: only its own box run's runs (another box run may reuse the box id)
        if identity.scheme == "box" and not run["final"] and run.get("session") != identity.claims["run"]:
            raise RPCError("run_token_invalid", "run token belongs to another box run's channel")
        if gw is None:
            self._check_harness(identity, key)
            if key in self._beats and self._tailer(identity):   # any call of a watched run's tailer shows it alive
                with self._beats_lock:   # checked again here: a sweep that made the run final has dropped its beat
                    if key in self._beats and not self.log.runs[key]["final"]:
                        self._beats[key] = time.monotonic()
        return key

    def _covering(self, key):
        """{observer: its last heartbeat} of the egress observers covering run `key`."""
        # lean: scans the beat map; key it by run if a signer watches ~100k runs at once
        with self._beats_lock:
            return {k[2]: at for k, at in self._beats.items() if len(k) == 3 and k[:2] == key}

    def _observer_lost(self, tx, run, obs, at=None, now=None, lost=None):
        """An observer_lost gap in `run`: observer `obs` silent since `at` (monotonic) until `now`, restarted, or (a
        kernel sensor's import) reporting `lost` events."""
        t = time.monotonic() if now is None else now
        sensor = self._observers.get((run["tenant"], obs), (0, None, None))[2]
        if sensor:
            name = f"the {sensor} import {obs[:256]}"
            what, check = (("OpenShell's events of the sandbox", "Check OpenShell's OCSF export "
                            "([openshell.gateway.otlp.ocsf]), `tracekit openshell-middleware`") if sensor == "openshell"
                           else ("the run's processes, connections and file writes", "Its coverage says processes not "
                                 "observed. Check `tracekit sensor import`, the sensor"))
            why = (f"{name} reported lost events: {privacy.redact_text(lost)[0]}" if lost else
                   f"{name} restarted while the run was open: events its old process had not sent are not in the run"
                   if at is None else f"no observe_effect from {name} for {t - at:.0f}s while the run was open: it "
                   f"stopped or was killed, so {what} from then on are not in the run")
            tx.emit(run, "capture.gap", {"kind": "observer_lost", "sensor": sensor, "reason": (
                f"{why}. {check} and that the import's identity has the observe_effect grant")[:1024]},
                source="signer")
            return
        why = (f"egress observer {obs[:256]} restarted while the run was open: what the old process had not reported "
               "when it ended (up to a minute and a heartbeat of traffic if it was killed, none if it was stopped with "
               "SIGTERM) is not in the run, so its coverage says network not observed; find why the egress proxy "
               "(`tracekit egress serve`) restarted") if at is None else (
            f"no observe_effect from egress observer {obs[:256]} for {t - at:.0f}s while the run was open: it stopped "
            "or was killed, so the run's network traffic from then on was not observed and its coverage says network "
            "not observed; check the egress proxy (`tracekit egress serve`) and that its identity has the "
            "observe_effect grant")
        tx.emit(run, "capture.gap", {"kind": "observer_lost", "reason": why}, source="signer")

    def _tailer(self, identity):
        """Whether `identity` is a transcript tailer's: granted tailer_heartbeat."""
        return any("tailer_heartbeat" in (lookup(self.authorize, k) or ()) for k in keys(identity))

    def _approval(self, key, approval_id):
        a = self.log.approvals.get(approval_id)
        if a is None or a["run_key"] != key:
            raise RPCError("unknown_approval", approval_id)
        return a

    @staticmethod
    def _in(table, identity):
        """Whether any of the identity's keys is in `table` (approvers, break_glass)."""
        return any(lookup(table, k, False) for k in keys(identity))

    def _may_see(self, identity, a):
        """Whether `identity` may see approval `a`: the run's owner, a break-glass identity, or an identity of the
        run's tenant (with a config, only an approver of it or a bridge granted ON_BEHALF); an agent approver, only the
        agent-eligible approvals of its tenant."""
        if self._is_agent(identity):
            return bool((a.get("agent") or {}).get("eligible")) and a["run_key"][0] == self._tenant_of(identity)
        run = self.log.runs[a["run_key"]]
        if identity.scheme == "box":   # a box's agent channel sees its own box run's runs' approvals only
            return owner(identity) == run["owner"] and run.get("session") == identity.claims["run"]
        if owner(identity) == run["owner"] or self._in(self._break_glass, identity):
            return True
        return (self.approvals is None or self._in(self._approvers, identity)
                or any(ON_BEHALF in (lookup(self.authorize, k) or ()) for k in keys(identity))) and \
            a["run_key"][0] == self._tenant_of(identity)

    def _self_approval(self, a, *approver):
        """Whether one of the `approver` identities is approval `a`'s requester, its run's owner or principal, directly
        or as the same person (`persons`)."""
        run = self.log.runs[a["run_key"]]
        theirs = {a["requester"], run["owner"], run.get("principal")}
        theirs |= {self._persons.get(x) for x in theirs}
        return bool(({*approver} | {self._persons.get(x) for x in approver}) & theirs - {None})

    def _visible(self, identity, approval_id):
        a = self.log.approvals.get(approval_id)
        if a is None or not self._may_see(identity, a):
            raise RPCError("unknown_approval", approval_id)
        return a

    def _summary(self, approval_id, a, people):
        """Approval `a` as approval_get and approval_list show it; `people`: the caller is a person who may answer it
        (_a_person), who alone sees what agent approvers said of it (`ai`, an escalation's reason) and whether one may
        answer it now (`agent`): to the agent whose call it is, that would say a person approved a call like it."""
        return {"approval_id": approval_id, "state": a["state"], "run_id": a["run_key"][1],
                **{k: a[k] for k in ("tool_call_id", "attempt", "tool", "rule_ids", "policy_hash", "requester",
                                     "expires_at")}, **({"passkey": True} if a.get("passkey") else {}),
                **({"escalated": True} if a.get("escalated") else {}),
                **({"agent": True} if a["agent_mode"] == "enforce" and people else {}),
                **({"answered": a["answered"]} if a.get("answered") else {}),
                **({"escalation": a["escalation"] if people else {"by": a["escalation"]["by"]}}
                   if a.get("escalation") else {}),
                **({"ai": a["people_ai"]} if a["people_ai"] and people else {})}

    def _person_of(self, identity):
        """The person `identity` is (an OIDC person claim, or approvals.persons' name for it), or None."""
        who = person(identity) or self._persons.get(subject(identity))
        return who[:256] if who else None

    def _a_person(self, identity):
        """Whether `identity` is a person who answers approvals (approvals.approvers or break_glass; a bridge's person,
        or a bridge granted ON_BEHALF, which serves them): never the agent whose run it is, which an AI approver's
        reasons and view would coach."""
        return self.approvals is not None and (
            self._in(self._approvers, identity) or self._in(self._break_glass, identity)
            or any(ON_BEHALF in (lookup(self.authorize, k) or ()) for k in keys(identity)))

    def _may_read_ended(self, identity, a):
        """Whether `identity` reads approval `a` of a run gone final (RecordLog.ended): as it saw it live, but never an
        agent approver, which has nothing left to answer."""
        return not self._is_agent(identity) and self._may_see(identity, a)

    def _ended_views(self, approval_id, a):
        """_agent_views of approval `a` of a run gone final: no agent's answer counts any more (`mode` null), and people
        still read what the agent approvers said of it."""
        return {"agent_mode": None, "people_ai": self._ai(approval_id, a, ended=True) if a.get("agent") else None}

    def _agent_views(self, approval_id, a):
        """(on the writer: they read the run's labels) What approval `a`'s summary shows of agent approvers: `agent_mode`
        (_agent_mode) and `people_ai` (_ai, or None when its request didn't weigh them)."""
        return {"agent_mode": self._agent_mode(a), "people_ai": self._ai(approval_id, a) if a.get("agent") else None}

    def _ai(self, approval_id, a, ended=False):
        """People's view of agent approvers on approval `a`, whose request weighed them (its `agent`): `mode`, how an
        agent's answer counts now (_agent_mode), and `reason`, why (its eligibility, or why it is refused now; `ended`:
        its run went final, so none counts); and `answer`, the latest agent answer (pipeline.agent_state's
        agent_answer), its `view` the view_digest it answered while the signer holds the view it served that approver,
        else its record's commitment to it, and `matched`, the person's approval its yes named (who, when, what it was
        of, while the signer holds it as a precedent). A rule the circuit breaker dropped says why, and how a person
        turns it back on."""
        ans = a.get("agent_answer")
        if ended:
            out = {"mode": None, "reason": "its run ended: no answer counts now"}
        else:
            mode, demoted = self._agent_mode(a), self._demoted(a)
            rules = " ".join((a.get("ai") or {"key": {"rules": ()}})["key"]["rules"])
            out = {"mode": mode, "reason": (
                f"{demoted}, so it only suggests until a person runs `tracekit reviewer enable {rules}`"
                if mode == "shadow" and demoted else "the policy runs it in shadow mode: it suggests, a person decides"
                if mode == "shadow" else a["agent"]["eligible"] and self._agent_refusal(a) or a["agent"]["reason"])}
        if ans:
            served = (a.get("viewed") or {}).get(ans["by"])
            out["answer"] = {k: v for k, v in ans.items() if k not in ("precedent", "record")}
            if served and "view" in ans and self._opens(ans["view"], f"approval.view:{approval_id}", served[0]):
                out["answer"]["view"] = served[0]
            if "precedent" in ans:
                out["answer"]["matched"] = self._precedent_said(ans["precedent"])
        return out

    def _precedent_said(self, pid):
        """Person's approval `pid` that an AI yes named, as people see it: who gave it, when and what it was of, while
        the signer holds it as a precedent. What the agent wrote (its command) and the name are escaped (_escaped)."""
        p = self.log.agent["precedents"].get(pid)
        if p is None:
            return {"approval_id": pid}
        target = _escaped("; ".join(" ".join(v) for v in p["key"]["target"].values()))   # the agent's own words
        return {"approval_id": pid, "by": _escaped(p.get("by", "a person"))[:256], "at": _iso(p["at"]),
                **({"target": target[:1024]} if target else {})}

    def _notice_info(self, aid):
        """What the person's notices say of approval `aid` (notice.Words): from the signer's own record of it, live or
        ended, so a hold asked before a restart is still told. None when the signer holds no such approval."""
        a = self.log.approvals.get(aid) or self.log.ended.get(aid)
        if a is None:
            return None
        agent = a.get("agent") or {}
        live = aid in self.log.approvals and agent.get("eligible")
        return {"tool": a["tool"], "rule_ids": a["rule_ids"], "ai": bool(a.get("ai")), "eligible": bool(live),
                "shadow": bool(live and (self._demoted(a) or any(r["approval"]["agent"]["mode"] == "shadow"
                                                                 for r in self._agent_rules(agent["rules"])))),
                "answered": (a.get("answered") or {}).get("kind"), "by": (a.get("answered") or {}).get("by"),
                "break_glass": bool(a.get("break_glass"))}

    def _wait_s(self, a):
        """How long a person answers approval `a` before an agent may: `person_wait_s` for any approval an agent
        may answer, the AI approver's precedent ones too."""
        return self.person_wait_s if (a.get("agent") or {}).get("eligible") else 0

    def _person_first(self, a):
        """Why an agent may not answer approval `a` yet, or None: a person was told when it was asked and answers
        first; the agent's turn comes `person_wait_s` after the request."""
        wait = self._wait_s(a)
        return wait and time.time() < epoch(a["requested_at"]) + wait and (
            f"a person answers first: an agent approver may answer after {wait} s with no person's answer "
            "(person_wait_s)") or None

    def _agent_refusal(self, a):
        """Why an agent's answer to approval `a` is refused now (people answer it), or None."""
        return ("agent approvals are switched off: people answer it" if self.log.agent["off"] else
                lesson if (lesson := a.get("ai") and self._bound_by_lesson(a["run_key"][0], a["ai"])) else
                "it was escalated: people answer it now" if a["escalated"] else
                "the policy changed since it was requested: people answer it"
                if a["policy_hash"] != self.policy.policy_hash else
                "an agent or a person did not approve this call in this run: people answer it"
                if any(k in self.log.runs[a["run_key"]].get("person_only", {}) for k in person_only_keys(a)) else
                f"{self._unclean_words(self.log.runs[a['run_key']], a['requester'], unclean)} since it was asked: a "
                "person decides" if a.get("ai") and (unclean := self._unclean(self.log.runs[a["run_key"]],
                                                                              a["requester"])) else
                self._switched_off(a) or self._person_first(a))

    def _bound_by_lesson(self, tenant, key):
        """Why an accepted lesson keeps the AI reviewer from a call of `tenant` whose precedent key's digests are `key`'s
        (an approval request's `ai`, or a playbook entry: `digest`, and `wide_digest`, wide_key's: any project, an index
        URL however spelled), or None: a playbook entry in force that says people said no to calls like it (a lesson
        "don't approve … without a person", or an entry "rejected N of N") binds a call with either digest of its own,
        so the signer holds it for a person and no model is asked; the project is the agent's word, and a source's
        spelling its choice, so neither steps around it. An entry that says people approved is advice the reviewer
        reads: it never widens a bound."""
        entries = (self.log.agent["playbook"].get(tenant) or {"entries": {}})["entries"]
        lid = next((k for k, v in sorted(entries.items()) if binds(v) and (
            v.get("digest") == key["digest"] or v.get("wide_digest") and v["wide_digest"] == key.get("wide_digest"))),
            None)
        return lid and f"an accepted lesson {lid} says a person decides calls like this, in any project"

    def _switched_off(self, a):
        """Why a person's switch (approver.switched in its tenant) keeps the AI reviewer from approval `a`, or None:
        off, or on for other rules only. With no switch the policy and signer.yaml decide alone."""
        sw = self.log.agent.get("switch", {}).get(a["run_key"][0])
        if not a.get("ai") or sw is None:
            return None
        who = sw.get("person") or sw["by"]
        if not sw["on"]:
            return f"{who} switched the AI reviewer off: a person decides"
        out = sorted(set(a["ai"]["key"]["rules"]) - set(sw.get("rules") or a["ai"]["key"]["rules"]))
        return f"{who} switched the AI reviewer on for {', '.join(sw['rules'])} only: a person decides" \
            if out else None

    def _agent_mode(self, a):
        """How an agent's answer to approval `a` counts now: "enforce" (it decides), "shadow" (an approval.suggested;
        people decide) or None (only people answer it)."""
        if not (a.get("agent") or {}).get("eligible") or self._agent_refusal(a):
            return None
        return "shadow" if self._demoted(a) or any(r["approval"]["agent"]["mode"] == "shadow"
                                                   for r in self._agent_rules(a["agent"]["rules"])) else "enforce"

    def _demoted(self, a):
        """Why the circuit breaker has dropped a rule of approval `a` (held by approval_agent's rules) to shadow in its
        tenant (pipeline.approver_state), or None."""
        demoted = self.log.agent["demoted"]
        return next((demoted[k] for r in (a.get("ai") or {"key": {"rules": ()}})["key"]["rules"]
                     if (k := f"{a['run_key'][0]}\0{r}") in demoted), None)

    def _on_behalf(self, identity, req):
        """The person a bridge acts for (`on_behalf`, for an identity granted approval_decide_on_behalf), else `identity`.
        The person acts within the bridge's tenant; only a bridge in multi_tenant_apps (a viewer serving several
        tenants) may name the person's tenant."""
        p = req.get("on_behalf")
        if p is None:
            return identity
        self._grant(identity, ON_BEHALF)
        self._runs_no_agents(identity)
        mine = self._tenant_of(identity)
        them = CallerIdentity("oidc", p["subject"], False, {"person": p["person"], "groups": p.get("groups", []),
                                                            "tenant": p.get("tenant", mine)})
        if self._is_agent(them):
            raise RPCError("forbidden", f"{subject(them)[:256]} is an agent approver: no bridge acts for it")
        if self._tenant_of(them) != mine and subject(identity) not in self.multi_tenant_apps:
            raise RPCError("forbidden", f"{subject(identity)[:256]} acts for people of tenant {mine[:64]!r} only")
        self._check_suspended(them)
        return them

    def _passkey(self, identity, aid, a, assertion):
        """The credential id of a passkey assertion that approves `a` for `identity`; RPCError forbidden otherwise."""
        who = person(identity)
        if assertion is None or not who or self._webauthn is None:
            raise RPCError("forbidden", "approving this call needs a passkey assertion")
        with self._passkeys_lock:
            cred = self._passkeys.get(who)
            if cred is None or cred["id"] != assertion["credential_id"]:
                raise RPCError("forbidden", "not the passkey registered for this person")
            try:
                count = webauthn.verify(
                    base64.b64decode(cred["key"]), cred["count"], self._webauthn["rp_id"], self._webauthn["origin"],
                    webauthn.challenge(aid, a["binding_digest"], "approve"),
                    *(webauthn.unb64url(assertion[k]) for k in ("client_data_json", "authenticator_data", "signature")))
            except ValueError as e:
                raise RPCError("forbidden", f"passkey refused: {e}") from None
            self._save_passkeys(dict(self._passkeys, **{who: dict(cred, count=count)}))
        return cred["id"]

    def _save_passkeys(self, passkeys):
        """Replace passkeys.json (under _passkeys_lock), then the in-memory copy."""
        files.write(self.data_dir, PASSKEYS, json.dumps(passkeys).encode("utf-8"))
        self._passkeys = passkeys

    def _seal(self, approval_id, value):
        nonce = os.urandom(12)
        return nonce + self._args_key.encrypt(nonce, canonical(value), approval_id.encode())

    def _unseal(self, approval_id):
        """The signer's copy of an approval's arguments ({"args_source", "args", "reason"?}), None once deleted."""
        try:
            with open(os.path.join(self._args_dir, approval_id), "rb") as f:
                blob = f.read()
        except FileNotFoundError:
            return None
        try:
            return loads_strict(self._args_key.decrypt(blob[:12], blob[12:], approval_id.encode()))
        except InvalidTag:
            raise RPCError("unavailable", f"the stored arguments of {approval_id} do not decrypt") from None

    def _drop_args(self, approval_id):
        try:
            os.unlink(os.path.join(self._args_dir, approval_id))
        except OSError:   # gone already, or left for the next start's cleanup
            pass

    @staticmethod
    def _args(req):
        """(the arguments, their digest sha256(JCS({tool, args}))), or (None, None) when they are not canonical JSON."""
        try:
            args = loads_strict(req["args"]) if req["args_source"] == "raw" else req["args"]
            return args, event_hash({"tool": req["tool"], "args": args})
        except (StrictJSONError, rfc8785.CanonicalizationError):
            return None, None

    def _commit(self, label, digest):
        """A published commitment: HMAC of `digest` under the salt of `label` (a record's salt_label), which the signer
        can reveal to an auditor for that one record."""
        return _commitment(_salt(self._salt_key, label), digest)

    def _same(self, call, digest):
        """Whether `digest` is the args digest the decision `call` was made for."""
        return self._opens(call["commitment"], call["decision_id"], digest)

    def _opens(self, commitment, label, digest):
        return bool(commitment and digest) and hmac.compare_digest(commitment, self._commit(label, digest))

    def _evaluate(self, tool, args, hint, untrusted=None):
        return evaluate(self.policy, tool, args, hint, untrusted)

    def _reasons(self, ids, unread=None, policy=None):
        """The reasons of the deny and ask rules among `ids` that give one, in their order, joined by "; ", then after
        INSTEAD their remedies (what to do instead), each reason and remedy once (two rules that say the same, as
        TK-A043 and TK-A095 on a curl, say it once; at most 1024 chars); an id the engine gives itself, its
        fixed ENGINE_REASONS, after the pack's (a harness that cuts the message keeps the call's own risk first, #520),
        but when a deny rule is among `ids` only the deny rules' (a call that is denied cannot be approved, so the
        message of a hold beside it would say otherwise),
        for TK-SHELL-PARSE its cause's (`unread`: the engine decision's). A flag rule gives none: a flagged call runs,
        so its label is no reason it was denied or held. `policy`: the Engine whose rules these are (this signer's)."""
        if HIDDEN_CODE in ids:   # its reason alone: the call can't be approved, whatever held it
            ids = [HIDDEN_CODE]
        engine_reasons = {**policy_compile.ENGINE_REASONS}
        if cause := engine_reasons["TK-SHELL-PARSE"]["causes"].get(unread):
            engine_reasons["TK-SHELL-PARSE"] = cause
        by = {**engine_reasons, **{r["id"]: r for sec, r, *_ in (policy or self.policy).rules if sec != "flag"}}
        rules = sorted((by[i] for i in ids if i != "TK-UNKNOWN-TOOL" and i in by), key=lambda r: "id" not in r)
        denied = {r["id"] for sec, r, *_ in (policy or self.policy).rules if sec == "deny"} & set(ids)
        if denied:   # no one can approve a deny: a hold's reason and remedy ("have a person approve") would contradict it
            rules = [r for r in rules if r.get("id") in denied]
        why = "; ".join(dict.fromkeys(r.get("reason") or r["label"] for r in rules if r.get("reason") or r.get("label")))
        instead = " ".join(dict.fromkeys(r["remedy"] for r in rules if "remedy" in r))
        return (why + INSTEAD * bool(why and instead) + instead)[:1024]

    def _label_words(self, run, label):
        """What the session did to set `label`: LABEL_WORDS, or that it may have (labels.unseen) when only calls the
        signer never saw could have."""
        said = self._said.get((run["run_id"], label)) or ""
        return f"the session {said}" if said.startswith("may have") else LABEL_WORDS.get(label, f"the session carries {label}")

    def _joined(self, run, rule_ids, engine_ids, run_labels):
        """Why no agent approver answers an ask whose rule ids `rule_ids` differ on the writer from those of the reading
        its eligibility was weighed for (`engine_ids`): the run conditions the run's labels made apply (`run_labels`:
        those labels; TK-Q001 after a secret read, the first to join) or an operator's limit joined it. Its eligibility
        reason, for people and the record."""
        added = [i for i in rule_ids if i not in engine_ids]
        rule = next((r for _, r, *_ in self.policy.rules if r["id"] in added[:1]), {})
        return ("".join(f"{self._label_words(run, x)}, and " for x in run_labels or ())
                + (f"{added[0]} also matched this call" + (f" ({rule['reason']})" if rule.get("reason") else "")
                   if added else "the rules that held this call differ from those its eligibility was weighed for")
                + ": a person decides")[:1024]

    def _agent_rules(self, ids):
        """The rules among rule ids `ids` with approval.agent, and those the policy's approval_agent lists, each as a
        rule whose approval.agent is {mode, veto_s?, run, precedent: true}: bounded by a person's precedent and the
        run's labels instead of argument fields."""
        out = [r for _, r, *_ in self.policy.rules if r["id"] in ids and "agent" in (r.get("approval") or {})]
        aa = self.policy.policy.get("approval_agent")
        if aa:
            text = {**policy_compile.ENGINE_REASONS, **{r["id"]: r for _, r, *_ in self.policy.rules}}
            agent = {**{k: aa[k] for k in ("mode", "veto_s", "run") if k in aa}, "precedent": True}
            out += [{"id": i, **{k: text[i][k] for k in ("reason", "rationale") if k in text.get(i, {})},
                     "approval": {"agent": agent}} for i in aa["rules"] if i in ids]
        return out

    def _eligibility(self, key, identity, tool, args, digest, d, prov):
        """The `agent` of the approval.request of call `d` (an `ask`) of run `key`: {eligible, reason, rules,
        conditions_hash, args_key (the person-only set's key of these arguments), spend (memory only: what an approval
        takes from each sum budget)}; None when none of its rules has approval.agent. Eligible only when every rule
        it asked by (flags aside) has approval.agent and its bounds pass, no rule it matched (flags too) gives it a
        label of approval_agent's run bound (labels.Sources.of_call), the tool is one the policy names exactly,
        no argument carries a value only untrusted content brought and provenance is complete, the run is no replay,
        agent approvals are on and each budget has room; and an install TK-A025 holds pins its source on its line and
        reads no file that may name another (Engine.install_unpinned). Off the writer; the writer checks the run's state
        again."""
        rules = self._agent_rules(d["rule_ids"]) if self._agents else []
        if not rules:
            return None
        # flags aside: the policy's flag rules, and an unmapped tool's TK-UNKNOWN-TOOL where unknown_tools flags it
        flags = {r["id"] for sec, r, *_ in self.policy.rules if sec == "flag"} | (
            {"TK-UNKNOWN-TOOL"} if self.policy.policy.get("unknown_tools") == "flag" else set())
        ids = {r["id"] for r in rules}
        other = next((i for i in d["rule_ids"] if i not in ids | flags), None)
        fields = [r for r in rules if not r["approval"]["agent"].get("precedent")]
        # what approval_agent's rules read (the precedent key's target): read when they alone held the call
        target = self.policy.target(ids, tool, args) if len(fields) < len(rules) and not other else None
        # a label of approval_agent's run bound the call sets itself when it runs, by any rule it matched, flags too
        # (TK-F034: a line the policy can't read that also reads .env)
        own = sorted(self.log.labels.of_call(tool, d["rule_ids"]) & set(self._bound())) if len(fields) < len(
            rules) and self.log.labels else []
        reason = (f"{other} is answered by people" if other else
                  f"{CALL_WORDS[own[0]]}: a person decides" if own else
                  "agent approvals are switched off" if self.log.agent["off"] else
                  "the policy does not name this tool exactly" if fields and tool not in self.policy.policy.get(
                      "tools", {}) else
                  "a replay or findings run is answered by people" if self.log.runs[key].get("replay") else
                  "the decision is nondeterministic" if d.get("nondeterministic") else
                  "an argument carries a value only untrusted content brought into the run, or provenance is not "
                  "complete" if prov else
                  "what the call acts on can't be read, so no person's precedent can match it"
                  if len(fields) < len(rules) and target is None else
                  f"{loose[0][:512]}: a person decides" + (f"; {loose[1]}" if loose[1] else "")
                  if "TK-A025" in ids and (loose := self.policy.install_unpinned(tool, args)) else None)
        spend = {}
        if reason is None:
            try:
                deadline = [engine.REGEX_TIMEOUT_S]
                failed = [c for r in fields for c, ok in self.policy.bounds(r, args, deadline) if not ok]
            except TimeoutError:
                failed = ["a bound's pattern ran out of time"]
            reason = "outside the bounds: " + "; ".join(failed) if failed else None
        if reason is None:
            spend = self._spend(rules, args)
            short = self._short(self._budgets(key[0], subject(identity), rules, time.time()), spend)
            reason = f"the budget of rule {short} is used up" if short else None
        return {"eligible": reason is None, "reason": (reason or f"within the bounds of {', '.join(sorted(ids))}")[:1024],
                "rules": sorted(ids), "args_key": self._commit(f"person_only:{key[0]}:{key[1]}", digest),
                "conditions_hash": "sha256:" + hashlib.sha256(canonical([r["approval"]["agent"] for r in rules])).hexdigest(),
                "spend": spend, **({"target": target, "untrusted": bool(prov)} if target is not None else {})}

    def _run_labels(self, run, requester, tried=True):
        """The run labels (docs/policy-v2.md#run-conditions) a call of `run` that `requester` asks to have approved
        carries now, never from what a client says: the run's own (its run.label records), those its requesters carry
        from another run of theirs (labels.labels_for: its client, delegates and gateway callers, in any tenant and
        under any principal, while that run is open and for label_inherit_s after it ends), those `requester` carries
        so (an identity the run was delegated to that never wrote it is none of its requesters, nor one whose stream a
        crash left unknown), and, for a run registered as continuing an earlier one, whose calls it can't see, every
        label of approval_agent's run bound (_bound). With `tried`, also those calls that didn't run set for the run
        bound alone (labels.tried_for: a denied or held read of a secret), which no run condition reads. A run the
        agent registers afresh or is handed is no way around them. On the writer (labels_for)."""
        have = set(run.get("labels") or ()) | labels.labels_for(self.log, run).keys() | labels.labels_of(
            self.log, requester).keys() | (labels.tried_for(self.log, run, requester).keys() if tried else set())
        if run.get("partial_start"):
            have |= set(self._bound())
        return sorted(have)

    def _bound(self):
        """The labels of approval_agent's run bound; under a policy without approval_agent (a restart under another,
        with holds it made AI-eligible still waiting), every label a run bound may name."""
        return ((self.policy.policy.get("approval_agent") or {}).get("run") or {}).get("clean") or \
            policy_compile.RUN_LABELS

    def _unclean(self, run, requester):
        """The labels of approval_agent's run bound (_bound) that a call of `run` `requester` asks about carries now
        (_run_labels): while one is, people answer its holds."""
        carried = self._run_labels(run, requester)
        return [x for x in self._bound() if x in carried]

    def _unclean_words(self, run, requester, unclean):
        """What people read of the first label of `unclean` (_unclean): what the session did (LABEL_WORDS), or what it
        tried to do when only a call that didn't run set it (TRIED_WORDS)."""
        did = unclean[0] in self._run_labels(run, requester, tried=False)
        return self._label_words(run, unclean[0]) if did else TRIED_WORDS[unclean[0]]

    def _precedents(self, tenant, requester, digest):
        """{approve, reject}: the approval ids of people's answers that count as precedents for a call of `requester`
        in `tenant` with precedent key `digest` now (pipeline.approver_state): not gone bad and at most PRECEDENT_S
        old, newest first, PRECEDENTS_NAMED of each at most."""
        # lean: scans every precedent of the last PRECEDENT_S per check; index them by digest if a signer holds ~100k
        since = time.time() - PRECEDENT_S
        found = sorted(((p["at"], aid, p["decision"]) for aid, p in self.log.agent["precedents"].items()
                        if (p["tenant"], p["requester"], p["digest"]) == (tenant, requester, digest)
                        and not p.get("bad") and p["at"] > since), reverse=True)
        return {x: [aid for _, aid, d in found if d == x][:PRECEDENTS_NAMED] for x in ("approve", "reject")}

    def _approver_request(self, run, tool, target, untrusted, requester, project, dotenv):
        """(the `ai` of an approval.request held only by approval_agent's rules, why an AI answer can't decide it or
        None): its precedent key as shown (_shown_target; no target at all when the run isn't clean) and its digest's
        commitment (precedent_key), the run's labels, `clean` (the run carried no label of the run bound, and no
        argument a value only untrusted content brought: a person's answer to it is a precedent only then), the
        precedents that count now, `asserted: [project]` when the agent's client named the project, and `wide_digest`
        (wide_key's commitment: any project, each source however spelled), which an accepted no binds too."""
        key, plain = precedent_key(tool, target, project)
        # a commitment under the tenant's own salt: equal keys match, and what redaction or the cut left out of the
        # shown key can't be confirmed by guessing it
        digest = self._commit(f"precedent:{run['tenant']}", plain)
        wide = self._commit(f"precedent:{run['tenant']}", wide_key(tool, target))
        unclean, prec = self._unclean(run, requester), self._precedents(run["tenant"], requester, digest)
        clean = not (unclean or untrusted)
        ext = {"key": {**key, "tool": tool[:256], "target": _shown_target(target, dotenv, tool) if clean else {}},
               "digest": digest, "wide_digest": wide, "labels": self._run_labels(run, requester), "clean": clean,
               "precedents": prec, **({"asserted": ["project"]} if project else {})}
        why = (f"{self._unclean_words(run, requester, unclean)}: a person decides" if unclean else
               "an argument came from untrusted content (a web page, an email or a download): a person decides"
               if untrusted else lesson if (lesson := self._bound_by_lesson(run["tenant"], ext)) else
               "no person has approved a call like this one yet (the same rules, tool, target and project, in a "
               "clean session): a person decides" if not (prec["approve"] or prec["reject"]) else
               "people have answered calls like this one both ways: a person decides" if prec["approve"] and prec["reject"]
               else None)
        return ext, why

    def _capped(self, key, run, tool, tcid, agent):
        """Why the signer's state (on the writer) makes an eligible call of run `key` a person's to answer, or None:
        an agent or a person said no to the same call in this run, the run's or the tenant's agent reviews are used up,
        or agent approvals were switched off since the decision."""
        if any(k in run.get("person_only", {}) for k in person_only_keys({"tool": tool, "tool_call_id": tcid,
                                                                          "agent": agent})):
            return "reask_after_reject: an agent or a person did not approve this call in this run; people answer it"
        if run.get("agent_reviews", 0) >= AGENT_REVIEWS_PER_RUN:
            return f"the run has had {AGENT_REVIEWS_PER_RUN} agent reviews; people answer the rest"
        since = time.time() - AGENT_REVIEWS_WINDOW_S
        if sum(u["tenant"] == key[0] and u["requested"] > since for u in self.log.agent["uses"].values()) >= \
                AGENT_REVIEWS_PER_TENANT:
            return f"the tenant has had {AGENT_REVIEWS_PER_TENANT} agent reviews this hour; people answer the rest"
        return "agent approvals are switched off" if self.log.agent["off"] else None

    def _budgets(self, tenant, requester, rules, now):
        """rule id -> {count?, sum?}: what each budget of `rules` has left at `now` for `requester` in `tenant`,
        counted from the agent approvals the records hold."""
        # lean: scans every agent approval of the last MAX_WINDOW_S per check; index them by tenant and rule if a
        # signer holds ~100k
        out, uses = {}, list(self.log.agent["uses"].values())
        for r in rules:
            b = r["approval"]["agent"].get("budget")
            if b is None:
                continue
            used = [u for u in uses if u["approved"] and r["id"] in u["rules"] and u["tenant"] == tenant
                    and (b["scope"] == "tenant" or u["requester"] == requester) and u["approved"] > now - b["window"]]
            out[r["id"]] = {**({"count": b["count"] - len(used)} if "count" in b else {}),
                            **({"sum": b["sum"]["max"] - sum(u["spent"].get(r["id"], 0) for u in used)}
                               if "sum" in b else {})}
        return out

    @staticmethod
    def _spend(rules, args):
        """rule id -> what approving `args` (within the rules' bounds) takes from each rule's sum budget."""
        out = {}
        for r in rules:
            s = r["approval"]["agent"].get("budget", {}).get("sum")
            if s:
                v = args[s["field"]]
                out[r["id"]] = sum(v) if isinstance(v, list) else v
        return out

    @staticmethod
    def _short(left, spend):
        """The first rule whose budget (`left`, from _budgets) can't take `spend`, or None."""
        return next((i for i, b in left.items() if b.get("count", 1) < 1 or b.get("sum", math.inf) < spend.get(i, 0)),
                    None)

    def _key(self, kind, v):
        return hmac.new(self._prov_key, f"{kind}\0{v}".encode("utf-8", "surrogatepass"), "sha256").digest()

    def _keys(self, obj, email_hosts=True, deadline=None):
        """([(kind, provenance index key)] of the values `obj` carries, overflow) (provenance.values)."""
        pairs, overflow = provenance.values(obj, email_hosts, deadline)
        return [(kind, self._key(kind, v)) for kind, v in pairs], overflow

    def _index(self, tx, run, keys, source):
        """Index `keys` (from _keys) as brought into `run` by `source` ({run_seq, trust, tool?, tool_call_id?}), on the
        writer. Trusted content wins over untrusted, whichever came first; past PROVENANCE_MAX entries the index is
        truncated and takes no new values."""
        prov = run.get("prov")
        if prov is None:
            return
        idx = prov["index"]
        for _, k in keys:
            had = idx.get(k)
            if had is None and len(idx) >= PROVENANCE_MAX:
                degrade(tx, prov, "truncated", f"the run's index holds {PROVENANCE_MAX} values")
            elif had is None or had["trust"] == "untrusted" and source["trust"] == "trusted":
                tx.set(idx, k, source)

    def _rebuild(self):
        """After a restart, rebuild the provenance index of each open run from its records and the content vault, each
        in one writer item that also writes the content.accessed of what it read (none without a vault: the index stays
        unavailable). A run whose rebuild fails starts partial."""
        if self._content_key is None:
            return
        # lean: every open run is rebuilt before the signer serves, reading its records and the content of its observes
        # and untrusted results: seconds for a long run (2.5 s for one of 15,800 calls and observes, 10 s for one with
        # 2,000 of 32 KiB each); rebuild a run on its first decide instead if restarts must answer sooner
        for key in [k for k in self.log.live if not self.log.runs[k]["closed"]]:
            def fn(tx, key=key):
                try:
                    prov, read = self._rebuilt(key)
                except Exception as e:   # the content key doesn't open (_data_key), the store can't be read, ...
                    prov, read = {"state": "partial", "reason": f"the index could not be rebuilt after a signer "
                                                                f"restart: {e}"[:256], "index": {}}, []
                tx.set(self.log.runs[key], "prov", prov)
                if prov.get("reason") == CRASHED:   # in the run state until a decision records it, as `continues` is
                    tx.set(self.log.runs[key], "partial_start", CRASHED)
                for i in range(0, len(read), 1000):   # content_accessed's seqs
                    tx.emit(self.log.signer_run(tx, key[0]), "content.accessed", {
                        "principal": "signer", "run_id": key[1], "seqs": read[i:i + 1000],
                        "purpose": "rebuilding the run's provenance index after a signer restart"}, source="signer")
            try:
                self.log.write(fn)
            except Exception:   # its content.accessed not written (storage down): the run's index stays unavailable
                logging.getLogger(__name__).exception("tracekit signer: the provenance index of run %s was not rebuilt",
                                                      key[1])

    def _rebuilt(self, key):
        """(run `key`'s provenance index as _index, _observe and _complete built it, the run_seqs whose content it read),
        from the run's records, checked against its head, and the vault. Trust comes from signed records only: an
        observe's `trust`, and a tool result is untrusted when the policy or one the run's decisions recorded lists its
        tool. A value comes only from content that opens against its record (the vault's binding) and its commitment
        and that redaction left whole: a mark may hide a value, whatever the record's count says. An untrusted record
        whose content can't be read so makes the index partial; trusted content left out only holds more calls."""
        prov, read, tools, head = {"state": "complete", "index": {}}, [], {}, ZERO_HASH
        if self.log.runs[key].get("partial_start"):   # CONTINUES or CRASHED, from the run state or a snapshot
            prov.update(state="partial", reason=self.log.runs[key]["partial_start"])
        decided = False
        policies = {self.policy.policy_hash: self.policy}   # policy_hash -> the policy (None: not kept)
        run, at, dk = {"prov": prov}, types.SimpleNamespace(set=dict.__setitem__), self._data_key(key)
        erased_through = None if dk in (None, ERASED) else self.log.storage.content_erased_through(
            self.log.log_id, *key)
        for r in self.log.storage.iter_run(*key):
            e, d = r["event"], r["event"]["data"]
            if e["run_prev_hash"] != head or event_hash(e) != r["hash"]:
                degrade(at, prov, "partial", f"run_seq {e['run_seq']} breaks the run's chain: run `tracekit signer fsck`")
                return prov, read
            head, seq, t = r["hash"], e["run_seq"], e["type"]
            if t == "policy.decision":
                tools[d["decision_id"]], decided = d["tool"], True
                if d.get("provenance_reason") in (CONTINUES, CRASHED):   # a crash since the snapshot lost the run state
                    degrade(at, prov, "partial", d["provenance_reason"])
                if d["policy_hash"] not in policies:
                    policies[d["policy_hash"]] = self._kept_policy(d["policy_hash"])
            elif t == "capture.gap" and d.get("kind") == "client_counter_gap":
                degrade(at, prov, "partial", d["reason"] + LOST)
            if t == "input.observed":
                source = {"run_seq": seq, "trust": d["trust"]}
            elif t == "tool.result" and d["decision_id"] in tools:
                tool = tools[d["decision_id"]]
                if not any(p.untrusted_results(tool) for p in policies.values() if p):
                    if None in policies.values():
                        degrade(at, prov, "partial", "a policy this run's decisions recorded is not in the signer's "
                                                     f"policies directory: whether {tool[:64]}'s results are untrusted "
                                                     "is unknown")
                    continue
                source = {"run_seq": seq, "tool": tool, "tool_call_id": e["tool_call_id"], "trust": "untrusted"}
            else:
                continue
            blob = None if dk in (None, ERASED) else self.log.storage.content_get(self.log.log_id, *key, seq)
            pruned = blob is None and erased_through is not None and _committed(e) is not None and seq <= erased_through
            value, why = None, "was erased" if dk is ERASED or pruned else "was too large to keep" if blob == b"" else \
                "was not kept" if not blob else None
            if blob:
                try:
                    value = loads_strict(dk.decrypt(blob[:12], blob[12:], self._aad(key, seq, _committed(e))))
                    read.append(seq)
                    c = canonical(value)
                except (InvalidTag, StrictJSONError):
                    why = "does not open against its record"
                else:
                    text = c.decode()
                    why = "does not open its commitment" if not self._opens(
                        _committed(e), salt_label(e), "sha256:" + hashlib.sha256(c).hexdigest()) else \
                        "was redacted" if MARK.search(text) or privacy.NESTED in text else None
            if why:
                if source["trust"] == "untrusted":
                    degrade(at, prov, "partial", f"the content of run_seq {seq} {why}, so the index rebuilt after a "
                                                 "signer restart lacks its values")
                continue
            keys, overflow = self._keys(value)
            self._index(at, run, keys, source)
            if t == "tool.result":
                if overflow:
                    degrade(at, prov, "truncated", f"the result of {e['tool_call_id']} carried more values than are read")
                if d["ok"] and ("result" not in value or _digested(value["result"])):
                    degrade(at, prov, "partial", f"{e['tool_call_id']} ({tool[:64]}) completed with a digest, not its "
                                                 "result")
            elif source["trust"] == "untrusted":
                if overflow:
                    degrade(at, prov, "truncated", f"observed input {seq} carried more values than are read")
                if _digested(value):   # as _observe: its values were never sent
                    degrade(at, prov, "partial", f"observed input {seq} ({d['source'][:64]}) is a digest, not its "
                                                 "content")
        if head != self.log.runs[key]["head"]:
            degrade(at, prov, "partial", "the run's records in the store end before its head: run `tracekit signer fsck`")
        if not decided and key in self.log.unsnapped:   # neither a decision's reason nor the run state can say
            degrade(at, prov, "partial", CRASHED)
        return prov, read

    def _kept_policy(self, policy_hash):
        """The policy (an Engine) with `policy_hash` this signer kept in <data_dir>/policies, or None."""
        if policy_hash in self._kept:
            return self._kept[policy_hash]
        name, kept = policy_hash[len("sha256:"):], None
        if policy_hash.startswith("sha256:") and re.fullmatch("[0-9a-f]{64}", name):
            try:
                with open(os.path.join(self.data_dir, "policies", name + ".json"), "rb") as f:
                    data = f.read()
                kept = Engine(json.loads(data)) if hashlib.sha256(data).hexdigest() == name else None
            except (OSError, ValueError):
                pass
        self._kept[policy_hash] = kept
        return kept

    def _recorded_reason(self, call):
        """The reason of decision `call` as its record gives it (replayed, pipeline.CALL_KEYS): the reasons signed with
        it, then for a deny or ask its rules' reasons in the policy it was decided under (none when that one isn't
        kept). What decide said from memory only is not in the record: a person's earlier no, a constraint's text (a
        name out of the call's arguments), a containment's, the cause of a TK-SHELL-PARSE."""
        policy = self.policy if call.get("policy_hash") in (None, self.policy.policy_hash) else \
            self._kept_policy(call["policy_hash"])
        rules = policy and call["decision"] in ("deny", "ask") and self._reasons(call["rule_ids"], policy=policy)
        return "; ".join(x for x in (*(call.get("reasons") or ()), rules) if x)[:1024]

    def _untrusted_results(self, tool, policy_hash):
        """Whether `tool`'s results are untrusted under this signer's policy or the one its call was decided under
        (`policy_hash`: a restart may have changed it); None when only that one could say and it isn't kept."""
        now = self.policy.untrusted_results(tool)
        if now or policy_hash in (None, self.policy.policy_hash):
            return now
        kept = self._kept_policy(policy_hash)
        return None if kept is None else kept.untrusted_results(tool)

    def _provenance(self, key, args, req):
        """(`untrusted(subject, field)` for the policy, a function giving the decision's provenance fields) of a call
        with `args` in run `key`, decided by event `req`. Whenever the index is not complete (partial, truncated,
        unavailable, partial by the events `req` itself skips, or reading the values took past the decision's deadline:
        timeout) `untrusted` fails closed: every subject is a hit."""
        prov = self.log.runs[key].get("prov")
        # lean: read off the writer, which may be adding to it: a decide racing a batch the storage then refuses may
        # see that batch's values for that moment; read on the writer if that ever matters
        idx = prov["index"] if prov else {}
        st = ({"state": prov["state"], "reason": prov.get("reason")} if prov else
              {"state": "unavailable", "reason": "the index was lost in a signer restart (no content vault to rebuild it "
                                                 "from), so from: untrusted rules hold every call they match for the "
                                                 "rest of this run: answer the holds, or start the task again in a new "
                                                 "run"})
        down = st["state"] == "complete" and self.log.down
        if down:   # a write the storage reported failed may have reached it, unread by the index (RecordLog._recover)
            st = {"state": "partial", "reason": f"the storage failed a write at {down[0]}, which may have reached it: "
                                                "the index can't vouch for a value until it recovers"}
        gap = st["state"] == "complete" and skipped(self.log.runs[key], req)
        if gap:   # a gap this decide reveals: the writer degrades the index with it
            st = {"state": "partial", "reason": (gap + LOST)[:256]}
        deadline, entries = time.monotonic() + PROVENANCE_S, []

        def timeout():
            if st["state"] == "complete":   # an index already not complete keeps its reason, which a rebuild reads
                st.update(state="timeout", reason="reading the call's values took past the decision's deadline")

        def hits(obj):
            keys, overflow = self._keys(obj, False, deadline)
            return [(kind, s) for kind, k in keys if (s := idx.get(k)) and s["trust"] == "untrusted"], overflow
        try:
            # only an index with entries can name an argument (and the record needs every argument's values)
            for field, v in ((args if isinstance(args, dict) else {"value": args}) if idx else {}).items():
                for kind, s in hits(v)[0]:
                    e = {"field": field[:256], "kind": kind,
                         "source": {k: s[k] for k in ("run_seq", "tool", "tool_call_id") if s.get(k) is not None}}
                    if e not in entries:
                        entries.append(e)
        except TimeoutError:
            timeout()

        def untrusted(subject, field=None):
            if field == "link":   # a URL exactly as untrusted content gave it (provenance's `url`), from a complete index
                s = idx.get(self._key("url", subject)) if st["state"] == "complete" and idx and \
                    provenance.norm(subject) == subject else None   # as sent: norm drops what the request carries
                return [("url", s)] if s and s["trust"] == "untrusted" else []
            if st["state"] != "complete":
                return [st["state"]]
            if not idx:
                return []
            if field == "sends_to":   # a canonical host (classes.url_info): looked up as one
                s = idx.get(self._key("host", provenance.host(subject)))
                return [("host", s)] if s and s["trust"] == "untrusted" else []
            try:
                found, overflow = hits(subject)
            except TimeoutError:
                timeout()
                return ["timeout"]
            return found or (["overflow"] if overflow else [])

        def fields():
            # only when there is something to say, so a run with nothing untrusted in its arguments stays readable by
            # a 1.0 verifier (bundle_v2: these fields make a bundle need 1.1)
            if not entries and st["state"] == "complete":
                return {}
            out = {"provenance_state": st["state"]}
            if st["state"] != "complete":
                out["provenance_reason"] = st["reason"]
            if entries:
                out["provenance"] = entries[:PROVENANCE_SHOWN]
            return out
        return untrusted, fields

    def _chain(self, identity):
        """The caller's process chain (harness_helper.chain), [] when it can't be had. Cached per process instance:
        a pid with another start time is another process."""
        pid = identity.claims.get("pid") if identity.scheme == "uid" else None
        if not pid:
            return []
        st = harness_helper.start_time(pid)
        with self._chains_lock:
            hit = self._chains.get(pid)
        if hit and st is not None and hit[0] == st:
            return hit[1]
        try:
            procs = harness_helper.ask(self._helper, pid) if self._helper else harness_helper.chain(pid)
        except (OSError, ValueError):
            return []
        if procs and procs[0].get("start_time") == st:
            with self._chains_lock:
                if len(self._chains) >= 4096:   # lean: drops the whole cache when full; an LRU if hosts churn pids
                    self._chains.clear()
                self._chains[pid] = (st, procs)
        return procs

    def _check_harness(self, identity, key):
        """A call on a run bound to a harness process, from the run's owner, must come from below that process."""
        run = self.log.runs[key]
        bound = run.get("harness")
        if bound and owner(identity) == run["owner"] and tuple(bound) not in {
                (p["pid"], p.get("start_time")) for p in self._chain(identity)[1:]}:
            raise RPCError("forbidden", "not from the run's harness process")

    def _tenant_of(self, identity):
        """The identity's tenant: its own (_own_tenant), else the default."""
        return self._own_tenant(identity) or self.tenant

    def _own_tenant(self, identity):
        """`tenants`' tenant for the identity, else the tenant its named token was issued for (or its OIDC issuer's
        tenant claim, or a box channel's box run's), else None."""
        token = identity.claims.get("tenant") if identity.scheme in ("token", "oidc", "box") else None
        return next((t for k in keys(identity) if (t := lookup(self.tenants, k))), None) or token

    def _certified(self, tenant):
        """RPCError forbidden for a tenant the record key's certificate does not cover: its records would not verify."""
        if self.log.cert and tenant not in self.log.cert["certificate"]["cert"]["tenants"]:
            raise RPCError("forbidden", f"tenant {tenant[:64]!r} is not among the record key's certified tenants")

    @staticmethod
    def _isolation(identity):
        if identity.scheme == "uid" and hasattr(os, "getuid"):
            return "same-user" if identity.subject == str(os.getuid()) else "separate-user"
        # k8s_sa, mtls and tokens other than the dev transport's authenticate over the HTTP transport only
        if identity.scheme in ("k8s_sa", "mtls", "oidc", "token") and subject(identity) != "token:dev":
            return "remote"
        return "unknown"

    # --- containment (docs/incidents.md) ---

    def _scope_keys(self, tenant, scope):
        """The live runs of `tenant` an incident's scope reaches, keyed as detect.Detector._scope keys them."""
        kind, val = scope["kind"], scope["id"]

        def of(r):
            return (r["run_id"] if kind == "run" else r.get("session", r["run_id"]) if kind == "session" else
                    r["owner"] if kind == "owner" else r["people"][1]) or ""
        return [k for k in self.log.live if k[0] == tenant and of(self.log.runs[k])[:256] == val]

    def _open_calls(self, key, run):
        """The calls of `run` (`key`) that may be running: allowed, or approved and consumed, and not completed."""
        def consumed(c):   # the approval it ran under: a retry decided again after a consume never ran
            a = self.log.approvals.get(self.log.approval_index.get((*key, c["tool_call_id"], c["attempt"])))
            return bool(a) and a["state"] == "consumed" and ran(a)[2] == c["decision_id"]
        return [c for c in run["decisions"].values() if c and (c["decision"] in ("allow", "flag") or consumed(c))]

    @staticmethod
    def _done(tx, run, call, did):
        """Note when `call` (decision `did`) completed, as pipeline.finish does on replay."""
        when = time.time()
        tx.set(call, "done", when)
        tx.set(run["finished"], did, call)
        last = run["calls"].get(call["tool_call_id"])
        if last is not None and last is not call and last.get("decision_id") == did:
            tx.set(last, "done", when)

    def _in_flight(self, key, run, skip=None):
        """A response's `in_flight`: the open calls of `run` but decision `skip`."""
        return [{"run_id": key[1], "tool_call_id": c["tool_call_id"], "decision_id": c["decision_id"]}
                for c in self._open_calls(key, run) if c["decision_id"] != skip][:1024]

    def _contain(self, tx, run, kind, iid, scope, by, reason, flight=(), cooldown=0, inherited=False):
        """Hold (`kind` held) or quarantine (quarantined) `run` for incident `iid`, `scope` its scope: its live
        approvals expire and a run.held or run.quarantined records it, with until when new runs of its owner and
        principal inherit it (`cooldown` seconds). A quarantined run stays as it is; a held one is held by `iid` too."""
        if run.get("quarantined") or iid in (run.get("held") or ()):
            return
        key = (run["tenant"], run["run_id"])
        # lean: visits every approval; index them by run (as sweep's _approvals_by_run) if holds become frequent
        for aid, a in list(self.log.approvals.items()):
            if a["run_key"] == key and a["state"] in LIVE:
                self._expire(tx, run, aid, "hold" if kind == "held" else "quarantine")
        until = cooldown and not inherited and _iso(time.time() + cooldown)
        tx.emit(run, "run.held" if kind == "held" else "run.quarantined", {
            "incident_id": iid, "scope": scope, "by": by[:256], "reason": reason[:1024],
            **({"in_flight": flight} if flight else {}), **({"inherited": True} if inherited else {}),
            **({"inherit_until": until} if until else {})}, source="signer")

    def _respond(self, tx, run, e, inc):
        """RecordLog.respond: on the writer, in the item of record `e` of `run`, write the enforced incident `inc` with
        what it does; with `inc` None (decision `e` says its detection state is unavailable) hold `run` under a
        detector_unavailable incident when the policy enforces holds (fail closed). A hold or quarantine reaches every
        live run of the incident's scope."""
        tenant = run["tenant"]
        if inc is None:
            if not self._fail_closed or run.get("held") or run.get("quarantined"):
                return
            inc, rule = {"incident_id": "inc-" + secrets.token_hex(16), "trigger": "detector_unavailable",
                         "rule_ids": [], "scope": {"kind": "run", "id": run["run_id"][:256]},
                         "cites": [{"run_id": e["run_id"], "run_seq": e["run_seq"]}], "mode": "enforce", "actions": [],
                         "would": ["hold"]}, {"action": "hold"}
        else:
            rule = self.log.detector.respond[inc["rule_ids"][0] if inc["trigger"] in ("sequence", "limit")
                                             else inc["trigger"]]
        action, why = rule["action"], None
        if self.log.contain["paused"].get(tenant):
            action, why = None, "the response engine is paused (response_pause): detection records, nothing acts"
        elif action == "hold" and not self._people:
            action, why = "quarantine", ("no person approver is configured (approvals.approvers): a hold no one may "
                                         "answer is a quarantine")
        keys = self._scope_keys(tenant, inc["scope"]) if action in ("hold", "quarantine") else []
        skip = e["data"].get("decision_id") if e["type"] == "policy.decision" else None   # held by _decide itself
        flight = {k: self._in_flight(k, self.log.runs[k], skip) for k in keys}
        actions = [action] if action else []
        every = [c for k in keys for c in flight[k]][:1024]
        iid = inc["incident_id"]
        tx.emit(run, "incident.opened", {**inc, "actions": actions, **({"reason": why[:1024]} if why else {}),
                                         **({"in_flight": every} if every else {})}, source="signer")
        text = f"incident {iid}: {inc['trigger']} {' '.join(inc['rule_ids'])}".strip()
        for k in keys:
            self._contain(tx, self.log.runs[k], "held" if action == "hold" else "quarantined", iid, inc["scope"],
                          "signer", text, flight[k], rule.get("cooldown_s", COOLDOWN_S))

    def _contained(self, run, verdict, rule_ids):
        """(verdict, rule ids, incident id or None) of a call of `run` under its hold or quarantine: quarantined, a
        deny (TK-QUARANTINE; past QUARANTINE_DENIES of them refused unrecorded); held, an ask (TK-HOLD) a person
        answers, unless the policy denies it."""
        if run.get("quarantined"):
            if run.get("quarantine_denies", 0) >= QUARANTINE_DENIES:
                raise RPCError("forbidden", f"{self._why_contained(run)} (past {QUARANTINE_DENIES} recorded denies, "
                                            "calls are refused unrecorded)")
            return "deny", ["TK-QUARANTINE"], run["quarantined"]
        if run.get("held") and verdict != "deny":
            return "ask", rule_ids + ["TK-HOLD"] * ("TK-HOLD" not in rule_ids), run["held"][0]
        return verdict, rule_ids, None

    @staticmethod
    def _why_contained(run):
        """What a caller of a held or quarantined run is told: what happened and what to do."""
        q, h = run.get("quarantined"), " and ".join(run.get("held") or ())
        return (f"run {run['run_id'][:128]} is quarantined by incident {q}: its calls are denied for good; an operator "
                f"reviews it (tracekit signer incidents show {q})" if q else
                f"run {run['run_id'][:128]} is held by incident {h}: each call waits for a person's approval; a person "
                f"ends the hold (tracekit signer incidents resume {run['run_id'][:128]}, or resolve each incident)")

    def _check_suspended(self, identity, tenant=None):
        """RPCError forbidden when the suspension list names one of the identity's keys in its tenant (`tenant`, else
        the identity's). A changed list first gets this signer's identity.suspension records (_enforce)."""
        entries, changed = self._suspensions.load()
        if changed:
            try:
                self.log.write(lambda tx: self._enforce(tx, entries))
            except Exception:
                self._suspensions.forget()   # read and recorded again by the next call
                raise
        mine = entries.get(tenant or self._tenant_of(identity), {})
        hit = next((x for k in keys(identity) if (x := lookup(mine, k)) is not None), None)
        if hit is not None:
            raise RPCError("forbidden", f"{subject(identity)[:256]} is suspended (by {str(hit.get('by'))[:256]} at "
                                        f"{str(hit.get('at'))[:40]}): its calls are refused until an operator lifts "
                                        "the suspension (tracekit signer incidents unsuspend)")

    def _enforce(self, tx, entries):
        """identity.suspension records for the suspension list's entries this signer starts (`enforced`) or stops
        (`lifted`) enforcing."""
        on = self.log.contain["enforcing"]
        mine = {f"{tenant}\0{ident[:256]}" for tenant, ids in entries.items() for ident in ids}
        for k in sorted(mine):
            if not on.get(k):
                tenant, ident = k.split("\0", 1)
                tx.emit(self.log.signer_run(tx, tenant), "identity.suspension",
                        {"identity": ident, "state": "enforced", "by": "signer"}, source="signer")
        for k, v in list(on.items()):
            if v and k not in mine:
                tenant, ident = k.split("\0", 1)
                tx.emit(self.log.signer_run(tx, tenant), "identity.suspension",
                        {"identity": ident, "state": "lifted", "by": "signer"}, source="signer")

    def _after_write(self, records):
        """Observer of written records: the argument copies of approvals a hold or quarantine expired go, and their
        waiters wake."""
        ended = [r["event"]["data"]["approval_id"] for r in records if r["event"]["type"] == "approval.expired"
                 and r["event"]["data"].get("reason") in ("hold", "quarantine")]
        for aid in ended:
            self._drop_args(aid)
        if ended:
            with self._cond:
                self._cond.notify_all()

    def _cited(self, r):
        """The records incident record `r` cites: its related events on a webhook (webhook.Outbox)."""
        # lean: reads each cited run from its start; index records by (run, run_seq) if incidents cite long runs
        return [x for c in r["event"]["data"].get("cites", ()) for x in itertools.islice(
            self.log.storage.iter_run(r["event"]["tenant"], c["run_id"]), c["run_seq"], c["run_seq"] + 1)]

    def _operator(self, identity):
        """The tenant an operator call acts in, the caller's. An identity that owns open runs, or that its keys together
        also grant register_run (the startup check sees each `authorize` entry alone), is an agent's: refused."""
        try:
            self._grant(identity, "register_run")
        except RPCError:
            pass
        else:
            raise RPCError("forbidden", f"{subject(identity)[:256]} is also granted register_run: containment is "
                                        "operated by an identity that runs no agent")
        if self.log.open_runs.get(owner(identity)):
            raise RPCError("forbidden", f"{subject(identity)[:256]} owns open runs: containment is operated by an "
                                        "identity that runs no agent")
        return self._tenant_of(identity)

    def _resolver(self, identity, tenant, run_ids, reason):
        """(person id, break-glass) of whoever resolves an incident or resumes a run for runs `run_ids` of `tenant`: a
        person (OIDC, or mapped in approvals.persons) who is an approver, or break-glass with a reason; never one of
        those runs' owner, principal or requester, directly or as the same person."""
        sub = subject(identity)
        who = person(identity) or self._persons.get(sub)
        if not who:
            raise RPCError("forbidden", f"{sub[:256]} is not a person: resolving and resuming is a person's call (map the "
                                        "identity in approvals.persons, or sign in as an OIDC person)")
        glass = not self._in(self._approvers, identity)
        if glass and not self._in(self._break_glass, identity):
            raise RPCError("forbidden", f"{sub[:256]} is not an approver (approvals.approvers) or break-glass")
        if glass and not (reason or "").strip():
            raise RPCError("forbidden", "a break-glass resolve or resume needs a reason")
        theirs = {a["requester"] for a in list(self.log.approvals.values())
                  if a["run_key"][0] == tenant and a["run_key"][1] in run_ids}
        for rid in run_ids:
            r = self.log.runs.get((tenant, rid)) or {}
            theirs |= {r.get("owner"), r.get("principal"), *r.get("people", ()), *labels.requesters(r)}
        theirs |= {self._persons.get(x) for x in theirs}
        if {sub, owner(identity), who, self._persons.get(sub)} & (theirs - {None}):
            raise RPCError("forbidden", f"{sub[:256]} is the owner, principal or requester of a run this concerns: "
                                        "another person resolves or resumes it")
        return who, glass

    def _incident(self, tenant, iid):
        inc = self.log.contain["incidents"].get(iid)
        if inc is None or inc["tenant"] != tenant:
            raise RPCError("unknown_incident", iid)
        return inc

    def _incident_view(self, iid, inc):
        def state(rid):
            r = self.log.runs.get((inc["tenant"], rid), {})
            return ("final" if r.get("final") else "quarantined" if r.get("quarantined") else
                    "held" if iid in (r.get("held") or ()) else "resumed")
        return {"incident_id": iid, "run_id": inc["run_id"], "ts": inc["ts"], "state": inc["state"],
                **{k: inc[k] for k in ("trigger", "rule_ids", "scope", "mode", "actions")},
                "runs": [{"run_id": rid, "state": state(rid)} for rid in dict.fromkeys(inc["runs"])]}

    def _incident_list(self, identity, req):
        tenant = self._operator(identity)
        # copied on the writer, so only committed states are listed
        items = iter(self.log.write(lambda tx: [
            (iid, self._incident_view(iid, inc)) for iid, inc in self.log.contain["incidents"].items()
            if inc["tenant"] == tenant and req.get("state") in (None, inc["state"])]))
        page, cursor = [], req.get("cursor")
        if cursor is not None:
            for iid, _ in items:
                if iid == cursor:
                    break
        for iid, view in items:
            if len(page) == req.get("limit", LIST_PAGE):
                return {"incidents": page, "next_cursor": page[-1]["incident_id"]}
            page.append(view)
        return {"incidents": page, "next_cursor": None}

    def _incident_show(self, identity, req):
        tenant = self._operator(identity)
        return self.log.write(lambda tx: self._incident_view(req["incident_id"],
                                                             self._incident(tenant, req["incident_id"])))

    def _incident_resolve(self, identity, req):
        """A person resolves an incident: run.resumed in each run it still holds, then incident.resolved in the
        tenant's signer run. Quarantines stay: resolving is not undoing."""
        tenant, iid = self._operator(identity), req["incident_id"]
        reason = req.get("reason") and privacy.redact_text(req["reason"])[0]
        inc = self._incident(tenant, iid)
        who, glass = self._resolver(identity, tenant, [inc["run_id"], *inc["runs"]], reason)
        self.quotas.take_event(identity)
        done = {"incident_id": iid, "by": subject(identity)[:256], "person": who[:256],
                **({"reason": reason} if reason else {}), **({"break_glass": True} if glass else {})}

        def fn(tx, _):
            if self._incident(tenant, iid)["state"] != "open":
                raise RPCError("invalid_request", f"incident {iid} is resolved already")
            resumed = []
            for rid in dict.fromkeys(inc["runs"]):
                run = self.log.runs.get((tenant, rid))
                if run and not run["final"] and iid in (run.get("held") or ()):
                    self._resume(tx, run, iid, done)
                    resumed.append(rid)
            tx.emit(self.log.signer_run(tx, tenant), "incident.resolved", dict(done, resumed=resumed),
                    source="signer", request_id=req["request_id"])
            return {"incident_id": iid, "resumed": resumed}
        return self.log.submit(identity, "incident_resolve", req, fn)

    @staticmethod
    def _resume(tx, run, iid, data, **top):
        """run.resumed: incident `iid` no longer holds `run`; `held_by`, the incidents that still do."""
        tx.emit(run, "run.resumed", {**data, "held_by": [x for x in run["held"] if x != iid]}, source="signer", **top)

    def _run_hold(self, identity, req):
        return self._operator_contain(identity, req, "held")

    def _run_quarantine(self, identity, req):
        return self._operator_contain(identity, req, "quarantined")

    def _operator_contain(self, identity, req, kind):
        """An operator holds or quarantines a run: an incident of trigger `operator` in it, then the response."""
        tenant, method = self._operator(identity), "run_hold" if kind == "held" else "run_quarantine"
        if kind == "held" and not self._people:
            raise RPCError("invalid_request", "no person approver is configured (approvals.approvers), so no one could "
                                              "answer a held call: quarantine the run instead, or configure approvers")
        by, reason = subject(identity)[:256], req.get("reason") and privacy.redact_text(req["reason"])[0]
        self.quotas.take_event(identity)

        def fn(tx, run):
            if run.get("quarantined"):
                raise RPCError("invalid_request", self._why_contained(run))
            iid, scope = "inc-" + secrets.token_hex(16), {"kind": "run", "id": run["run_id"][:256]}
            flight = self._in_flight((tenant, run["run_id"]), run)
            tx.emit(run, "incident.opened", {
                "incident_id": iid, "trigger": "operator", "rule_ids": [], "scope": scope, "cites": [],
                "mode": "enforce", "actions": ["hold" if kind == "held" else "quarantine"], "would": [],
                **({"reason": reason} if reason else {}), **({"in_flight": flight} if flight else {})},
                    source="signer", request_id=req["request_id"])
            self._contain(tx, run, kind, iid, scope, by, reason or f"{method} by {by}", flight, COOLDOWN_S)
            return {"run_id": run["run_id"], "incident_id": iid, "state": kind}
        return self.log.submit(identity, method, req, fn, (tenant, req["run_id"]), late=True)

    def _run_resume(self, identity, req):
        """A person ends a run's holds (a run.resumed for each incident holding it); the incidents stay open. A
        quarantine is final."""
        tenant = self._operator(identity)
        reason = req.get("reason") and privacy.redact_text(req["reason"])[0]
        who, glass = self._resolver(identity, tenant, [req["run_id"]], reason)
        self.quotas.take_event(identity)

        def fn(tx, run):
            if not run.get("held"):
                raise RPCError("invalid_request", f"run {run['run_id'][:128]} is not held" +
                               ("; a quarantine is final" if run.get("quarantined") else ""))
            held = run["held"]
            for i, iid in enumerate(held):
                self._resume(tx, run, iid, {"incident_id": iid, "by": subject(identity)[:256], "person": who[:256],
                                            **({"reason": reason} if reason else {}),
                                            **({"break_glass": True} if glass else {})},
                             **({} if i else {"request_id": req["request_id"]}))
            return {"run_id": run["run_id"], "incident_id": held[0], "state": "resumed"}
        return self.log.submit(identity, "run_resume", req, fn, (tenant, req["run_id"]), late=True)

    def _run_label_clear(self, identity, req):
        """A person ends one of a run's labels (docs/policy-v2.md#run-conditions), recorded as theirs: who may is who may
        resume a run (_resolver), never its owner, principal or requester; on a signer with no approvals config (a dev
        signer, where a person answers their own run's approvals: self_approved), any identity of the run's tenant,
        its owner too, recorded self_cleared, of a label the run set itself: an inherited one is cleared where it came
        from (labels.origin). A run that has ended has its clear in the tenant's signer run (`run_id`), and it ends the
        label for every run that took it from that one (labels.derived): a clear of each open one, and the carry. A later
        record that sets it sets it again. A dev signer's user clears only their own runs' labels (the run's owner or
        another of its requesters)."""
        reason = req.get("reason") and privacy.redact_text(req["reason"])[0]
        mine = self.approvals is None and "register_run" in self._granted(identity)
        if mine:
            tenant, who, glass = self._tenant_of(identity), person(identity) or subject(identity), False
        else:
            tenant = self._operator(identity)
            who, glass = self._resolver(identity, tenant, [req["run_id"]], reason)
        self.quotas.take_event(identity)
        label, rid = req["label"], req["run_id"]

        def clear(**more):
            return {"label": label, "action": "clear", "by": "person", "identity": subject(identity)[:256],
                    "person": who[:256], **({"reason": reason} if reason else {}),
                    **({"break_glass": True} if glass else {}), **({"self_cleared": True} if mine else {}), **more}

        def check(run):
            if mine and owner(identity) not in {run.get("owner"), *labels.requesters(run)}:   # another user's run
                raise RPCError("forbidden", f"run {rid[:128]} is {str(run.get('owner'))[:256]}'s, not "
                                            f"{owner(identity)}'s: on a dev signer a user clears only their own runs' "
                                            "labels")
            if label not in (run.get("labels") or {}):
                raise RPCError("invalid_request", f"run {rid[:128]} doesn't carry {label}")
            if mine and (run.get("label_src") or {}).get(label):   # a copy: the run it came from ends it
                first = labels.origin(self.log, run, label)
                raise RPCError("invalid_request", f"run {rid[:128]} took {label} from run {first[:128]}: clear it "
                                                  f"there (tracekit signer incidents clear-label {first[:128]} --label "
                                                  f"{label}), which ends it for every session that took it from there")

        def fn(tx, run):
            check(run)
            seq = tx.emit(run, "run.label", clear(), source="signer", request_id=req["request_id"])
            return {"run_id": rid, "label": label, "run_seq": seq}

        def ended(tx, _):
            run = self.log.runs[(tenant, rid)]
            check(run)
            gone = labels.derived(self.log, tenant, rid, label) - {f"{tenant}\0{rid}"}
            seq = tx.emit(self.log.signer_run(tx, tenant), "run.label", clear(run_id=rid), source="signer",
                          request_id=req["request_id"])
            for k in sorted(gone):   # each open run that took it from this one
                other = self.log.runs.get(tuple(k.split("\0", 1))) or {}
                if not other.get("closed") and label in (other.get("labels") or {}):
                    tx.emit(other, "run.label", clear(reason=f"it came from run {rid[:128]}, whose label was cleared"),
                            source="signer")
            return {"run_id": rid, "label": label, "run_seq": seq}
        run = self.log.runs.get((tenant, rid))
        if run is not None and (run["closed"] or run["final"]):
            return self.log.submit(identity, "run_label_clear", req, ended)
        return self.log.submit(identity, "run_label_clear", req, fn, (tenant, rid))

    def _response_pause(self, identity, req):
        return self._response(identity, req, False)

    def _response_resume(self, identity, req):
        return self._response(identity, req, True)

    def _response(self, identity, req, enabled):
        """Pause (or resume) the tenant's response engine on this signer: incidents are still detected and written,
        with no action (incident.response)."""
        tenant, by = self._operator(identity), subject(identity)[:256]
        self.quotas.take_event(identity)

        def fn(tx, _):
            tx.emit(self.log.signer_run(tx, tenant), "incident.response", {
                "enabled": enabled, "by": by,
                **({"reason": privacy.redact_text(req["reason"])[0]} if "reason" in req else {})},
                    source="signer", request_id=req["request_id"])
            return {"enabled": enabled}
        return self.log.submit(identity, "response_resume" if enabled else "response_pause", req, fn)

    def _suspend(self, identity, req, lift=False):
        """Add an identity of the caller's tenant to the shared suspension list (or lift it): every replica refuses
        its calls once it reads the list, each writing its own `enforced` record. No token is revoked."""
        tenant, target, method = self._operator(identity), req["identity"], "unsuspend" if lift else "suspend"
        # the entry applies only to identities of `tenant` (_check_suspended); refuse a target `tenants` maps elsewhere
        if lookup(self.tenants, target, tenant) != tenant:
            raise RPCError("forbidden", f"{target[:256]} is not an identity of tenant {tenant[:64]!r}")
        by, reason = subject(identity)[:256], req.get("reason") and privacy.redact_text(req["reason"])[0]
        self.quotas.take_event(identity)
        changed = self._suspensions.change(tenant, target, None if lift else {
            "by": by, "at": _iso(time.time()), **({"reason": reason} if reason else {})})
        if not changed and (identity.scheme, identity.subject, req["request_id"]) not in self.log.done:   # not a retry
            raise RPCError("invalid_request", f"{target[:256]} is {'not suspended' if lift else 'suspended already'}")

        def fn(tx, _):
            tx.emit(self.log.signer_run(tx, tenant), "identity.suspension", {
                "identity": target, "state": "lifted" if lift else "suspended", "by": by,
                **({"reason": reason} if reason else {})}, source="signer", request_id=req["request_id"])
            return {"identity": target, "state": "lifted" if lift else "suspended"}
        return self.log.submit(identity, method, req, fn)

    def _unsuspend(self, identity, req):
        return self._suspend(identity, req, lift=True)

    # --- methods ---

    def _register_run(self, identity, req):
        sub = subject(identity)
        for field, allowed in (("tenant", self.multi_tenant_apps), ("source", self.migrators),
                               ("analyzes", self.analyzers), ("replay_of", self.analyzers), ("box", self.box_daemons)):
            if field in req and sub not in allowed:
                raise RPCError("forbidden", f"{sub[:256]} is not configured to register runs with `{field}`")
        boxed = identity.scheme == "box"   # a box's agent channel: each run it registers is a child of its box run
        if boxed and "parent" in req:
            raise RPCError("forbidden", "a box's agent channel registers each run as a child of its box run: send no "
                                        "`parent`")
        if "box" in req and "parent" in req:   # a labelled run with parent_run is a channel's (pipeline replay)
            raise RPCError("invalid_request", "a box run has no `parent`")
        if ("replay_of" in req) != ("investigation" in req):
            raise RPCError("invalid_request", "a replay run names both `replay_of` and `investigation`")
        harness, procs = None, []
        if self._harnesses:
            procs = self._chain(identity)
            harness, why = harness_helper.match(procs, self._harnesses) if procs else (
                None, "no process chain: no peer pid, or the harness helper did not answer")
            if harness is None and lookup(self._harness_required, sub, False):
                raise RPCError("forbidden", f"not from a registered harness ({why})")
        if "principal_token" in req:
            if "principal" in req:
                raise RPCError("invalid_request", "principal or principal_token, not both")
            if self.oidc is None:
                raise RPCError("invalid_request", "this signer has no oidc issuers to verify a principal_token")
            principal = person(self.oidc.validate(req["principal_token"]))
        else:
            principal = req.get("principal")
        tenant = req.get("tenant") or self._tenant_of(identity)
        self._certified(tenant)
        run_id = req.get("run_id") or self.id_prefix + secrets.token_hex(16)
        if not run_id.startswith(self.id_prefix):
            raise RPCError("invalid_request", f"this signer's run ids start with {self.id_prefix!r}")
        parent = {"run_id": identity.claims["run"]} if boxed else req.get("parent")
        if parent and not boxed:   # the caller holds the parent run's token, for a run of the same tenant
            try:
                self.tokens.verify(parent["run_token"], tenant, parent["run_id"], identity)
            except RPCError as e:
                raise RPCError(e.code, f"parent: {e.message}; pass the parent run's handle, as the identity it was "
                                       "issued to, for a child run of the same tenant") from None
        own, caller = owner(identity), req.get("caller")
        # a gateway registering the run of a client it serves (the OpenShell middleware's of a sandbox): the run counts
        # against the gateway's open runs for that client, as its calls do against its rate for that client, and
        # against its gateway_open_runs for all of them (a name it makes up is a fresh client)
        if caller is not None and not lookup(self._gateways, sub, False):
            raise RPCError("forbidden", f"{sub[:256]} is not a configured gateway")
        client = caller and CallerIdentity(*caller.split(":", 1), True)
        if client:
            self._check_suspended(client)
        count = own if caller is None else json.dumps([own, caller])   # the open_runs entry it counts in
        # another system's log, which tracekit.follow reads: no layer here gates or reports its calls (an OTLP import's)
        imported = sub in self.importers
        self.quotas.take_event(*((client, identity) if client else (identity,)))

        def fn(tx, _):
            if (tenant, run_id) in self.log.runs:
                raise RPCError("run_exists", run_id)
            for field in ("analyzes", "replay_of"):
                if field in req and (tenant, req[field]) not in self.log.runs:
                    raise RPCError("unknown_run", req[field])
                if field in req and self.log.runs[(tenant, req[field])].get("replay"):
                    raise RPCError("invalid_request", f"{req[field]} is a findings or replay run: name the run it is "
                                                      "about")
            up = parent and self.log.runs.get((tenant, parent["run_id"]))
            if parent and not up:
                raise RPCError("unknown_run", f"{parent['run_id']}: register the child run on its parent's signer")
            if boxed and up["closed"]:
                raise RPCError("run_closed", f"box run {parent['run_id']} is closed: its box is stopping")
            if up and up["final"]:
                raise RPCError("run_closed", f"parent run {parent['run_id']} is final: start the child run from an "
                                             "open run, or without `parent`")
            n = self.log.open_runs.get(count, 0)
            self.quotas.check_count("open_runs", n)
            if client:   # lean: sums the gateway's entries per run it registers; keep a total if that ever shows
                self.quotas.check_count("gateway_open_runs", sum(v for k, v in self.log.open_runs.items() if k == own
                                                                 or k.startswith(json.dumps([own])[:-1] + ",")))
            run = tx.new_run(tenant, run_id)
            tx.set(run, "owner", own)
            if caller is not None:   # run.registered records it (a restart's replay sets both again)
                tx.set(run, "quota", count)
                tx.set(run, "caller", caller)   # whose run it is: its labels are the client's (labels.requesters)
            tx.set(self.log.open_runs, count, n + 1)
            tx.set(run, "source", "import" if imported else req.get("source", "sdk"))
            tx.set(run, "agent", req["agent"]["name"])
            tx.set(run, "people", (person(identity), principal if "principal_token" in req else None))
            if req.get("continues"):   # kept in the run state (and its snapshots) for the index's rebuild
                tx.set(run, "partial_start", CONTINUES)
            tx.set(run, "prov", {"state": "partial", "reason": CONTINUES, "index": {}} if req.get("continues") else
                   {"state": "complete", "index": {}})
            if "replay_of" in req:   # not reconciled: a replay run has model exchanges and, by design, no decisions
                tx.set(run, "rec", None)
            if imported:   # not reconciled (as pipeline replays it), and watched for the follower's heartbeats
                for k, v in (("rec", None), ("spans", {}), ("refs", {}), ("tailed", True)):
                    tx.set(run, k, v)
            if harness:
                tx.set(run, "harness", (harness["pid"], harness["start_time"]))
            if up:
                tx.set(run, "session", up.get("session", parent["run_id"]))
            if {"analyzes", "replay_of"} & req.keys():
                tx.set(run, "replay", True)
            attested = "principal_token" in req
            out = {"run_id": run_id, "run_token": self.tokens.issue(tenant, run_id, identity), "tenant": tenant,
                   "tenant_attested": "tenant" not in req, "principal_attested": attested, "fail_modes": self.fail_modes,
                   "spool_key": self.tokens.spool_key(tenant, run_id)}
            top = {"tenant_attested": out["tenant_attested"], "principal_attested": attested}
            if principal is not None:
                out["principal"] = top["principal"] = principal
                tx.set(run, "principal", principal)
            # a box channel's run records the identity its transport established, the daemon's (a closed format field),
            # and its box in ext.box; its isolation is unknown, whatever this signer's own: no general claim covers it
            data = {"agent": req["agent"], "fail_modes": self.fail_modes,
                    "signer_isolation": "unknown" if boxed else self.isolation or self._isolation(identity),
                    "identity": _recorded(identity.claims["daemon"] if boxed else identity)}
            data.update({k: req[k] for k in ("analyzes", "replay_of", "investigation", "caller") if k in req})
            if up:
                data.update(parent_run=parent["run_id"], session=run["session"])
            elif link := self._parent_link(tenant, run_id, procs, harness, req.get("parent_claim")):
                data["parent_link"] = link
            if harness:
                data["harness"] = dict(harness, attested=True)
            if self.posture:
                data["posture"] = {**self.posture, "attested": False}
            if imported:
                data["fidelity"], top["tier"] = "none", "T3"
            # the box label: the daemon's account of its box with the engine its config names, or its box run's
            label = dict(req["box"], engine=self.box_daemons[sub]) if "box" in req else up.get("box") if boxed else None
            if label:
                tx.set(run, "box", label)
                top["ext"] = {"box": label}
            tx.emit(run, "run.registered", data, request_id=req["request_id"], **top)
            # evasion: a new run of a held owner and principal, or of a held parent run, starts held
            now = _iso(time.time())
            had = [("quarantined", up["quarantined"], "the parent run")] if up and up.get("quarantined") else \
                [("held", i, "the parent run") for i in (up or {}).get("held") or ()]
            # a run with no attested principal inherits every principal's of its owner: dropping it gains nothing
            key, cool = cooldown_key(tenant, run), self.log.contain["cooldown"]
            mine = {i: v for k in ([key] if run["people"][1] else [k for k in cool if k.startswith(key)])
                    for i, v in (cool.get(k) or {}).items()}
            had += [(kind, i, f"its owner and principal (until {until})") for i, (until, kind) in mine.items()
                    if until > now]
            for kind, iid, whose in [h for h in had if h[0] == "quarantined"][:1] or had:
                self._contain(tx, run, kind, iid, {"kind": "run", "id": run_id[:256]}, "signer",
                              f"inherits incident {iid} from {whose}", inherited=True)
            if up and harness:   # the parent's records name a child its harness process started
                tx.emit(up, "run.child", {"run_id": run_id}, source="signer")
            other = harness and n and not req.keys() & {"analyzes", "replay_of", "source"} and self._overlapping(
                tenant, run_id, own, run["harness"], run.get("session", run_id))
            if other:   # the gap once both record events (Tx.event): an older session left open and idle is no overlap
                tx.set(run, "overlap", [other, False])
                o = self.log.runs[(tenant, other)]
                tx.set(o, "overlapped_by", [*o.get("overlapped_by", ()), run_id])
            if self._content_key is not None:
                of = req.get("replay_of") or req.get("analyzes")
                self._vault_links[(tenant, run_id)] = (tenant, of) if of else None
            return out
        out = self.log.submit(identity, "register_run", req, fn)
        # the observers alive now cover the run from its start (a sensor import only a run of an identity its `runs`
        # map processes to), a follower its own run
        with self._beats_lock:
            if imported:
                self._beats.setdefault((out["tenant"], out["run_id"]), time.monotonic())
            for (t, obs), (at, _, sensor, callers) in self._observers.items():
                if t == out["tenant"] and time.monotonic() - at < TAILER_LOST_S and (not sensor or own in callers):
                    self._beats.setdefault((t, out["run_id"], obs), at)
        return out

    def _parent_link(self, tenant, run_id, procs, harness, claim):
        """run.registered's `parent_link` (on the writer): the open call that started this run, with how it is known.

        observed: the run's harness process descends from the harness process of an open run of this tenant (above
        its own, the nearest first), and that run has exactly one call that can start a process (PROCESS_CLASSES)
        and was running when the process its harness started for the call began (the one just below the parent's
        harness process; for an MCP call the one below the server): decided at or before it, one clock tick
        aside, and open or completed after it; ambiguous: it has several, or several
        runs of that harness process are open, all listed, none picked; claimed: the caller names a run and call
        (`parent_claim`), which nothing here checks, `contradicted` when this signer knows that run and its harness
        process is nowhere in the caller's process chain. Without harness binding (no process chain) only a claim is
        recorded. None when there is neither."""
        seen, starts = {}, {}
        if harness:
            mine = [p["pid"] for p in procs].index(harness["pid"])
            for i in range(mine + 1, len(procs)):
                p = procs[i]
                for key in self.log.live:
                    r = self.log.runs[key]
                    if (key[0] == tenant and key[1] != run_id and not r["closed"] and r.get("harness")
                            and tuple(r["harness"]) == (p["pid"], p.get("start_time"))):
                        seen[key[1]] = r
                if seen:
                    # what the parent's harness started for a call: the process just below it, but for an MCP call
                    # the server it talks to (long-lived) started the process below that
                    starts = {"mcp": procs[max(i - 2, mine)], "": procs[i - 1]}
                    break
        slack = harness_helper.tick()
        open_calls = []
        for rid, r in seen.items():
            calls = {c["decision_id"]: c for c in [*r["finished"].values(), *self._open_calls((tenant, rid), r)]}
            for c in calls.values():
                cls = self.policy.tool_class(c.get("tool") or "")
                if cls not in PROCESS_CLASSES:
                    continue
                began = harness_helper.started_at(starts["mcp" if cls == "mcp" else ""].get("start_time"))
                # running when the starting process began: decided at or before it (one clock tick early at worst),
                # and still open or completed after it; a start that can't be told links nothing
                if (began is not None and c.get("at") is not None and c["at"] <= began + slack
                        and (c.get("done") is None or c["done"] >= began)):
                    if (rid, c["tool_call_id"]) not in open_calls:   # a retry of one call names it once
                        open_calls.append((rid, c["tool_call_id"]))
        if len(open_calls) == 1:
            return {"basis": "observed", "run_id": open_calls[0][0], "tool_call_id": open_calls[0][1]}
        if len(open_calls) > 1:
            return {"basis": "ambiguous", "candidates": [{"run_id": r, "tool_call_id": t}
                                                         for r, t in open_calls[:MAX_LINK_CANDIDATES]],
                    **({"more": len(open_calls) - MAX_LINK_CANDIDATES} if len(open_calls) > MAX_LINK_CANDIDATES
                       else {})}
        if not claim:
            return None
        known = self.log.runs.get((tenant, claim["run_id"]))
        chain = {(p["pid"], p.get("start_time")) for p in procs[1:]}   # as _check_harness reads it
        return {"basis": "claimed", **claim, **({"contradicted": True} if known and known.get("harness") and procs
                                                and tuple(known["harness"]) not in chain else {})}

    def _overlapping(self, tenant, run_id, own, harness, session):
        """An open run of `own` in `tenant`, of the same harness process, in another session than run `run_id`'s, or
        None (on the writer)."""
        # lean: scans the open runs; index them by owner and harness if one harness process keeps thousands open
        for key in self.log.live:
            r = self.log.runs[key]
            if (key[0] == tenant and key[1] != run_id and r["owner"] == own and not r["closed"]
                    and (tuple(r["harness"]) if r.get("harness") else None) == harness
                    and r.get("session", key[1]) != session):
                return key[1]
        return None

    def _decide(self, identity, req):
        identity, gw = self._as_caller(identity, "decide", req)
        key, top, holder = self._authorize(identity, req, gw), T2 if gw else {}, _holder(gw, req)
        self.quotas.take_event(identity, gw)
        tool, tcid, attempt, hint = req["tool"], req["tool_call_id"], req.get("attempt", 0), req.get("tool_class_hint")
        policy_tool = classes.DEEP_AGENTS_TOOLS.get(tool, tool)
        aid = req.get("agent_id")
        args, digest = self._args(req)
        dotenv = _dotenv(args)
        # the approver's copy would hide more than clean values: a hold denies (TK-HIDDEN-CODE). One budget for the
        # call's copies: the copy kept of a call it doesn't hold, and its noted one (an approver's) when it holds it
        unclean, budget, copies = [], privacy.Budget(), {}
        shown = _shown(policy_tool, args, dotenv, unclean, noted=False, budget=budget) if digest else None

        def noted():   # the approver's copy: once, for the approval request and the content vault
            if "noted" not in copies:
                copies["noted"] = _shown(policy_tool, args, dotenv, budget=budget)
            return copies["noted"]
        untrusted, prov = self._provenance(key, args, req)
        # matched here, off the writer thread; the writer picks a memoised deny/ask or this result
        ruled = self._evaluate(tool, args, hint, untrusted) if digest else None
        prov = prov()
        sums, unreadable = self.log.detector.prepare(policy_tool, args, ruled[2]) if self.log.detector and ruled \
            else ({}, False)
        agent = self._eligibility(key, identity, tool, args, digest, ruled[0], prov) if ruled and \
            ruled[0]["verdict"] == "ask" else None
        cls = self.policy.tool_class(tool)
        # read only where the engine read these arguments without failing (a host matters to no deny)
        host = classes.extract(cls, tool, args).get("host") if ruled and "error" not in ruled[0] and cls in (
            "http", "browser") and isinstance(args, dict) else None
        facts = self._facts(key, policy_tool, args, cls) if digest else None   # what a live constraint looks at
        did = "dec-" + secrets.token_hex(16)
        # lean: expires_at is signed but `complete` does not enforce it; enforce once executors check it before running
        expires_at = _iso(time.time() + DECISION_TTL_S)
        # rule_ids say only TK-OVERSIZE: name the subjects it stands for, and what to do (a held call waits for a person)
        reasons = []
        if ruled and ruled[0].get("oversize"):
            kib = engine.MAX_SUBJECT // 1024
            remedy = f"Split it into calls under {kib} KiB each (write a large file in parts)" + (
                ", or have a person approve it." if ruled[0]["verdict"] == "ask" else ".")
            reasons = [f"TK-OVERSIZE: over {kib} KiB, so never matched: "
                       + ", ".join(ruled[0]["oversize"])[:600] + INSTEAD + remedy]
        if ruled and ruled[0].get("nondeterministic"):   # the rule it was matching when time ran out is no match
            reasons.append(f"nondeterministic: the fallback regex engine ran out of its {engine.REGEX_TIMEOUT_S:g} s on "
                           "these arguments, or couldn't compile a rule's pattern (the signer's log names it), so the "
                           "call is denied; the rule it was matching then is among the rule ids without having matched "
                           "(install google-re2 on the signer)")
        if ruled and ruled[0].get("error"):   # the record and the response say why, as for TK-OVERSIZE
            reasons = [f"TK-ENGINE-ERROR: the policy engine failed on these arguments ({ruled[0]['error']}), "
                       "so the call is denied"]
        big = {"reasons": reasons} if reasons else {}
        written = []   # (run_seq, commitment) of each decision record this call (not a retry the cache answers) wrote

        def fn(tx, run):
            memo, gaps = run["calls"].get(tcid), []
            self._hold(memo, holder, tcid)
            data = {"tool_use_id": tcid, "tool": tool, "policy_hash": self.policy.policy_hash,
                    "engine": self.policy.engine, "expires_at": expires_at, **prov}
            counts = self.log.detector and self.log.detector.counts
            if gw:   # the call is the gateway's, for this caller: only it may answer for it (_hold), after a restart too
                data["via"], data["caller"] = holder
            if digest is None:
                verdict, rule_ids = "deny", ["TK-ARGS-INVALID"]
            elif memo and memo["attempt"] == attempt and memo["decision"] in ("deny", "ask") and self._same(memo, digest) \
                    and ("TK-HOLD" not in memo["rule_ids"] or run.get("held")):   # a hold's ask ends with the hold
                # the memo's decision as it was recorded: a retry keeps both readings' rule ids and nondeterminism
                verdict, rule_ids = memo["decision"], memo["rule_ids"]
                if counts and memo.get("detect_ids"):
                    data["detect"] = {"rule_ids": memo["detect_ids"]}
                if memo.get("nondeterministic"):
                    data["nondeterministic"] = True
                if memo.get("run_labels"):
                    data["run_labels"] = memo["run_labels"]
            else:
                # run conditions under the labels the run carries now, on the writer: one a call just before set counts,
                # and one a requester of the run carries from another run of theirs, added first (labels.labels_for)
                d, mismatch, both = ruled
                have = run.get("labels") or {}
                for label, (rid, seq) in sorted(labels.labels_for(self.log, run).items()):
                    if label not in have:
                        tx.emit(run, "run.label", {"label": label, "action": "add", "by": "signer",
                                                   "inherited": {"run_id": rid, "run_seq": seq}}, source="signer")
                        if (rid, label) in self._said:   # what set it, along the chain of runs it came through
                            self._said[(run["run_id"], label)] = self._said[(rid, label)]
                # and every label the policy reads when this request skips client_seq values: its gap, written before
                # the decision (Tx.event), sets them, as calls the signer never got may have done anything
                lost = self.log.labels.tracked if self.log.labels and skipped(run, req) else ()
                d = self.policy.condition(d, {*(run.get("labels") or ()), *lost})
                verdict, rule_ids = d["verdict"], d["rule_ids"]
                both = list(dict.fromkeys(both + rule_ids))
                if d.get("run_labels"):
                    data["run_labels"] = d["run_labels"]
                if counts and both != rule_ids:
                    data["detect"] = {"rule_ids": both}
                if d.get("nondeterministic"):
                    data["nondeterministic"] = True
                if mismatch:
                    gaps.append(("class_mismatch", f"class hint {hint!r} disagrees with the policy's class "
                                                       f"{cls!r}; the stricter decision applies"))
                # lean: the deny set lives in memory, so a flip across a signer restart goes unflagged; keep it in the
                # run's snapshot if runs often span restarts
                if verdict == "deny":
                    tx.set(run["denied"], digest, True)
                elif verdict != "ask" and digest in run["denied"]:
                    gaps.append(("decision_flip", f"{verdict} after a deny for the same arguments in this run"))
            f = facts if facts is not None or not (digest and run.get("constraints")) else \
                self._facts(key, policy_tool, args, cls, run)   # the run's first constraint came meanwhile
            held = f and verdict != "deny" and self._constrained(run, f)   # tighten only: never lowered
            if held:
                verdict, rule_ids = "ask", rule_ids + ["TK-CONSTRAINT"] * ("TK-CONSTRAINT" not in rule_ids)
            now = _iso(time.time())   # the instant a grant is checked at, which a release's record carries
            granted, grant_why = self._grant_release(key, run, tool, holder[0], rule_ids, args, digest, gw, now) \
                if verdict == "ask" else (None, None)
            if granted:
                verdict, rule_ids = "flag", rule_ids + ["TK-GRANT"]
            if unreadable and verdict in ("allow", "flag"):   # what a grant released too: every operator limit holds
                if granted:
                    rule_ids = [i for i in rule_ids if i != "TK-GRANT"]
                    granted, grant_why = None, (f"grant {granted['id']}: an operator's sum limit can't read this call, "
                                                "so a person decides")
                verdict, rule_ids = "ask", rule_ids + [detect.SUM_UNREADABLE]
            if grant_why:   # signed with the decision: what the grant released, or exactly why it held the call
                data["reasons"] = [grant_why[:4096]]
            if sums:
                data["detect"] = {**data.get("detect", {}), **sums}
            names = reconcile.model_names(tool)   # its digest under each name the model may have used
            seen = reconcile.compared(tool, args) if (run.get("rec") or {}).get("claude_code") else args
            l2 = {n: event_hash({"tool": n, "args": args}) for n in names} if digest and len(names) > 1 else \
                digest if seen is args else event_hash({"tool": tool, "args": seen})

            def record(did, verdict, rule_ids, again=False, ext=None):
                """Write decision `did`, as the run's hold or quarantine leaves it, and make it the call's; `again`: the
                call's second decision, written by the signer after the first fired a hold or quarantine; `ext`: the
                record's ext field (`grant`: what an intent grant released, its ts the instant the grant was checked at,
                which the verifiers compare its expiry with)."""
                verdict, rule_ids, iid = self._contained(run, verdict, rule_ids)
                if verdict == "ask" and unclean:   # no person can see what they'd approve: never asked, and recorded
                    verdict, rule_ids = "deny", rule_ids + [HIDDEN_CODE]
                    tx.set(run["denied"], digest, True)
                commitment = self._commit(did, digest) if digest else None
                d = dict(data, decision_id=did, nonce=secrets.token_hex(16), decision=verdict, rule_ids=rule_ids,
                         **({"args_commitment": commitment} if commitment else {}),
                         **({"incident_id": iid} if iid else {}), **big)
                call = {"tool_call_id": tcid, "attempt": attempt, "decision": verdict, "rule_ids": rule_ids,
                        "decision_id": did, "commitment": commitment, "dotenv": dotenv, "tool": tool,
                        "via": holder[0], "caller": holder[1], "nondeterministic": bool(data.get("nondeterministic")),
                        "detect_ids": data.get("detect", {}).get("rule_ids"), "incident": iid,
                        "policy_hash": self.policy.policy_hash, "run_labels": data.get("run_labels"),
                        "at": time.time(), **({"agent_id": aid} if aid else {})}
                if verdict == "ask":   # the signer's copy, for the approval request (memory only: decide again after a restart)
                    call["pending"] = {"tool": tool, "args_source": req["args_source"], "args": req["args"],
                                       "shown": noted() if digest else None}
                    if agent and rule_ids == ruled[0]["rule_ids"]:
                        call["agent"] = agent
                    elif agent:   # a rule the writer applied joined the ask: people answer it, and it says why
                        call["agent"] = {**{k: v for k, v in agent.items() if k not in ("target", "untrusted")},
                                         "eligible": False, "reason": self._joined(run, rule_ids, ruled[0]["rule_ids"],
                                                                                   data.get("run_labels"))}
                tx.set(run["calls"], tcid, call)
                tx.set(run["decisions"], did, call)
                kw = dict(digests={tcid: l2}, tool_call_id=tcid, attempt=attempt, args_source=req["args_source"],
                          **top, **_agent(aid), **({"ext": ext, "ts": now} if ext else {}))
                seq = tx.emit(run, "policy.decision", d, **kw) if again else \
                    tx.event(run, req, "policy.decision", d, **kw)
                written.append((seq, commitment))
                return seq, d
            seq, d = record(did, verdict, rule_ids, ext=granted and {"grant": granted})
            if d["decision"] in ("allow", "flag") and (run.get("held") or run.get("quarantined")):
                tx.pop(run["decisions"], did)   # the call fired a hold or quarantine: it never runs on this decision
                if granted:   # the hold or quarantine stops what the grant released: its spend stays counted
                    data.pop("reasons", None)
                seq, d = record("dec-" + secrets.token_hex(16), d["decision"],
                                [i for i in d["rule_ids"] if i != "TK-GRANT"], again=True)
            if isinstance(host, str) and d["decision"] != "deny" and run.get("rec") is not None:   # explains its traffic
                # lean: hosts are memory and snapshot state; after a restart with no snapshot since, the run's earlier
                # http calls no longer explain an observed host (an unexplained_effect warning)
                h = host.lower().rstrip(".")
                if d["decision"] in ("allow", "flag"):
                    tx.set(reconcile.sub(tx.set, run["rec"], "hosts"), h, True)
                else:   # an ask explains its host once its approval is consumed: asking alone allows nothing
                    tx.set(reconcile.sub(tx.set, run["rec"], "asked_hosts"), tcid, h)
            for kind, reason in gaps:
                tx.emit(run, "capture.gap", {"kind": kind, "reason": reason, "tool_use_id": tcid}, source="signer",
                        tool_call_id=tcid)
            out = {"decision": "allow" if d["decision"] == "flag" else d["decision"], "decision_id": d["decision_id"],
                   "rule_ids": d["rule_ids"], "run_seq": seq, "expires_at": expires_at,
                   **({"reason": "; ".join(big["reasons"])[:1024]} if big else {})}
            said_no = d["decision"] == "ask" and self._said_no(key, tool, holder[0], digest)
            if d["decision"] in ("deny", "ask") and not big and (why := "; ".join(x for x in (
                    said_no, held if "TK-CONSTRAINT" in d["rule_ids"] else None, None if granted else grant_why,
                    self._reasons(d["rule_ids"], ruled and ruled[0].get("unread")))
                    if x)[:1024]):
                out["reason"] = why   # what the client tells the model or the person, after the rule ids
            elif granted and d["decision"] == "flag":
                out["reason"] = grant_why[:1024]   # what the grant released, and what it has left
            if d["decision"] == "flag" and (shadow := [i for i in d["rule_ids"] if i in self.policy.shadow]):
                out["recorded"] = shadow   # rules in shadow that would hold the call: the client tells the person
                rules = {r["id"]: r for _, r, *_ in self.policy.rules if r["id"] in shadow}
                why = "; ".join(rules[i]["reason"] for i in shadow if rules.get(i, {}).get("reason"))   # `recorded`'s order
                if why and "reason" not in out:
                    out["reason"] = why[:1024]
                # in plain words: where it sends and after what (labels.noted), redacted as a reason is
                note = labels.noted(self.log, run, shadow, rules, d["rule_ids"], tool, args, self._said,
                                    "self" if self.approvals is None else "person")
                if note:
                    out["noted"] = privacy.redact_text(note)[0][:1024]
            if self.log.labels and d["decision"] in ("allow", "flag"):   # what set a label, for a later note
                for label in self.log.labels.of_call(tool, d["rule_ids"]):
                    self._said[(run["run_id"], label)] = privacy.redact_text(labels.what(tool, args))[0]
                    self._said.move_to_end((run["run_id"], label))
                while len(self._said) > labels.SAID_KEPT:
                    self._said.popitem(last=False)
            if "incident_id" in d:
                out.update(incident_id=d["incident_id"], reason=self._why_contained(run))
            tx.set(run["calls"][tcid], "reason", out.get("reason", ""))   # what call_state answers
            if self.policy.untrusted_results(tool):   # the result itself, for the provenance index
                out["send_result"] = True
            return out
        out = self.log.submit(identity, "decide", req, fn, key)
        if written and written[-1][1]:   # what a held call's approver read, with its note; else the copy alone
            self._retain(key, *written[-1], noted() if out.get("decision") == "ask" else shown)
        return out

    def _event(self, identity, method, req, typ, data, need_call=False, digests=None, out=None, keep=None, gw=None,
               check=None, after=None, **top):
        """`data(commit)`: the event's data, given `commit(digest)`, the commitment under this record's salt. `out`:
        more fields of the response. `keep`: (the content its content_digest commits to,) for the content vault.
        `gw`: the gateway making the call (_as_caller), whose events these are. `check(run)`: on the writer, raises to
        refuse the event. `after(tx, run)`: on the writer, once the event is written: more fields of the response."""
        key = self._authorize(identity, req, gw)
        self.quotas.take_event(identity, gw)
        sid = secrets.token_hex(16)
        label = salt_label({"type": typ, "data": {"salt_id": sid}})
        data = {**data(lambda digest: self._commit(label, digest)), "salt_id": sid}
        written = []

        def fn(tx, run):
            if need_call and req["tool_call_id"] not in run["calls"]:
                raise RPCError("unknown_tool_call", req["tool_call_id"])
            if check:
                check(run)
            written.append(tx.event(run, req, typ, data, digests, **top))
            return {"run_seq": written[0], **(out or {}), **(after(tx, run) if after else {})}
        res = self.log.submit(identity, method, req, fn, key, late=True)
        if written and keep:
            self._retain(key, written[0], data.get("content_digest"), keep[0])
        return res

    def _complete(self, identity, req):
        identity, gw = self._as_caller(identity, "complete", req)
        key, top, holder = self._authorize(identity, req, gw), T2 if gw else {}, _holder(gw, req)
        tcid, attempt, did = req["tool_call_id"], req.get("attempt", 0), req["decision_id"]
        # read off the writer thread, which checks the decision again; unknown after a restart (arguments are never
        # logged), so a replayed decision redacts as if the call touched a .env file
        dotenv = (self.log.runs[key].get("decisions", {}).get(did) or {}).get("dotenv", True)
        try:
            value, manifest = _redact({k: req[k] for k in ("result", "error") if k in req}, dotenv,
                                      req.get("redaction", {}) if req.get("redacted") else None)
            c = canonical(value)
        except rfc8785.CanonicalizationError as e:
            raise RPCError("invalid_request", f"result is not canonical JSON: {e}") from None
        output = {"hash": self._commit("result:" + did, "sha256:" + hashlib.sha256(c).hexdigest()), "size": len(c),
                  "redacted": manifest["count"] > 0 or manifest["client_claimed"]}
        # the provenance index: only an untrusted tool's results (any other tool may echo what the agent put in its
        # arguments, which would launder an injected value into trusted content), read before redaction (HMACs in
        # memory only), so a value next to a secret's label still counts. A digest instead of the result: partial.
        # Untrusted under this policy or the one the call was decided under (a restart may have changed it).
        decided = self.log.runs[key].get("decisions", {}).get(did) or {}
        tool = decided.get("tool")   # None: no decision record names it
        keys, overflow, missing = [], False, False
        untrusted = self._untrusted_results(tool, decided.get("policy_hash")) if tool and self.log.runs[key].get(
            "prov") else False
        if untrusted:
            keys, overflow = self._keys({k: req[k] for k in ("result", "error") if k in req})
            missing = req["status"] == "ok" and ("result" not in req or _digested(req["result"]))
        open_call = self.log.runs[key].get("decisions", {}).get(did)
        if not (gw and open_call and (open_call.get("via"), open_call.get("caller")) == holder):
            self.quotas.take_event(identity, gw)   # a gateway's result for its own decision: its decide paid
        written, closed = [], []

        def fn(tx, run):
            call = run["decisions"].get(did)
            if call is None or (call["tool_call_id"], call["attempt"]) != (tcid, attempt):
                raise RPCError("unknown_decision", f"{did} is not an open decision for {tcid} attempt {attempt}")
            self._hold(call, holder, tcid)
            if not self._same(call, req["args_digest"]):
                raise RPCError("args_mismatch", f"{tcid} ran with other arguments than decision {did}")
            self._done(tx, run, call, did)
            tx.pop(run["decisions"], did)
            # approved: this call consumed the approval (pipeline.ran), not the attempt whose approval a retry consumed,
            # and only once: under the decision that consumed it, or a later one while that is still open
            a = self.log.approvals.get(self.log.approval_index.get((*key, tcid, attempt)), {})
            approved = a.get("state") == "consumed" and ran(a)[:2] == (tcid, attempt) \
                and (ran(a)[2] == did or ran(a)[2] in run["decisions"]) \
                and self._opens(a["commitment"], a["label"], req["args_digest"])
            held = call["decision"] == "ask" and not approved
            allowed = held and not gw and req.get("app_allowed")   # the hook's claim, for a call this signer held
            # the app's word stands in for the gap only in a same-user signer, where nothing is proof against the agent
            # anyway, and only for a hold still waiting, nobody having answered it in Tracekit, and no incident put on
            # the call: a rejection, a revoke, an approval, an expiry or a withdrawal (abandoned reads as expired), or
            # an operator's or detector's hold keeps its gap, and the incident's approval its own end. When it stands
            # in for the gap, the approval.harness record sets the call's run labels itself (format 1.9.0).
            appr = self.log.approvals.get(self.log.approval_index.get((*key, tcid, attempt))) or {}
            instead = allowed and (self.isolation or self._isolation(identity)) == "same-user" \
                and not call.get("incident") and appr.get("state", "requested") == "requested" \
                and appr.get("expires_at", "~") > _iso(time.time()) \
                and not (appr.get("answered") or appr.get("revoked"))
            if allowed:
                tx.emit(run, "ext", {"name": "approval.harness", "tool_call_id": tcid, "source": "hook",
                                     "harness": allowed["harness"], "via": allowed["via"], "in_place_of_gap": bool(instead)},
                        source="signer", tool_call_id=tcid)
            aid = instead and self.log.approval_index.get((*key, tcid, attempt))
            if aid and self.log.approvals[aid]["state"] in LIVE:   # the call ran: its hold is closed, as approving it
                tx.set(self.log.approvals[aid], "state", "expired")   # now would run it a second time
                tx.set(self.log.approvals[aid], "app_ran", True)
                tx.emit(run, "approval.abandoned", {"approval_id": aid, "reason": APP_RAN}, source="signer",
                        tool_call_id=tcid, attempt=attempt)
                closed.append(aid)
            seq = tx.event(run, req, "tool.result", {"tool_use_id": tcid, "ok": req["status"] == "ok", "output": output,
                                                     "decision_id": did, "redaction": manifest,
                                                     **({"via": holder[0]} if gw else {})},
                           tool_call_id=tcid, attempt=attempt, **top, **_agent(call.get("agent_id")))
            written.append(seq)
            latest = run["calls"].get(tcid)
            if latest and latest["attempt"] == attempt:   # what call_state answers
                tx.set(latest, "ended", [seq, req["status"] == "ok"])
            comparable = req["status"] == "ok" and "result" in req and "error" not in req   # no result: nothing to compare
            tx.set(run["results"], tcid, run["results"].get(tcid, [])[1 - RESULTS_PER_CALL:] + [
                [did, output["hash"], comparable, output["redacted"], None]])
            if keys:
                self._index(tx, run, keys, {"run_seq": seq, "tool": call["tool"], "tool_call_id": tcid,
                                            "trust": "untrusted"})
            if overflow:
                degrade(tx, run.get("prov"), "truncated", f"the result of {tcid} carried more values than are read")
            if missing:
                degrade(tx, run.get("prov"), "partial", f"{tcid} ({call['tool'][:64]}) completed with a digest, "
                                                          "not its result")
            if untrusted is None:
                degrade(tx, run.get("prov"), "partial", f"the policy {tcid} was decided under is not in the signer's "
                                                          f"policies directory: whether {tool[:64]}'s results are "
                                                          "untrusted is unknown")
            if approved and ran(a)[2] in run["decisions"]:   # the approved call completed under a later decision
                self._done(tx, run, run["decisions"][ran(a)[2]], ran(a)[2])
                tx.pop(run["decisions"], ran(a)[2])
            if (call["decision"] == "deny" or held) and not instead:
                tx.emit(run, "capture.gap", {"kind": "executed_against_policy", "tool_use_id": tcid,
                                             "reason": f"{tcid} ran after a {call['decision']} decision"
                                                       + (" without consuming an approval of these arguments"
                                                          if call["decision"] == "ask" else "")},
                        source="signer", tool_call_id=tcid)
            return {"run_seq": seq}
        res = self.log.submit(identity, "complete", req, fn, key, late=True)
        for aid in closed:
            self._drop_args(aid)
        if closed:
            with self._cond:
                self._cond.notify_all()
        if written:
            self._retain(key, written[0], output["hash"], value)
        return res

    def _observe(self, identity, req):
        identity, gw = self._as_caller(identity, "observe", req)
        key, top = self._authorize(identity, req, gw), T2 if gw else {}
        v, (actions, lid, sha, because) = req["value"], LESSON_ANSWER
        if req["source"] == LESSON_ANSWERS and not (
                isinstance(v, dict) and set(v) - {"because"} == {"action", "id", "sha256"} and (
                    isinstance(v["action"], str) and v["action"] in actions and isinstance(v["id"], str)
                    and lid.fullmatch(v["id"])
                    and isinstance(v["sha256"], str) and sha.fullmatch(v["sha256"])
                    and ("because" not in v or v["action"] == "retire" and isinstance(v["because"], str)
                         and because.fullmatch(v["because"])))):
            raise RPCError("invalid_request", f"a {LESSON_ANSWERS} observe's value is an action "
                                              f"({', '.join(sorted(actions))}), a lesson's id, its text's sha256 and, "
                                              "on a retire, the record that disproved it (because: RUN:SEQ), and "
                                              "nothing else")
        try:
            value, manifest = _redact(req["value"], False)
            c = canonical(value)
        except rfc8785.CanonicalizationError as e:
            raise RPCError("invalid_request", f"value is not canonical JSON: {e}") from None
        sid = secrets.token_hex(16)
        label = salt_label({"type": "input.observed", "data": {"salt_id": sid}})
        data = {"source": req["source"], "trust": req["trust"], "redaction": manifest, "salt_id": sid,
                "output": {"hash": self._commit(label, "sha256:" + hashlib.sha256(c).hexdigest()), "size": len(c),
                           "redacted": manifest["count"] > 0}, **({"via": subject(gw)} if gw else {})}
        keys, overflow = self._keys(req["value"]) if self.log.runs[key].get("prov") else ([], False)   # before redaction
        self.quotas.take_event(identity, gw)
        written = []

        def fn(tx, run):
            written.append(tx.event(run, req, "input.observed", data, **top))
            self._index(tx, run, keys, {"run_seq": written[0], "trust": req["trust"]})
            if overflow and req["trust"] == "untrusted":   # trusted values left out only make more calls held
                degrade(tx, run.get("prov"), "truncated",
                              f"observed input {written[0]} carried more values than are read")
            if _digested(req["value"]) and req["trust"] == "untrusted":   # its values were never sent: partial
                degrade(tx, run.get("prov"), "partial",
                        f"observed input {written[0]} ({req['source'][:64]}) is a digest, not its content")
            return {"run_seq": written[0]}
        res = self.log.submit(identity, "observe", req, fn, key)
        if written:
            self._retain(key, written[0], data["output"]["hash"], value)
        return res

    def _observe_workspace(self, identity, req):
        """ext workspace.effect: what the hook saw change on disk around a call, its paths and file contents as
        commitments under a salt of this record's own. The hook's word (`source: hook`): the signer commits to what it
        was sent and checks none of it against the disk."""
        key = self._authorize(identity, req)
        self.quotas.take_event(identity)
        sid = secrets.token_hex(16)
        label = salt_label({"type": "ext", "data": {"salt_id": sid}})
        paths = [c["path"] for c in req["changes"]]
        changes = [{"op": c["op"], "path_commitment": self._commit(label, "sha256:" + hashlib.sha256(
            c["path"].encode("utf-8")).hexdigest()), "size": c["size"],
                    **({"digest_commitment": self._commit(label, c["digest"])} if "digest" in c else {})}
                   for c in req["changes"]]
        data = {"name": "workspace.effect", "tool_call_id": req["tool_call_id"], "source": "hook", "scan": req["scan"],
                "changes": changes, "more": req.get("more", 0), "truncated": req.get("truncated", False),
                "elapsed_ms": req.get("elapsed_ms", 0), "salt_id": sid,
                "paths_commitment": self._commit(label, "sha256:" + hashlib.sha256(
                    canonical({"paths": paths})).hexdigest()),
                **({"head": req["head"]} if "head" in req else {})}   # the repository HEAD the look saw: the hook's word
        written = []

        def fn(tx, run):
            call = run["calls"].get(req["tool_call_id"])
            if call is None:   # the hook reports on a call this client decided in this run, not on any id
                raise RPCError("unknown_decision", f"{req['tool_call_id'][:128]} is not a call decided in this run")
            self._hold(call, (None, None), req["tool_call_id"])
            written.append(tx.event(run, req, "ext", data, source="signer", tool_call_id=req["tool_call_id"]))
            return {"run_seq": written[0]}
        res = self.log.submit(identity, "observe_workspace", req, fn, key, late=True)
        if written:   # the paths, for the local viewer: what the vault keeps of a call's arguments
            self._retain(key, written[0], data["paths_commitment"], {"paths": paths})
        return res

    def _same_event(self, x, e, run):
        """Whether record `e`, the one the run holds at the (stream, client_seq) of spool line `x`, is the event the line
        stands for, down to what the hook decided or saw: a decision of the same call and arguments whose verdict is the
        hook's (it let the call run: allow or flag; it blocked it: deny or ask; it left it to the app's prompt: ask), a
        result of the same call and status whose commitment opens the line's result (redacted as `complete` redacts it),
        an input of the same source whose commitment opens the line's value."""
        d = e.get("data") or {}
        if x["event"] == "pre":
            ok = {"allowed": ("allow", "flag"), "blocked": ("deny", "ask"), "asked": ("ask",)}[x["decision"]]
            return e["type"] == "policy.decision" and e.get("tool_call_id") == x["tool_call_id"] and d.get("tool") == x["tool"] \
                and d.get("decision") in ok and self._opens(d.get("args_commitment"), d.get("decision_id"),
                                                            event_hash({"tool": x["tool"], "args": x["args"]}))
        if x["event"] == "post":
            if not (e["type"] == "tool.result" and d.get("tool_use_id") == x["tool_call_id"]
                    and d.get("ok") is (x["status"] == "ok")):
                return False
            did = d.get("decision_id")
            try:
                value = _redact({"result": x["result"]} if "result" in x else {},
                                (run.get("decisions", {}).get(did) or {}).get("dotenv", True))[0]
                digest = "sha256:" + hashlib.sha256(canonical(value)).hexdigest()
            except rfc8785.CanonicalizationError:
                return False
            return self._opens((d.get("output") or {}).get("hash"), "result:" + str(did), digest)
        if e["type"] != "input.observed" or (d.get("source"), d.get("trust")) != (x["source"], x["trust"]):
            return False
        try:
            digest = "sha256:" + hashlib.sha256(canonical(_redact(x["value"], False)[0])).hexdigest()
        except rfc8785.CanonicalizationError:
            return False
        return self._opens((d.get("output") or {}).get("hash"), salt_label(e), digest)

    def _spool(self, identity, req):
        """ext spool.window, then an ext spool.event for each line: the hook's account of the calls it kept while this
        signer was down (tracekit.spool), signed into the run after the client_counter_gap its skipped client_seq values
        make. Never a decision or a result: the hook's word (`source: hook`), which the signer checks for what it can: each
        line's MAC and the seal (an edited or missing line is written, marked), the run's own owner, every time against
        the window's bound, and whether this signer was running when the window began. Each window is bound by its own
        gap: a call's later batches go on under it, a result that comes after the return is a `late` line of a call
        already in the spool, and a spool kept for another run (one the signer closed idle) gets a gap for that run,
        written here, counted from its lines. A line the run already has at its (stream, client_seq) or an index the
        spool already took (a spool sent twice) is counted, not written; a line whose client_seq the run holds another
        event at is written, marked `differs`."""
        key = self._authorize(identity, req)
        tenant, under, lines, seal = key[0], req["spooled_under"], req["lines"], req["seal"]
        other = self.log.runs.get((tenant, under))
        if other is None:
            raise RPCError("unknown_run", f"spooled_under {under[:128]}")
        if other["owner"] != self.log.runs[key]["owner"]:
            raise RPCError("forbidden", "spooled_under names a run of another owner: a hook's spool is kept for its own "
                                        "user's runs")
        idx = [x["i"] for x in lines]
        if any(i > spool.MAX_INDEX for i in [*idx, seal["n"]]) or idx != sorted(set(idx)):
            raise RPCError("invalid_request", f"a spool's lines are in order, one each, at indexes up to {spool.MAX_INDEX}")
        if idx and seal["n"] <= idx[-1]:   # (a seal that counts fewer lines than the call holds needs no key to forge)
            raise RPCError("invalid_request", f"a spool's seal counts past its last line: it counts {seal['n']}, the last "
                                              f"line is {idx[-1]}")
        # the index the spool has reached, kept on the run it was kept for wherever its windows were sent, and past that
        # run's final (pipeline.final_run). lean: a run the signer no longer holds at all is refused above (unknown_run):
        # its owner can't be checked; a spool of such a run is lost, and its hook keeps it for `tracekit doctor`
        # The cache is read first, once: it only ever holds an index the record had already reached when it was stored (the
        # warm-up's `known`, or a recorded call's next), and the record only grows, so the copy's index is at or below
        # `known` (read next) and every index this call steps from.
        cached = self._spool_keys.get((tenant, under))
        known = other.get("spool_next", 0)
        if any(i > known + spool.MAX_LINES for i in [*idx, seal["n"]]):   # (a call steps at most this many keys)
            raise RPCError("invalid_request", f"a spool call names indexes at most {spool.MAX_LINES} past the {known} "
                                              "this run's signer holds for it")
        self.quotas.take_event(identity)   # (before any key is stepped: a refused call costs the signer nothing)
        if lines:
            self.quotas.take_lines(identity, len(lines))
        at, k = cached or (0, spool.root_key(self.tokens.secret, tenant, under))
        newer = seal["dropped"] > other.get("spool_dropped", 0)

        def remember(entry):   # (index, key) at an index the records hold, kept when it is past the one cached
            if entry[0] > (self._spool_keys.get((tenant, under)) or (-1,))[0]:
                self._spool_keys[(tenant, under)] = entry
        # The most keys a call steps: the indexes it names past the record's next (at most MAX_LINES), and, for a spool the
        # signer hasn't stepped since it started, the steps from the root to that next, which fill the cache at once, before
        # anything the call comes to (a refusal included) can change the answer. The cache is never evicted.
        # lean: after a restart, each call that reaches a spool before its first walk from the root has filled the cache
        # walks too (one call alone: once), at most MAX_INDEX keys each (about 36 ms measured on an M4 Pro); the event
        # bucket bounds those calls, as it bounds first calls to many spools, at about its rate x 36 ms of the signer's
        # time per identity until each spool is warm; upgrade by keeping the key in the snapshot if restarts turn out to be
        # frequent.
        if at < known and (seal["n"] > known or seal["n"] == known and newer):
            while at < known:
                k, at = spool.step(k), at + 1
            remember((at, k))
        macs, cache = {}, None
        for x in lines:   # the key of each line, stepped on from where the signer last was
            if x["i"] < known:   # an index the signer took already: a replay, written no more, its MAC not checked
                macs[x["i"]] = True
                continue
            while at < x["i"]:
                k, at = spool.step(k), at + 1
            macs[x["i"]] = hmac.compare_digest(x["mac"], spool.mac(k, x))
            cache = True
        if cache:   # the key at the next the record will hold, never one past it (a seal's)
            k, at = spool.step(k), at + 1
            cache = (at, k)
        while at < seal["n"] and seal["n"] > known:
            k, at = spool.step(k), at + 1
        # a seal at or below the index the signer holds is a replay's, which writes no line: nothing to check it for, unless
        # it names events past the caps the signer hasn't counted (the seal says the total ever: each is counted once)
        if seal["n"] == known and newer:   # checked with the key at the record's next (the cache's, above): no step
            sealed = hmac.compare_digest(seal["mac"], spool.seal(k, seal["n"], seal["dropped"]))
        elif seal["n"] < known and newer:   # an honest hook's total never grows below its own count: never stepped for
            sealed = False
        else:
            sealed = seal["n"] <= known or at == seal["n"] and hmac.compare_digest(
                seal["mac"], spool.seal(k, seal["n"], seal["dropped"]))
        stream, recorded = req["stream"], {}
        wanted = {x["client_seq"] for x in lines if "client_seq" in x} if under == key[1] else set()
        wanted = {s for s in wanted if s <= self.log.runs[key]["streams"].get(stream, -1)}
        if wanted:   # lean: scans the run's records once per call that names a client_seq the run already holds
            for r in self.log.storage.iter_run(*key):
                e = r["event"]
                if e.get("stream") == stream and e.get("client_seq") in wanted:
                    recorded[e["client_seq"]] = e
        written = []

        def fn(tx, run):
            known, own = run["spooled"].get(under), self.log.runs.get((tenant, under)) or {}
            nxt = max(known["next"] if known else 0, own.get("spool_next", 0))   # (what counts as new: the spool's own)
            gap, same_run, now = skipped(run, req), under == run["run_id"], now_ts()
            # a flush still going (its last window left lines its seal counts: a fact of the lines, never the hook's `last`),
            # a second outage's gap or not
            cont_epoch = bool(known) and known["sealed"] > known["next"]
            cont = cont_epoch and same_run and not gap   # (a gap's own: another run's spool, each call; a flush a second
            # outage cut, the new gap)
            fresh = [x for x in lines if x["i"] >= nxt]
            problems, expect = [], nxt
            for x in fresh:
                if x["i"] > expect:
                    problems.append((expect, "truncated at"))
                if not macs[x["i"]]:
                    problems.append((x["i"], "edited at"))
                expect = x["i"] + 1
            problems.sort()
            # (a tail the seal counts and no call brought is the verifiers' to say, from the windows: a call that isn't the
            # last holds fewer lines than its seal counts)
            integrity = f"{problems[0][1]} {problems[0][0]}" if problems else "seal bad" if not sealed else "ok"
            base = known["base"] if cont_epoch else last_seq(run, stream)   # the stream's last value before the flush's first call
            dups, differs, late, todo = 0, set(), set(), []
            for x in fresh:
                held = same_run and x.get("client_seq") in recorded   # (one the run holds no event at is a gap's, no difference)
                if held and self._same_event(x, recorded[x["client_seq"]], run):
                    dups += 1
                    continue
                if held:
                    differs.add(x["i"])
                if x.get("late") and same_run and x.get("tool_call_id") in run["spool_calls"]:
                    late.add(x["i"])
                todo.append(x)
            dups += len(lines) - len(fresh)
            weight = lambda x: 0 if x["i"] in late or x["i"] in differs else x.get("events", 1)   # noqa: E731
            # the events past the hook's caps: the seal says the total ever and the spool's own run keeps what was counted,
            # so each is counted once, by the first call whose seal verifies, whatever lines it carries (none, duplicates, a
            # cut tail) and whatever its `last` says
            taken = own.get("spool_dropped", 0)
            dropped = max(0, seal["dropped"] - taken) if sealed else 0
            if cont:
                epoch, new, gap_seq, missed = known["epoch"], False, known["gap"], 0
                bound = {"from": known["from"], "to": known["to"]}
            else:
                epoch, new = known["epoch"] if cont_epoch else nxt, bool(todo) and not all(x["i"] in late for x in todo)
                bound = {"from": known["from"] if cont_epoch and same_run else run["stream_ts"].get(stream) or run.get("registered"),
                         "to": now}   # (a flush a second outage cut keeps its start: its first outage's lines are in this call)
                gap_seq, missed = None, 0
                if gap and same_run:
                    gap_seq, missed = run["run_seq"], req["client_seq"] - last_seq(run, stream) - 1
                elif not new and known and not todo:   # a spool sent again: it writes no line, and says which gap it was
                    epoch, gap_seq, bound = known["epoch"], known["gap"], {"from": known["from"], "to": known["to"]}
                elif (new or dropped) and not same_run:   # the run it was kept for is closed: this run records its gap
                    missed = sum(weight(x) for x in todo) + dropped
                    bound["from"] = max(other.get("stream_ts", {}).values(), default=None)
                    gap_seq = tx.emit(run, "capture.gap", {
                        "kind": "client_counter_gap", "run_id": under, "missed_events": missed,
                        "from_ts": bound["from"], "to_ts": now,
                        "reason": f"run {under[:128]} ended before its hook could send {missed} event(s); the hook kept "
                                  "them (spool), and this run signs its account"}, source="signer", ts=now)
            outside = sum(1 for x in todo if x["i"] not in late and not bound["from"] <= x["ts"] <= bound["to"]) \
                if bound["from"] else 0
            window = {"name": "spool.window", "source": "hook", "agent": run.get("agent", "agent"), "spooled_under": under,
                      "first": todo[0]["i"] if todo else None, "lines": len(todo), "next": max(nxt, expect),
                      "epoch": epoch, "base": base, "sealed": seal["n"], "last": seal.get("last") is True, "from_ts": bound["from"],
                      "to_ts": bound["to"], "gap_seq": gap_seq, "missed_events": missed, "integrity": integrity,
                      "duplicates": dups, "outside_bound": outside, "dropped": dropped, "signer_up_since": self._up_since}
            wseq = tx.event(run, req, "ext", window, source="signer",
                            gap_ts=bound["to"] if gap and same_run else None)
            tx.set(run["spooled"], under, {"next": window["next"], "from": bound["from"], "to": bound["to"],
                                           "gap": gap_seq, "epoch": epoch, "base": base, "sealed": seal["n"]})
            if own:
                tx.set(own, "spool_next", max(own.get("spool_next", 0), window["next"]))
                tx.set(own, "spool_dropped", taken + dropped)
            for x in todo:
                sid = secrets.token_hex(16)
                label = salt_label({"type": "ext", "data": {"salt_id": sid}})
                what = {"pre": ("args", "args_commitment"), "post": ("result", "result_commitment"),
                        "observe": ("value", "value_commitment")}[x["event"]]
                body = {what[0]: _redact(x.get(what[0]), _dotenv(x.get("args")))[0]}   # (as the vault keeps it)
                commit = self._commit(label, "sha256:" + hashlib.sha256(canonical(body)).hexdigest()) \
                    if what[0] in x else None
                data = {"name": "spool.event", "source": "hook", "window_seq": wseq, "i": x["i"], "ts": x["ts"],
                        "event": x["event"], "mac": "ok" if macs[x["i"]] else "bad", "salt_id": sid,
                        **{k: x[k] for k in ("tool", "tool_call_id", "decision", "why", "status", "client_seq", "events")
                           if k in x}, **({"input_source": x["source"], "trust": x["trust"]} if x["event"] == "observe"
                                          else {}), **({"prompted": True} if x["event"] == "post" and run["spool_calls"].get(x["tool_call_id"]) == "asked"
                           else {}),   # (from the spool's own line for the call, never the line's claim)
                        **({"late": True} if x["i"] in late else {}),
                        **({"differs": True} if x["i"] in differs else {}), **({what[1]: commit} if commit else {})}
                seq = tx.emit(run, "ext", data, source="signer",
                              **({"tool_call_id": x["tool_call_id"]} if "tool_call_id" in x else {}))
                if x["event"] == "pre":
                    tx.set(run["spool_calls"], x["tool_call_id"], x["decision"])
                    if len(run["spool_calls"]) > SPOOL_CALLS:
                        tx.pop(run["spool_calls"], next(iter(run["spool_calls"])))
                if commit:
                    written.append((seq, commit, body))
            return {"run_seq": wseq, "signed": len(todo), "duplicates": dups, "from_ts": bound["from"] or window["to_ts"],
                    "to_ts": bound["to"]}
        res = self.log.submit(identity, "spool", req, fn, key)
        if cache:   # the key at the next the record now holds (a refused call leaves the cache where the record is)
            remember(cache)
        for seq, commit, body in written:   # what the viewer shows of a call: its command, a prompt (the vault, as observe's)
            self._retain(key, seq, commit, body)
        return res

    def _state_write(self, identity, req):
        key, sk = self._authorize(identity, req), req["key"]
        self.quotas.take_event(identity)
        sid = secrets.token_hex(16)
        label = salt_label({"type": "state.write", "data": {"salt_id": sid}})
        digest = self._commit(label, req["value_digest"])

        def fn(tx, run):
            data = {"store": "default", "key": sk, "digest": digest, "salt_id": sid}
            prev = req.get("prev_digest", ...)
            if prev is not ...:
                data["prev_digest"] = prev and self._commit(label, prev)
            seq = tx.event(run, req, "state.write", data)
            last = run["states"].get(sk)   # (salt label, commitment) of the last write of this key
            if prev is not ... and last and self._commit(last[0], prev or "") != last[1]:
                # the agent's own earlier write says the state was something else: it changed outside its writes
                tx.emit(run, "capture.gap", {"kind": "state_tamper", "reason": f"state {sk[:200]} changed between "
                                             "writes: the write starts from another state than the last one written"},
                        source="signer")
            tx.set(run["states"], sk, (label, digest))
            return {"run_seq": seq}
        return self.log.submit(identity, "state_write", req, fn, key, late=True)

    def _as_caller(self, identity, method, req):
        """(the identity a call is made as, the gateway making it or None): a `gateways` identity (an LLM or MCP
        gateway, a tool executor) that names `caller` acts for the client it authenticated, under that client's run
        token and grants; the events are the gateway's, charged to its budget for that client (quotas.key)."""
        if "caller" not in req:
            return identity, None
        if not lookup(self._gateways, subject(identity), False):
            raise RPCError("forbidden", f"{subject(identity)[:256]} is not a configured gateway")
        if len(subject(identity)) > 256:   # each of its records names it in full (`via`)
            raise RPCError("forbidden", f"{subject(identity)[:64]}...: a gateway's identity is at most 256 characters")
        if req["caller"].startswith("box:"):
            raise RPCError("forbidden", "a box's agent channel calls on its own connection only, never through a "
                                        "gateway")
        gw, identity = identity, CallerIdentity(*req["caller"].split(":", 1), True)
        self._grant(identity, method)
        self._check_suspended(identity)
        return identity, gw

    @staticmethod
    def _hold(call, holder, tcid):
        """Refuses a call about tool call `tcid` (its state `call`) from other than who decided it: the gateway for the
        caller `holder` names ((gateway, caller), _holder), or the run's client itself ((None, None)), so none
        answers for another's call."""
        if call is not None and (call.get("via"), call.get("caller")) != holder:
            raise RPCError("forbidden", (
                f"tool call {tcid[:128]} is held by {call['via']} for {call.get('caller')}, which decided it for this "
                "run: only it may decide, approve or complete it" if call.get("via") else
                f"tool call {tcid[:128]} was decided by the run's client, not through a gateway: a gateway call takes "
                "a tool_call_id of its own"))

    def _model_event(self, identity, req):
        top, out, gw = {}, None, None
        if "amended" in req and not ("caller" in req and req["phase"] == "request"):
            raise RPCError("invalid_request", "amended is an LLM gateway's, on a request it changed before sending it")
        if "said_only" in req and ("tool_uses" in req or req["phase"] != "response"):
            raise RPCError("invalid_request", "said_only is a response recorded without its calls: no tool_uses")
        if "caller" in req:   # an LLM gateway reports the exchange of the client it authenticated, under its run token
            identity, gw = self._as_caller(identity, "model_event", req)
            top, out = {"source": "gateway"}, {"fail_modes": self.fail_modes,
                                               "check_results": self.verify_tool_results is not None}
            if "amended" in req:   # non-critical (format-v2.md §9): an older verifier's lines stay true without it
                top["ext"] = {"amended": req["amended"]}
        keep, content_digest = None, req.get("content_digest")
        if "body" in req:   # committed to after redaction, as a result is; kept when the vault is on
            try:
                body = _redact(req["body"], False)[0]
                keep, content_digest = (body,), "sha256:" + hashlib.sha256(canonical(body)).hexdigest()
            except rfc8785.CanonicalizationError:   # an integer past 2^53, say: recorded as without a body
                pass

        def data(commit):
            d = {"exchange_id": req.get("exchange_id", req["request_id"]), "phase": req["phase"],
                 "streamed": req.get("streamed", False), "model": req["model"], "upstream": req["provider"]}
            for k in ("stop_reason", "tool_results_sent", "said_only"):
                if k in req:
                    d[k] = req[k]
            if "error" in req:
                d["error"] = privacy.redact_text(req["error"])[0]
            if content_digest:
                d["content_digest"] = commit(content_digest)
            if {"input_tokens", "output_tokens"} <= req.get("usage", {}).keys():   # the event schema needs both counts
                d["usage"] = req["usage"]
            if "tool_uses" in req:
                d["tool_uses"] = [{k: v for k, v in t.items() if k != "args_digest"} for t in req["tool_uses"]]
                for t, u in zip(req["tool_uses"], d["tool_uses"]):
                    if "args_digest" in t:
                        u["args_commitment"] = commit(t["args_digest"])
            return d

        def check(run):   # a quarantined run's model loop stops: no further request is recorded or forwarded
            if req["phase"] == "request" and run.get("quarantined"):
                raise RPCError("forbidden", self._why_contained(run))

        def after(tx, run):   # only a gateway's digests count: an agent's own report of its context proves nothing
            bad = self._results_checked(tx, run, req.get("tool_results", []), req.get("tool_results_sent", []))
            if bad and self.verify_tool_results == "refuse":
                return {"refused": (f"the tool result(s) {', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''} sent to "
                                    "the model are not what the tool returned, as the signer recorded it "
                                    "(reconcile.result_mismatch); this signer refuses such requests "
                                    "(verify_tool_results: refuse)")[:1024]}
            return {}
        verify = gw and self.verify_tool_results and (req.get("tool_results") or req.get("tool_results_sent"))
        return self._event(identity, "model_event", req, "model.exchange", data,
                           digests={t["id"]: t.get("args_digest") for t in req.get("tool_uses", ())}, out=out, keep=keep,
                           gw=gw, check=check, after=after if verify else None, **top)

    def _results_checked(self, tx, run, results, sent=()):
        """The ids of the tool results a gateway saw a request send (`results`: model_event's `tool_results`) that are
        not what the call's tool.results committed to (any of them: a tool_call_id may be reused), by either form
        complete takes (the value, or its digest), under that result's salt. Each one's first time is a signed
        reconcile.result_mismatch, and so is a result sent for a call the run allowed before its result was recorded
        (the shipped clients complete a call before the next model request), whose id is not returned (not refused): a
        complete that was lost would otherwise refuse every later request of an honest run, as each resends it. A
        result the request sends (`sent`: its `tool_results_sent`) that the gateway gave no digests of (past its
        MAX_DIGESTED bytes or MAX_RESULTS_CHECKED results, or a gateway older than 1.3), for a call with a result to
        compare, is unchecked: its first time is a signed capture.gap result_unchecked, never refused (a gateway that
        restarted has no digests cached, so an honest long run would trip it). Not checked: a call the run never
        decided or didn't allow, a call whose results are all errors or carry no result, one redaction changed (its
        commitment is over the redacted value) and matching none, a run that is not reconciled (imported, a replay
        run)."""
        rec, bad = run.get("rec"), []
        if rec is None:
            return bad
        unformed = collections.Counter(sent) - collections.Counter(r["id"] for r in results)   # an id may be reused
        for r in results + [{"id": i, "forms": None} for i in unformed]:
            tcid, entries = r["id"], run.get("results", {}).get(r["id"])
            if entries is None:
                call = run.get("calls", {}).get(tcid)   # still open: decided, allowed, not completed
                if not call or call["decision"] not in ("allow", "flag") or call.get("decision_id") not in run.get(
                        "decisions", {}):
                    continue
                detail = (f"a request sent the model a result for {tcid[:128]} before the call's result was recorded: "
                          "a result the tool never returned, or a complete that was lost or comes late")
            else:
                ours = [x for x in entries if x[2]]
                if ours and r["forms"] is None:
                    if tcid not in rec.get("unchecked", {}):
                        tx.emit(run, "capture.gap", {
                            "kind": "result_unchecked", "tool_use_id": tcid,
                            "reason": f"a request sent the model a result for {tcid[:128]} that the gateway gave no "
                                      "digests of (past the 1 MiB or the newest 512 results it digests per request, "
                                      "or a gateway older than 1.3): not compared with its tool.result"},
                                source="signer", tool_call_id=tcid)
                    continue
                if not ours or self._matched(tx, run, tcid, entries, r["forms"]):
                    continue
                if any(x[3] for x in ours):   # one of them redaction changed: it can't be told apart from an edit
                    continue
                detail = (f"a request sent the model a result for {tcid[:128]} that is not what the tool returned "
                          "(its tool.result): the agent's context differs from the record")
                bad.append(tcid)
            if tcid not in rec.get("mismatched", {}):
                tx.emit(run, "reconcile.result_mismatch", {"layers": ["L2", "L3"], "detail": detail}, source="signer",
                        tool_call_id=tcid)
        return bad

    def _matched(self, tx, run, tcid, entries, forms):
        """Whether one of `forms` (a gateway's digests of a tool result as sent) is what a comparable one of the call's
        tool.results (`entries`) committed to; the form that matched is kept, and a form that matched none is remembered
        (`_unmatched`), so the next request that resends either costs no HMAC."""
        digests = {f["result_digest"] for f in forms}
        if any(x[2] and x[4] in digests for x in entries):
            return True
        as_digest = None
        for i, (did, commitment, comparable, _, _) in enumerate(entries):
            left = [f for f in forms if (did, f["result_digest"]) not in self._unmatched] if comparable else []
            if not left:
                continue
            if as_digest is None:   # complete's result was the value's digest
                as_digest = {f["result_digest"]: "sha256:" + hashlib.sha256(canonical({"result": f["digest"]}))
                             .hexdigest() for f in forms}
            salt = _salt(self._salt_key, "result:" + did)   # once per entry, not per form as _commit would
            for f in left:
                if commitment in ["hmac-sha256:" + hmac.new(salt, d.encode(), "sha256").hexdigest()
                                  for d in (f["result_digest"], as_digest[f["result_digest"]])]:
                    tx.set(run["results"], tcid, entries[:i] + [entries[i][:4] + [f["result_digest"]]] + entries[i + 1:])
                    return True
            if len(self._unmatched) > MAX_UNMATCHED:
                self._unmatched.clear()
            self._unmatched.update((did, f["result_digest"]) for f in left)
        return False

    def _reusable(self, key, call, digest, prefer=None):
        """(on the writer) The approval of run `key` that `call`, decided `ask` for the args digest `digest`, consumes in
        place of one of its own: the agent's retry of a call a person (or an agent approver) approved after its first
        attempt was blocked. It is `approved` (never consumed, rejected, revoked or expired), within its expiry and
        consume window, its own call has no result (one that ran anyway, against the policy, used it up), and was asked
        for the same tool and arguments (its commitment opens with `digest`) under the same policy, for every rule the
        call's decision names; and the call's latest answer is no no (_said_no: a yes before a later no is not reused).
        `prefer` (the caller's hint) when it is one; else the oldest usable now (past an agent's veto delay); else the
        oldest; None when none is."""
        if not (call and call["decision"] == "ask" and digest and self._same(call, digest)) \
                or self._said_no(key, call["tool"], call.get("via"), digest):
            return None
        now, ran = _iso(time.time()), self.log.runs[key]["results"]
        # lean: scans the signer's live approvals, as the sweep does; index approved ones by run if a run holds many.
        # `ran` is by tool call id: a later attempt's approval of an id that ran before (a LangChain retry) is not
        # reused either, so its retry asks again; key results by attempt too if that gets in the way
        found = [aid for aid, a in self.log.approvals.items()
                 if a["run_key"] == key and a["state"] == "approved" and a["tool"] == call["tool"]
                 and a.get("via") == call.get("via")   # a gateway's call by the same gateway, an agent's by the agent
                 and a["policy_hash"] == self.policy.policy_hash and set(call["rule_ids"]) <= set(a["rule_ids"])
                 and a["expires_at"] > now and a.get("consume_by", "~") > now and a["tool_call_id"] not in ran
                 and self._opens(a["commitment"], a["label"], digest)]
        found.sort(key=lambda aid: self.log.approvals[aid].get("not_before", "") > now)   # stable: oldest first
        return prefer if prefer in found else found[0] if found else None

    def _pending_twin(self, key, call, digest):
        """(on the writer) The approval of run `key` still waiting for an answer to exactly the call `call` (decided
        `ask`, args digest `digest`): the agent's retry of it, under a new tool call id, joins that hold instead of
        opening another (one notice, one agent review). The same tool, arguments (the commitment opens with the digest),
        rules and policy, never an incident's hold, one whose own call already ran, or any when a person or an agent
        said no to the same call (_said_no: its retry asks again, and records the gap); a different argument is a new
        hold."""
        if not (call and call["decision"] == "ask" and digest and self._same(call, digest)) \
                or self._said_no(key, call["tool"], call.get("via"), digest):
            return None
        now, ran = _iso(time.time()), self.log.runs[key]["results"]
        return next((aid for aid, a in self.log.approvals.items()
                     if a["run_key"] == key and a["state"] == "requested" and not a.get("incident_id")
                     and (a.get("agent") or {}).get("eligible")   # lean: holds an agent may answer only (the review cap)
                     and a["tool"] == call["tool"] and a.get("via") == call.get("via")
                     and a["policy_hash"] == self.policy.policy_hash and set(call["rule_ids"]) <= set(a["rule_ids"])
                     and a["expires_at"] > now and a["tool_call_id"] not in ran
                     and self._opens(a["commitment"], a["label"], digest)), None)

    def _said_no(self, key, tool, via, digest):
        """(on the writer) What an `ask` for `tool` with args digest `digest` in run `key` tells the agent and the
        person when the latest answer to the same call (an approval of it, as _reusable matches it) was a no, rejected
        or revoked, so the agent asks before trying again; None when there is none, or a later yes (approved, consumed
        or expired since) cleared it. A new approval is still asked for: a person may change their mind."""
        # lean: scans the signer's live approvals, as _reusable does
        said = [(a.get("answer_seq", -1), aid) for aid, a in self.log.approvals.items()
                if digest and a["run_key"] == key and a.get("answered") and a["tool"] == tool and a.get("via") == via
                and a["policy_hash"] == self.policy.policy_hash and self._opens(a["commitment"], a["label"], digest)]
        aid = max(said)[1] if said else None
        a = self.log.approvals.get(aid)
        if a is None or a["state"] != "rejected":
            return None
        revoked, answered = a.get("revoked"), a.get("answered") or {}
        by = revoked or answered.get("by", "?")
        who = ("the signer" if by == "signer" else
               "an agent approver" if not revoked and answered.get("kind") == "agent" else "a person")
        return (f"{who} {'revoked the approval of' if revoked else 'rejected'} this exact call ({aid}, by {by}); "
                f"ask {'them' if who == 'a person' else 'a person'} before trying again")

    def _approval_request(self, identity, req):
        identity, gw = self._as_caller(identity, "approval_request", req)
        key, top, holder = self._authorize(identity, req, gw), T2 if gw else {}, _holder(gw, req)
        tcid, sub = req["tool_call_id"], subject(identity)
        attempt = req.get("attempt", 0)
        self.quotas.take_event(identity, gw)
        aid, sid = f"{self.id_prefix}apr-{secrets.token_hex(16)}", secrets.token_hex(16)

        def fn(tx, run):
            call = run["calls"].get(tcid)
            self._hold(call, holder, tcid)
            had = self.log.approval_index.get((*key, tcid, attempt))
            if had:   # one approval per call attempt: asking again returns it, whatever its state (as approval_wait)
                a = self.log.approvals[had]
                return {"approval_id": had, "state": "requested" if _waiting(a, time.time()) else a["state"],
                        "expires_at": a["expires_at"]}
            if call is None or call["attempt"] != attempt or not call.get("pending"):
                raise RPCError("unknown_tool_call", f"{tcid} attempt {attempt} has no pending `ask` decision")
            if run.get("quarantined"):
                raise RPCError("forbidden", self._why_contained(run))
            p = call["pending"]
            args, digest = self._args(p)
            reuse = self._reusable(key, call, digest)
            if reuse:   # the same call asked and approved before: this one consumes that approval (no new record), once
                a = self.log.approvals[reuse]   # an agent's veto delay has passed (_waiting)
                return {"approval_id": reuse, "state": "requested" if _waiting(a, time.time()) else "approved",
                        "expires_at": a["expires_at"]}
            if pending := self._pending_twin(key, call, digest):   # the same call retried while it waits: one hold,
                return {"approval_id": pending, "state": "requested",   # one notice, one agent review
                        "expires_at": self.log.approvals[pending]["expires_at"]}
            # a held run's approvals: answered by people only, on a budget of the run's own, not its owner's
            held = run.get("held") or []   # the hold a call was decided under, while it still holds the run
            iid = call.get("incident") if call.get("incident") in held else held[0] if held else None
            self.quotas.check_count("pending_approvals", sum(
                a["state"] == "requested" and bool(a.get("incident_id")) == bool(iid)
                and (a["run_key"] == key if iid else a["requester"] == sub) for a in self.log.approvals.values()))
            expires_at = _iso(time.time() + self.ttl_s)
            binding = {"v": 1, "approval_id": aid, "tenant": key[0], "run_id": key[1], "tool_call_id": tcid,
                       "attempt": attempt, "tool": p["tool"], "args_commitment": self._commit("approval.request:" + sid, digest),
                       "args_source": p["args_source"],
                       "policy_hash": self.policy.policy_hash, "nonce": secrets.token_hex(16), "expires_at": expires_at}
            data = {"approval_id": aid, "decision_id": call["decision_id"], "policy_hash": self.policy.policy_hash,
                    "rule_ids": call["rule_ids"], "expires_at": expires_at, "requester": sub, "binding": binding,
                    "binding_digest": "sha256:" + hashlib.sha256(canonical(binding)).hexdigest(), "salt_id": sid}
            if person(identity):
                data["requester_person"] = person(identity)
            if gw:
                data["via"] = holder[0]
            if iid:
                data["incident_id"] = iid
            options = [r.get("approval") or {} for _, r, *_ in self.policy.rules if r["id"] in call["rule_ids"]]
            if any(o.get("executor") == "t2" for o in options):
                data["executor"] = "t2"
            if any(o.get("passkey") == "required" for o in options):
                data["passkey"] = True
            agent, reask, ai = dict(call.get("agent") or {}), False, None
            spend, target, untrusted = agent.pop("spend", {}), agent.pop("target", None), agent.pop("untrusted", True)
            if agent.get("eligible"):
                reason = f"held by incident {iid}: people answer it" if iid else \
                    self._capped(key, run, p["tool"], tcid, agent)
                if reason:
                    agent.update(eligible=False, reason=reason)
                    reask = reason.startswith("reask_after_reject")
            if target is not None:   # held by approval_agent's rules alone: its precedent key, whoever answers
                ai, why = self._approver_request(run, p["tool"], target, untrusted, sub, req.get("project"),
                                                 call["dotenv"])
                if why and agent.get("eligible"):
                    agent.update(eligible=False, reason=why[:1024])
            if agent:
                data["agent"] = agent
            # the copy decide made (of the parsed args, so a raw copy stays valid JSON)
            shown = p.get("shown") or _shown(call["tool"], args, call["dotenv"])
            if p["args_source"] == "raw":
                shown = p["args"] if shown == args else canonical(shown).decode()
            copy = {"args_source": p["args_source"], "args": shown}
            # what the executor runs (and an agent's bounds are shown against): the real arguments, never shown
            if data.get("executor") == "t2" or agent.get("eligible"):
                copy["exec_args"] = p["args"]
            if agent.get("eligible"):
                copy["spend"] = spend
            if "reason" in req:
                copy["reason"] = privacy.redact(req["reason"], call["dotenv"])[0]
            if ai:
                data["ai"] = ai
            _write_new(os.path.join(self._args_dir, aid), self._seal(aid, copy))
            tx.set(self.log.approvals, aid, approval(*key, data, _iso(time.time())))
            tx.set(self.log.approval_index, (*key, tcid, attempt), aid)
            tx.set(call, "pending", None)   # the sealed copy on disk is what the approver sees from now on
            tx.emit(run, "approval.request", data, request_id=req["request_id"], tool_call_id=tcid, attempt=attempt, **top)
            if reask:
                tx.emit(run, "capture.gap", {"kind": "reask_after_reject", "tool_use_id": tcid, "reason": (
                    f"{tcid} asks again for a call an agent or a person did not approve in this run (approval {aid}): "
                    "people answer it")}, source="signer", tool_call_id=tcid)
            return {"approval_id": aid, "state": "requested", "expires_at": expires_at}
        try:
            return self.log.submit(identity, "approval_request", req, fn, key)
        except Exception:   # the item was rolled back: its copy goes too
            self._drop_args(aid)
            raise

    def _approval_decide(self, identity, req):
        if "on_behalf" in req:   # a bridge (the viewer) answers as the OIDC person its login established
            them = self._on_behalf(identity, req)
            return self._answer(them, req, subject(them), owner(them), bridge=identity)
        return self._answer(identity, req, subject(identity), owner(identity))

    def _runs_no_agents(self, identity):
        """Refuses an identity whose grants, taken together (its oidc, person and group entries), include register_run
        as well as approval_decide_on_behalf: the startup check sees each `authorize` entry alone."""
        if "register_run" in self._granted(identity):
            raise RPCError("forbidden", f"{subject(identity)[:256]} is also granted register_run: deciding approvals on "
                                        "someone's behalf is done by an identity that runs no agent")

    def _approval_decide_on_behalf(self, identity, req):
        self._runs_no_agents(identity)
        sub, groups = req["approver"], req.get("groups", [])
        if any(g.split("/")[0] != sub.split("/")[0] for g in groups):
            raise RPCError("invalid_request", "groups are user groups of the approver's own team")
        if sub in self._agents:
            raise RPCError("forbidden", f"{sub} is an agent approver: no bridge acts for it")
        scheme, _, rest = sub.partition(":")
        self._check_suspended(CallerIdentity(scheme, rest, False, {"groups": groups}), self._tenant_of(identity))
        return self._answer(identity, req, sub, sub, groups)

    def _retried(self, identity, method, req):
        """(True, the first answer) for a retry of `identity`'s request_id, even once its run is final and the approval
        gone (#765), else (False, None). The writer answers it from its request_id cache, so it spends an event."""
        if (identity.scheme, identity.subject, req["request_id"]) not in self.log.done:
            return False, None
        self.quotas.take_event(identity)
        return self.log.cached(identity, method, req)

    def _answer(self, identity, req, sub, own, groups=None, bridge=None):
        """`identity` answers an approval as `sub` (`own`: as a run's owner would record it). `groups`: None when it
        answers for itself, else it is a bridge answering for `sub`, a member of `groups`. `bridge`: the identity that
        answers for the OIDC person `identity` (`on_behalf`)."""
        if self._is_agent(identity):
            return self._agent_answer(identity, req)
        method = "approval_decide" if groups is None else ON_BEHALF
        found, out = self._retried(identity, method, req)
        if found:
            return out
        if req["decision"] == "escalate":
            raise RPCError("invalid_request", "escalate is an agent approver's answer: a person approves or rejects")
        aid = req["approval_id"]
        a = self._visible(identity, aid)
        run_key = a["run_key"]
        who = self._persons.get(sub) if groups is not None else person(identity) or self._persons.get(sub)
        # read off the writer: a run gone final meanwhile keeps no people, and the writer refuses it (run_closed)
        owner_person, principal = self.log.runs[run_key].get("people", (None, None))
        if who and who == principal:
            raise RPCError("forbidden", f"{sub[:256]} is the run's principal and may not answer its approvals")
        same = self._self_approval(a, sub, own, *([who] if who else ())) or \
            bool(who) and who in (a.get("requester_person"), owner_person)
        held = a.get("incident_id")
        if held and not who:
            raise RPCError("forbidden", f"{a['tool_call_id'][:128]} is held by incident {held}: a person answers it (an "
                                        "identity approvals.persons maps, or an OIDC person)")
        if held and same:
            raise RPCError("forbidden", f"{sub[:256]} may not answer a held call of its own run, whatever self_approval "
                                        "says")
        glass = False
        if self.approvals is not None:
            if same:
                if self.approvals.get("self_approval") != "allow":
                    raise RPCError("forbidden", f"{sub[:256]} may not answer its own run's approval: answer as an "
                                                "identity signer.yaml's approvals.approvers lists, or set approvals: "
                                                "{self_approval: allow} there (assurance then stays dev)")
            elif not (self._in(self._approvers, identity) if groups is None else
                      any(lookup(self._approvers, x, False) for x in (sub, *groups))):
                glass = groups is None and self._in(self._break_glass, identity)
                if not glass:
                    raise RPCError("forbidden", f"{sub[:256]} is not an approver: signer.yaml's approvals.approvers "
                                                "lists who may answer")
                if not req.get("reason", "").strip():
                    raise RPCError("forbidden", "a break-glass answer needs a reason")
        # a retry of an answer is the writer's to answer from its request_id cache: its assertion's signCount is spent
        retry = (identity.scheme, identity.subject, req["request_id"]) in self.log.done
        credential = a.get("passkey") and req["decision"] == "approve" and not retry and \
            self._passkey(identity, aid, a, req.get("passkey"))
        self.quotas.take_event(identity)

        def fn(tx, run):
            a = self.log.approvals[aid]
            if a.get("app_ran"):
                raise RPCError("approval_not_pending", APP_RAN)
            if a["state"] != "requested":
                raise RPCError("approval_not_pending", a["state"])
            if a["expires_at"] <= _iso(time.time()):
                raise RPCError("approval_not_pending", "expired")
            # checked here too: a retry that skipped the assertion, if the cache has since dropped its answer
            if a.get("passkey") and req["decision"] == "approve" and not credential:
                raise RPCError("forbidden", "approving this call needs a passkey assertion")
            tx.set(a, "state", "approved" if req["decision"] == "approve" else "rejected")
            data = {"tool_use_id": a["tool_call_id"], "approval_id": aid, "decision": req["decision"], "approver": sub,
                    "approver_identity": _recorded(identity),
                    "channel": "rpc", "self_approved": same}
            if groups is not None:   # the bridge vouches for the person; the record names both
                scheme, _, subj = sub.partition(":")
                data.update(approver_identity={"scheme": scheme, "subject": subj, "attested": False}, channel=scheme,
                            via=data["approver_identity"], **({"groups": groups} if groups else {}))
            if bridge is not None:
                data.update(channel="web", via=_recorded(bridge))
            if credential:
                data["passkey"] = {"credential_id": credential, "user_verified": True}
            if sub in self._persons:
                data["person"] = self._persons[sub]
            if glass:
                data["break_glass"] = True
            if "reason" in req:
                data["reason"] = req["reason"]
            if held:
                data["incident_id"] = held
            if a.get("ai"):   # whether the run still met the AI approver's run bound now: a precedent only then (never
                # under a policy without one, which may not read its labels), and never from an identity an agent
                # session runs or ran as, whatever approvers lists: its answer stands, as no person's precedent
                data["run_clean"] = a["ai"]["clean"] and "approval_agent" in self.policy.policy and not self._unclean(
                    run, a["requester"]) and not self._agent_session(identity, run["tenant"], allowed=False)
            tx.emit(run, "approval", data, request_id=req["request_id"], tool_call_id=a["tool_call_id"])
            return {"approval_id": aid, "state": a["state"], "self_approved": same}
        out = self.log.submit(identity, method, req, fn, run_key)
        if out["state"] == "rejected":
            self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _agent_answer(self, identity, req):
        """Agent approver `identity` answers an agent-eligible approval: approve (within its rules' budgets, else the
        signer escalates it), reject, or escalate (people answer it from then on). In shadow mode its answer is an
        approval.suggested that changes nothing. Never a self-approval: an agent that is the requester, the run's
        owner or its attested principal is refused."""
        found, out = self._retried(identity, "approval_decide", req)
        if found:
            return out
        aid, sub, decision = req["approval_id"], subject(identity), req["decision"]
        a = self._visible(identity, aid)
        run = self.log.runs[a["run_key"]]
        if sub in (a["requester"], run["owner"]) or person(identity) and \
                person(identity) in (a.get("requester_person"), *run.get("people", (None, None))):
            raise RPCError("forbidden", f"{sub[:256]} may not answer its own run's approval")
        rules = self._agent_rules(a["agent"]["rules"])
        shadow = any(r["approval"]["agent"]["mode"] == "shadow" for r in rules)
        veto_s = max((r["approval"]["agent"].get("veto_s", 0) for r in rules), default=0)
        given = dict(req.get("ai") or {})
        copy = self._unseal(aid) if decision == "approve" else {}
        if copy is None:   # its sum budget's spend is in the copy: an approval without one can't be counted
            raise RPCError("approval_not_pending",
                           f"{aid}: the signer's copy of its arguments is gone; people answer it")
        spend = copy.get("spend", {})
        self.quotas.take_event(identity)
        data = {"tool_use_id": a["tool_call_id"], "approval_id": aid, "decision": decision, "approver": sub,
                "approver_identity": _recorded(identity), "channel": "rpc", "approver_kind": "agent"}
        if "asserted" in req:   # what the agent says it runs: recorded as its claim
            data["asserted"] = dict(req["asserted"], attested=False)
        if "reason" in req:
            data["reason"] = privacy.redact_text(req["reason"])[0]
        top = {"request_id": req["request_id"], "tool_call_id": a["tool_call_id"]}

        def fn(tx, run):
            a, now = self.log.approvals[aid], time.time()
            if a["state"] != "requested" or a["expires_at"] <= _iso(now):
                raise RPCError("approval_not_pending", a["state"] if a["state"] != "requested" else "expired")
            why = self._agent_refusal(a)
            if why:
                raise RPCError("forbidden", why)
            ap, demoted, ext, basis = a.get("ai"), self._demoted(a), {}, None
            if ap:   # what the answer relied on, in its record (relied_on): the signer's own reading of each
                served, state = (a.get("viewed") or {}).get(sub), self._ai_state(a, run)
                if served is not None and req.get("view_digest") != served[0]:
                    raise RPCError("forbidden", f"{aid}: answer the view approval_review served you (its view_digest)")
                if served is None or served[1] != "sha256:" + hashlib.sha256(canonical(state)).hexdigest():
                    # no view served (the signer restarted since), or its precedents, labels or playbook changed
                    raise RPCError("conflict", f"{aid}: what approval_review showed you is not what holds now: read "
                                               "it again and answer that")
                prec, carried, book, _ = state
                pin = pinned({**data, "relied_on": {**given, "playbook": book}})
                demoted = demoted or next((CHANGED for r in ap["key"]["rules"] if repinned(
                    self.log.agent["pins"].get(f"{run['tenant']}\0{r}"), pin)[1]), None)
                ext = {"relied_on": {   # the reviewer's word first: the signer's own keys are never its
                    **given, "precedents": prec, "playbook": book,
                    "view": self._commit(f"approval.view:{aid}", served[0]), "policy_hash": a["policy_hash"],
                    "labels": carried, "mode": "shadow" if shadow or demoted else "enforce",
                    **({"demoted": demoted} if demoted else {})}}
                basis = decision == "approve" and (
                    "the AI reviewer's two answers didn't both approve: a person decides"
                    if [x.get("decision") for x in given.get("answers", ())] != ["approve", "approve"] else
                    "the person's approval it matched no longer counts: a person decides"
                    if not prec["approve"] else
                    "a person rejected a call like this one: a person decides" if prec["reject"] else None)
            if shadow or demoted:
                tx.emit(run, "approval.suggested", {**data, **ext}, **top)
                return {"approval_id": aid, "state": "requested", "self_approved": False, "suggested": True}
            short = decision == "approve" and self._short(self._budgets(run["tenant"], a["requester"], rules, now), spend)
            if decision == "escalate" or short or basis:
                esc = {"approval_id": aid, "by": "signer", "reason": basis or f"the budget of rule {short} is used up"} \
                    if short or basis else {"approval_id": aid, "by": "agent", "approver_identity": data["approver_identity"],
                                            **({"reason": data["reason"]} if "reason" in data else {})}
                tx.emit(run, "approval.escalated", {**esc, **ext}, **top)
                return {"approval_id": aid, "state": "requested", "self_approved": False, "escalated": True}
            d = {**data, **ext}
            if decision == "approve":   # consumed within agent_consume_s after the veto delay, or never
                d.update(not_before=_iso(now + veto_s), consume_by=_iso(now + veto_s + self.agent_consume_s),
                         **({"spent": spend} if spend else {}))
            tx.set(a, "state", "approved" if decision == "approve" else "rejected")
            tx.emit(run, "approval", d, **top)
            return {"approval_id": aid, "state": a["state"], "self_approved": False}
        out = self.log.submit(identity, "approval_decide", req, fn, a["run_key"])
        if out["state"] == "rejected":
            self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _approval_review(self, identity, req):
        """What an agent approver reviews (docs/approvals.md#what-the-reviewer-sees): the tool, the rules with the
        policy's reason and rationale, each bound and whether it passed, the budget left, the signer's redacted
        arguments with control and bidi characters escaped and which arguments redaction changed, and a
        `view_digest` over all of it. Never the requesting agent's reason, the run, the tool call id or where a value
        came from."""
        if not self._is_agent(identity):
            raise RPCError("forbidden", "approval_review is for agent approvers (approvals.agents)")
        aid = req["approval_id"]
        a = self.log.write(lambda tx: dict(self._visible(identity, aid)))   # committed state only
        copy = self._unseal(aid)
        if a["state"] != "requested" or a["escalated"] or copy is None:
            raise RPCError("approval_not_pending", "escalated" if a["escalated"] else a["state"])
        if why := self._person_first(a):
            raise RPCError("forbidden", why)
        real = loads_strict(copy["exec_args"]) if copy["args_source"] == "raw" else copy["exec_args"]
        shown = loads_strict(copy["args"]) if copy["args_source"] == "raw" else copy["args"]
        rules = self._agent_rules(a["agent"]["rules"])
        try:
            deadline = [engine.REGEX_TIMEOUT_S]
            conditions = [{"rule": r["id"], "condition": c[:1024], "passed": ok} for r in rules
                          if not r["approval"]["agent"].get("precedent")
                          for c, ok in self.policy.bounds(r, real, deadline)]
        except TimeoutError:
            conditions = [{"rule": "", "condition": "a bound's pattern ran out of time", "passed": False}]
        more = self.log.write(lambda tx: self._approver_view(a, copy)) if a.get("ai") else {}
        conditions, state = conditions + more.pop("conditions", []), more.pop("state", None)
        view = {"approval_id": aid, "tool": a["tool"], "expires_at": a["expires_at"],
                "rules": [{"id": r["id"], **{k: r[k][:1024] for k in ("reason", "rationale") if k in r}} for r in rules],
                "conditions": conditions, "budget": self._budgets(a["run_key"][0], a["requester"], rules, time.time()),
                "args": _escaped(shown),
                "redacted": sorted(_escaped(k)[:4096] for k, v in (shown.items() if isinstance(shown, dict) else ())
                                   if MARK.search(canonical(v).decode())), **more}
        digest = "sha256:" + hashlib.sha256(canonical(view)).hexdigest()
        if a.get("ai"):   # what this identity was shown: its answer must name it, unchanged since (_agent_answer)
            def served(tx):
                live = self.log.approvals.get(aid)
                if live is not None:
                    tx.set(live, "viewed", {**(live.get("viewed") or {}), subject(identity): [digest, state]})
            self.log.write(served)
        return {**view, "view_digest": digest}

    def _ai_state(self, a, run):
        """(precedents, labels, playbook {version, digest}, label epoch) an AI answer to approval `a` relies on, read
        now: what its view shows of them (_approver_view) and what its record names (_agent_answer), which refuses an
        answer once they changed since the view it answers was served. The epoch (the seq of the last run.label that
        reached the run's requesters or the approval's, pipeline.approver_state) moves with any such label added or
        cleared, so a run whose labels came and went is never the state an earlier view showed; another identity's
        label moves none."""
        seqs = self.log.agent.get("label_seqs", {})
        whose = labels.requesters(run) | labels.requesters({"owner": a["requester"]})
        return (self._precedents(run["tenant"], a["requester"], a["ai"]["digest"]),
                self._run_labels(run, a["requester"]), _playbook_ref(self.log.agent["playbook"].get(run["tenant"])),
                max((seqs.get(w, -1) for w in whose), default=-1))

    def _approver_view(self, a, copy):
        """What approval_review adds for an approval held by approval_agent's rules: the run bound's and precedent
        conditions as they stand now, and `ai`: the precedent key, the run's labels, the precedents (each
        person's answer, when, and their reason), the playbook in force (each entry's id, people's answer and the
        precedent key it is about) and the run's last calls (tool, decision, rule ids). Strings the agent chose are
        escaped, and only ever a field's value. `state`, for approval_review to keep and not to show: a digest of
        _ai_state as the view shows it."""
        ap, run = a["ai"], self.log.runs[a["run_key"]]
        state = self._ai_state(a, run)
        (prec, carried, _, _), unclean = state, self._unclean(run, a["requester"])
        found = [(aid, self.log.agent["precedents"][aid]) for x in ("approve", "reject") for aid in prec[x]]
        book = self.log.agent["playbook"].get(a["run_key"][0])
        conditions = [{"rule": "approval_agent", "condition": f"the run carries no {x} label", "passed": x not in unclean}
            for x in self._bound()] + [
            {"rule": "approval_agent", "condition": "a person answered a call like this one (the same rules, tool, "
                                                    "target and project) in a clean run", "passed": bool(found)},
            {"rule": "approval_agent", "condition": "people's answers to calls like this one agree",
             "passed": not (prec["approve"] and prec["reject"])}]
        return {"state": "sha256:" + hashlib.sha256(canonical(state)).hexdigest(), "conditions": conditions, "ai": {
                "target": _escaped(ap["key"]), "labels": carried,
                "precedents": [{"approval_id": aid, "decision": p["decision"], "at": _iso(p["at"]),
                                **({"reason": _escaped(p["reason"])[:1024]} if "reason" in p else {})} for aid, p in found],
                # each entry as fields, its key (the agent's words) escaped as `target` is, never as its text, which
                # reads the agent's command into a sentence as if people said it
                "playbook": {**_playbook_ref(book), "entries": [
                    {"id": k, **({"decision": v["decision"]} if "decision" in v else {}), "target": _escaped(v["key"])}
                    for k, v in sorted((book or {"entries": {}})["entries"].items())]},
                "recent": [{"tool": _escaped(c["tool"] or "")[:256], "decision": c["decision"], "rule_ids": c["rule_ids"]}
                           for c in list(run.get("calls", {}).values())[-RECENT_CALLS:]]}}

    def _approval_revoke(self, identity, req):
        """A person vetoes an agent's approval that is not consumed yet (`approval.revoked`): the call never runs. Never
        as the identity an agent session is open as (_agent_session): a take-back trips the AI approver's circuit
        breaker and drafts a lesson, which are people's."""
        identity, aid = self._on_behalf(identity, req), req["approval_id"]
        found, out = self._retried(identity, "approval_revoke", req)
        if found:
            return out
        a = self._visible(identity, aid)
        if self.approvals is not None and not (self._in(self._approvers, identity) or
                                               self._in(self._break_glass, identity)):
            raise RPCError("forbidden", f"{subject(identity)[:256]} is not an approver")
        self.quotas.take_event(identity)

        def fn(tx, run):
            a = self.log.approvals.get(aid, {})
            if a.get("kind") != "agent" or a["state"] != "approved":
                raise RPCError("approval_not_pending", "only an agent's approval not consumed yet is revoked")
            busy = self._agent_session(identity, run["tenant"])
            if busy:
                raise RPCError("forbidden", f"{subject(identity)[:256]} is an identity an agent session runs or ran as "
                                            f"in this tenant (run {busy}): take back an agent's approval as a person's "
                                            "identity")
            return self._revoke(tx, run, aid, subject(identity)[:256], req.get("reason"), req["request_id"],
                                self._person_of(identity))
        out = self.log.submit(identity, "approval_revoke", req, fn, a["run_key"], late=True)
        self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _agent_session(self, identity, tenant, allowed=True):
        """(on the writer) The id of a run of `tenant`, open or ended, that `identity` is a requester of (its client, a
        writer it was delegated to, a gateway's caller: a final run keeps them), but the signer's own and findings or
        replay runs: the identity an agent session runs or ran as, which is no person whatever approvers lists, and an
        agent that closes its runs first is still that; None when there is none, or (`allowed`) when self_approval
        lets the run's own identity answer."""
        if allowed and (self.approvals or {}).get("self_approval") == "allow":
            return None
        mine = owner(identity)
        # lean: visits every run the signer holds, final ones too, on each person's change and each answer to an AI
        # approver's hold; index requesters by identity if a signer holds millions of runs
        return next((r["run_id"] for k, r in self.log.runs.items() if r["tenant"] == tenant and k[1] != SIGNER_RUN[1]
                     and not r.get("replay") and mine in labels.requesters(r)), None)

    def _revoke(self, tx, run, aid, by, reason=None, request_id=None, who=None):
        """approval.revoked of approval `aid` by `by` (a person's: `who`, their name)."""
        a = self.log.approvals[aid]
        tx.set(a, "state", "rejected")
        tx.emit(run, "approval.revoked", {"approval_id": aid, "by": by, **({"person": who} if who else {}),
                                          **({"reason": privacy.redact_text(reason)[0]} if reason else {})},
                source="signer", tool_call_id=a["tool_call_id"], **({"request_id": request_id} if request_id else {}))
        return {"approval_id": aid, "state": "rejected"}

    def _approver(self, identity, req):
        """The AI approver, for people (docs/approvals.md#the-ai-approver): `status` (a person's switch, the rules and
        mode the policy gives it, how often people agreed with it per rule, the rules the circuit breaker dropped to
        shadow, the playbook in force and the entries proposed), `on` (for `rules` only, when given) and `off`, `accept`
        or `retire` a playbook entry by id, `revoke` a precedent (a person's answer that should no longer count: a
        revert, a mistake) and `enable` rules the breaker dropped. Only an approver of the caller's tenant with no agent
        session of its own open (unless self_approval allows); each change is a signed record in the tenant's signer
        run (approver.switched, playbook.entry, precedent.revoked, approver.enabled). `off` withdraws the AI's
        approvals not yet consumed and hands its pending ones to people, as the operator's kill switch does."""
        if self.approvals is None or not self._agents or not self.policy.policy.get("approval_agent"):
            raise RPCError("invalid_request", "no AI approver here: signer.yaml's approvals.agents and the policy's "
                                              "approval_agent turn it on")
        if not (self._in(self._approvers, identity) or self._in(self._break_glass, identity)):
            raise RPCError("forbidden", f"{subject(identity)[:256]} is not an approver: people who answer approvals run "
                                        "the AI approver")
        tenant, by, action = self._tenant_of(identity), subject(identity)[:256], req["action"]
        if action != "status" and not req.get("reason") and not self._in(self._approvers, identity):
            raise RPCError("forbidden", "a break-glass identity changes the AI approver only with a reason: give one")
        reason = {"reason": privacy.redact_text(req["reason"])[0]} if req.get("reason") else {}
        if action == "status":   # read on the writer: committed state only
            def status(tx):
                book, ag, aa = self.log.agent["playbook"].get(tenant), self.log.agent, self.policy.policy["approval_agent"]
                sw = ag.get("switch", {}).get(tenant)
                pairs = {k.split("\0", 1)[1]: v for k, v in ag["pairs"].items() if k.startswith(tenant + "\0")}
                return {"switch": sw and {**sw, "at": _iso(sw["at"])}, "rules": aa["rules"], "mode": aa["mode"],
                        "clean": aa["run"]["clean"], "agents_off": ag["off"],
                        "agreement": [{"rule": r, "agreed": sum(v), "of": len(v), "recent": {
                            "agreed": sum(v[-AGREEMENT_MIN:]), "of": len(v[-AGREEMENT_MIN:])}}
                            for r, v in sorted(pairs.items())],
                        "demoted": [{"rule": k.split("\0", 1)[1], "reason": v} for k, v in
                                    sorted(self.log.agent["demoted"].items()) if k.startswith(tenant + "\0")],
                        "playbook": {**_playbook_ref(book), "entries": [
                            {"id": k, "text": v["text"], "binds": binds(v),
                             **({"contradicted": v["contradicted"]} if "contradicted" in v else {})}
                            for k, v in sorted((book or {"entries": {}})["entries"].items())]},
                        "proposals": [{"id": k, "text": v["text"], "binds": binds(v),
                                       **({"evidence": v["evidence"]} if "evidence" in v else {})}
                                      for k, v in self._proposals(tenant).items()]}
            return self.log.write(status)
        self.quotas.take_event(identity)

        def fn(tx, _):
            ag, book, revoked = self.log.agent, self.log.agent["playbook"].get(tenant) or {"entries": {}}, []
            busy = self._agent_session(identity, tenant)
            if busy:   # the identity an agent runs as is no person here, whatever approvers lists
                raise RPCError("forbidden", f"{by} is an identity an agent session runs or ran as in this tenant (run "
                                            f"{busy}): change the AI reviewer as a person's identity")
            if action in ("on", "off"):
                listed = self.policy.policy["approval_agent"]["rules"]
                rules = list(dict.fromkeys(req.get("rules") or ()))
                if action == "off" and rules or [r for r in rules if r not in listed]:
                    raise RPCError("invalid_request", f"rules: on takes rules of the policy's approval_agent "
                                                      f"({', '.join(listed)}); off takes none")
                if action == "off":
                    revoked = self._agents_off(tx, f"{by} switched the AI reviewer off", lambda a: bool(
                        a.get("ai")) and a["run_key"][0] == tenant)
                typ, data = "approver.switched", {"on": action == "on", **({"rules": rules} if rules else {}),
                                                  **({"person": w} if (w := self._person_of(identity)) else {})}
            elif action == "accept":   # what the person read is what is signed: the text its id names, proposed now
                got = self._proposals(tenant).get(req.get("id"))
                if got is None:
                    raise RPCError("invalid_request", f"{str(req.get('id'))[:40]} is not proposed now: list them with "
                                                      "`tracekit reviewer lessons`")
                typ, data = "playbook.entry", {"action": "accept", "id": req["id"], **got}
            elif action == "drop":   # a proposal a person doesn't want: never proposed again
                got = self._proposals(tenant).get(req.get("id"))
                if got is None:
                    raise RPCError("invalid_request", f"{str(req.get('id'))[:40]} is not proposed now: "
                                                      "`tracekit reviewer lessons` lists them")
                typ, data = "playbook.entry", {"action": "drop", "id": req["id"], **got}
            elif action == "retire":
                got = book["entries"].get(req.get("id"))
                if got is None:
                    raise RPCError("invalid_request", f"{str(req.get('id'))[:40]} is not in the playbook")
                typ, data = "playbook.entry", {"action": "retire", "id": req["id"], **{
                    k: v for k, v in got.items() if k != "contradicted"}}
            elif action == "revoke":
                p = ag["precedents"].get(req.get("id"))
                if p is None or p["tenant"] != tenant or p.get("bad"):
                    raise RPCError("invalid_request", f"{str(req.get('id'))[:64]} is no precedent that counts now")
                typ, data = "precedent.revoked", {"approval_id": req["id"]}
            else:
                off = [r for r in req.get("rules") or () if f"{tenant}\0{r}" not in ag["demoted"]]
                if off or not req.get("rules"):
                    raise RPCError("invalid_request", f"{', '.join(off)[:256] or 'no rule'}: the circuit breaker has "
                                                      "not dropped it; `tracekit reviewer status` lists those it has")
                typ, data = "approver.enabled", {"rules": req["rules"]}
            seq = tx.emit(self.log.signer_run(tx, tenant), typ, {**data, "by": by, **reason}, source="signer",
                          request_id=req["request_id"])
            if action == "accept" and binds(data):   # calls like it go to people from now: those waiting, and the
                # AI's approvals of them not yet used
                why = self._bound_by_lesson(tenant, data)
                revoked = self._agents_off(tx, why, lambda a: bool(a.get("ai")) and a["run_key"][0] == tenant and (
                    a["ai"]["digest"] == data["digest"] or "wide_digest" in data
                    and a["ai"].get("wide_digest") == data["wide_digest"]))
            return {"action": action, "run_seq": seq, **({"revoked": revoked} if revoked else {}),
                    **({"binds": binds(data)} if action == "accept" else {})}
        out = self.log.submit(identity, "approver", req, fn)
        for aid in out.get("revoked", ()):
            self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _proposals(self, tenant):
        """{entry id: {text, key, digest, decision, evidence?}}: the playbook entries proposed in `tenant` now
        (docs/approvals.md#the-playbook), none a person dropped: each lesson drafted from a disagreement of a person
        with the AI (L-, with its evidence: pipeline.lesson), and each precedent key with PLAYBOOK_MIN or more people's
        answers that count, in the last PLAYBOOK_S, all one way, that the playbook doesn't hold (P-); the id is 32 hex
        digits (128 bits) of a sha256 of the text, so an accept names the text it signs."""
        since, groups = time.time() - PLAYBOOK_S, {}
        for p in self.log.agent["precedents"].values():
            if p["tenant"] == tenant and not p.get("bad") and p["at"] > since:
                groups.setdefault(p["digest"], []).append(p)
        held = (self.log.agent["playbook"].get(tenant) or {"entries": {}})["entries"]
        dropped = set(self.log.agent.get("dropped", {}).get(tenant, ()))
        out = {k: {x: v[x] for x in ("text", "key", "digest", "decision", "evidence", "wide_digest") if x in v}
               for k, v in sorted(self.log.agent.get("lessons", {}).items(), key=lambda kv: kv[1]["at"])
               if v["tenant"] == tenant and k not in held}
        for ps in groups.values():
            if len(ps) < PLAYBOOK_MIN or len({p["decision"] for p in ps}) > 1:
                continue
            k, last = ps[0]["key"], max(ps, key=lambda p: p["at"])
            said = "approved" if ps[0]["decision"] == "approve" else "rejected"
            text = (f"{', '.join(k['rules'])} by {k['tool'][:64]}, " + "; ".join(
                f"{r} {' '.join(v)[:120]}" for r, v in sorted(k["target"].items())) +
                (f", in {k['project']}" if k["project"] else "") + f": {said} {len(ps)} of {len(ps)}" +
                (f" (latest reason: {last['reason'][:200]})" if last.get("reason") else "") +
                ("; a person decides calls like it in any project" if said == "rejected" else ""))
            pid = "P-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]
            if pid not in held:
                out[pid] = {"text": text, "key": k, "digest": ps[0]["digest"], "decision": ps[0]["decision"],
                            **({"wide_digest": ps[0]["wide_digest"]} if ps[0].get("wide_digest") else {})}
        return {k: v for k, v in out.items() if k not in dropped}

    def _agents_off(self, tx, why, which=lambda a: True):
        """(on the writer) Agent approvals off for the approvals `which` selects: each agent approval not consumed yet
        is revoked and each pending one an agent could answer is escalated, people answering it from then on; `why`
        in their records. The approval ids revoked (their sealed copies go after the commit)."""
        revoked = []
        for aid, a in list(self.log.approvals.items()):
            if not which(a):
                continue
            if a.get("kind") == "agent" and a["state"] == "approved":
                self._revoke(tx, self.log.runs[a["run_key"]], aid, "signer", why)
                revoked.append(aid)
            elif a["state"] == "requested" and (a.get("agent") or {}).get("eligible") and not a["escalated"]:
                tx.emit(self.log.runs[a["run_key"]], "approval.escalated", {
                    "approval_id": aid, "by": "signer", "reason": why}, source="signer", tool_call_id=a["tool_call_id"])
        return revoked

    def _approval_agents(self, identity, req):
        """The operator's kill switch: switch agent approvals off (every agent approval not consumed yet is revoked,
        every pending one an agent could answer is escalated, and people answer every approval from then on) or on
        again; a signed `approval.agents`."""
        by = subject(identity)[:256]
        self.quotas.take_event(identity)

        def fn(tx, _):
            revoked = [] if req["enabled"] else self._agents_off(tx, "agent approvals switched off")
            tx.emit(self.log.signer_run(tx), "approval.agents", {
                "enabled": req["enabled"], "by": by, **({"reason": privacy.redact_text(req["reason"])[0]}
                                                        if "reason" in req else {})}, source="signer",
                request_id=req["request_id"])
            return {"enabled": req["enabled"], "revoked": revoked}
        out = self.log.submit(identity, "approval_agents", req, fn)
        for aid in out["revoked"]:
            self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _approval_wait(self, identity, req):
        identity, gw = self._as_caller(identity, "approval_wait", req)
        aid = req["approval_id"]   # only waits for a state the run's records show anyway: no hold
        a = self._approval(self._authorize(identity, req, gw), aid)
        # a held run's waits use a budget of the run's own, so they don't starve its owner's healthy runs
        slot = ("held", "/".join(a["run_key"])) if a.get("incident_id") else quota_key(identity, gw)

        end = time.monotonic() + req.get("timeout_ms", 0) / 1000
        with self.quotas.wait_slot(slot), self._cond:   # an agent's approval waits out its veto delay (_waiting)
            while ((a := self.log.approvals.get(aid)) is not None and _waiting(a, time.time())
                   and end > time.monotonic()):
                self._cond.wait(min(end - time.monotonic(), TICK_S))

        # read on the writer, so only a committed state is answered; gone: its run went final, which expired it. An
        # agent's approval within its veto delay reads requested, and its reason says it is approved and for how long;
        # a rejected one's says who rejected or revoked it
        def state(tx):
            a, now = self.log.approvals.get(aid, {"state": "expired"}), time.time()
            veto = a["state"] == "approved" and _waiting(a, now) and math.ceil(epoch(a["not_before"]) - epoch(_iso(now)))
            no = a["state"] == "rejected" and (f"revoked by {a['revoked']}" if a.get("revoked") else
                                               f"rejected by {(a.get('answered') or {}).get('by', '?')}")
            return {"state": "requested" if _waiting(a, now) else a["state"],
                    **({"escalated": True} if a.get("escalated") else {}),
                    **({"reason": f"approved by an agent approver; people may still revoke it, so wait {veto} s"}
                       if veto else {"reason": no} if no else {})}
        return {"approval_id": aid, **self.log.write(state)}

    def _approval_consume(self, identity, req):
        identity, gw = self._as_caller(identity, "approval_consume", req)
        key, tcid, attempt, hint = self._authorize(identity, req, gw), req["tool_call_id"], req.get("attempt", 0), \
            req.get("approval_id_hint")
        holder = _holder(gw, req)
        held = (self.log.runs[key].get("calls", {}).get(tcid) or {}) if gw else {}
        if not (held and (held.get("via"), held.get("caller")) == holder):   # a gateway's consume of its own call:
            self.quotas.take_event(identity, gw)                           # its decide paid, as for its result
        args, digest = self._args(req)
        bound = self.log.approval_index.get((*key, tcid, attempt)) or hint   # the hint: an earlier attempt's (_reusable)
        b = self.log.approvals.get(bound) or {}
        # read before the writer runs: the copy is deleted once the approval is consumed
        copy = self._unseal(bound) if b.get("executor") == "t2" and b["run_key"] == key else None

        def fn(tx, run):
            aid = own = self.log.approval_index.get((*key, tcid, attempt))
            call, top = run["calls"].get(tcid), {"tool_call_id": tcid, "attempt": attempt}
            self._hold(call, holder, tcid)
            if aid is None and call and call["attempt"] == attempt:
                aid = self._reusable(key, call, digest, hint)
                # a T2 approval runs its stored copy, read above only for the hint's approval
                if aid != hint and (self.log.approvals.get(aid) or {}).get("executor") == "t2":
                    aid = None
            a = self.log.approvals.get(aid)
            if run.get("quarantined"):
                why = "TK-QUARANTINE", self._why_contained(run)
            elif run.get("held") and not (a and a.get("incident_id") in run["held"]):   # expired by the holds
                why = "TK-HOLD", self._why_contained(run)
            elif hint is not None and hint != aid:
                # the same call's approval (_reusable gave it to this retry): another retry raced for it and won, or it
                # ended since; say which
                h, now = self.log.approvals.get(hint) or {}, _iso(time.time())
                same = h.get("run_key") == key and digest and self._opens(h["commitment"], h["label"], digest)
                why = "TK-APPROVAL-UNBOUND", (
                    "approval_id not bound to this call" if not same else
                    f"approval {hint} was already used by another attempt of the same call" if h["state"] == "consumed"
                    else f"approval {hint} was {'revoked' if h.get('revoked') else 'rejected'} before this call used it"
                    if h["state"] == "rejected" else f"approval {hint} expired before this call used it"
                    if h["state"] == "expired" or h["expires_at"] <= now or h.get("consume_by", "~") <= now
                    else f"approval {hint} was used up: the call it was asked for ran anyway"
                    if h["tool_call_id"] in run["results"] else "approval_id not bound to this call")
            elif digest is None:
                why = "TK-ARGS-INVALID", "the arguments are not canonical JSON"
            elif a is None:
                if (call and call["attempt"] == attempt and call["decision"] in ("allow", "flag")
                        and self._same(call, digest)):
                    return {"ok": True, "rule_ids": []}   # needed no approval
                why = "TK-APPROVAL-REQUIRED", "approval required but none was requested for this call"
            elif not self._opens(a["commitment"], a["label"], digest):
                sid = secrets.token_hex(16)
                tx.emit(run, "approval.binding_mismatch", {
                    "approval_id": aid, "decision_id": a["decision_id"], "tool_use_id": tcid,
                    "approved_commitment": a["commitment"],
                    "args_commitment": self._commit("approval.binding_mismatch:" + sid, digest), "salt_id": sid},
                        source="signer", **top)
                if call and call["attempt"] == attempt:   # what call_state answers
                    tx.set(call, "refused", ["TK-APPROVAL-MISMATCH"])
                return {"ok": False, "rule_ids": ["TK-APPROVAL-MISMATCH"], "approval_id": aid,
                        "reason": "the arguments differ from the approved ones"}
            elif a["state"] != "approved":
                why = "TK-APPROVAL-" + a["state"].upper(), f"not approved (state={a['state']})"
            elif {a["decision_id"], call and call.get("decision_id")} & {r[0] for r in run["results"].get(tcid, ())}:
                # the call it was asked for, or this one, has a result already: it ran before anyone approved it, so
                # the approval can't stand for it now (_reusable refuses a retry the same)
                why = "TK-APPROVAL-UNBOUND", f"approval {aid} was used up: the call it was asked for ran anyway"
            elif a["expires_at"] <= _iso(time.time()) or a.get("consume_by", "~") <= _iso(time.time()):
                why = "TK-APPROVAL-EXPIRED", "the approval expired"
            elif a.get("not_before", "") > _iso(time.time()):
                why = "TK-APPROVAL-VETO", f"an agent's approval: people may revoke it until {a['not_before']}"
            elif a.get("kind") == "agent" and a.get("ai") and (stop := self._demoted(a) or (
                    f"{self._unclean_words(run, a['requester'], u)} since it was approved"
                    if (u := self._unclean(run, a["requester"])) else
                    "the policy has no AI approver now" if "approval_agent" not in self.policy.policy else
                    None) or self._switched_off(a) or self._bound_by_lesson(run["tenant"], a["ai"]) or (
                    "a person rejected a call like this one" if (p := self._precedents(
                        run["tenant"], a["requester"], a["ai"]["digest"]))["reject"] else
                    "the person's approval it matched no longer counts" if not p["approve"] else None)):
                # the circuit breaker tripped, the run took a label of the bound, or the precedents changed, since the
                # AI approved it
                self._revoke(tx, run, aid, "signer", f"AI approval withdrawn: {stop}")
                why = "TK-APPROVAL-REJECTED", f"the AI approval was withdrawn: {stop}"[:1024]
            else:
                out = {"ok": True, "rule_ids": ["TK-APPROVED"], "approval_id": aid}
                if a["executor"] == "t2":
                    if copy is None:
                        raise RPCError("unavailable", f"the stored arguments of {aid} are gone")
                    out["args"] = None   # filled in below: the request_id cache keeps no arguments
                tx.set(a, "state", "consumed")
                tx.set(a, "consumed_at", self.log.head["seq"])   # the seq its approval.consumed takes (_call_claim)
                if aid != own:   # an earlier attempt's (_reusable): this call ran under it (pipeline.ran)
                    tx.set(self.log.approval_index, (*key, tcid, attempt), aid)
                    tx.set(a, "used_by", [tcid, attempt, call["decision_id"]])
                # under this call's tool_call_id; the approval.request it names has the earlier attempt's. The decision
                # the use was checked against: the current call when its arguments are the approved ones (a retry), else
                # the decision the approval was asked for (the call under its id whose arguments changed since). It goes
                # in the non-critical slot, so a verifier that doesn't interpret it still verifies the bundle (1.8.0)
                data, ext = {"approval_id": aid}, None
                if call and call.get("decision_id") and call.get("attempt") == attempt and self._same(call, digest):
                    ext = {"approval.decision": call["decision_id"]}
                elif isinstance(a.get("decision_id"), str) and a.get("attempt", 0) == attempt:
                    ext = {"approval.decision": a["decision_id"]}
                tx.emit(run, "approval.consumed", data, source="signer", **top, **({"ext": ext} if ext else {}))
                if call and call["attempt"] == attempt and call.get("refused"):   # a refused consume before it
                    tx.set(call, "refused", None)
                rec = run.get("rec")
                if rec is not None:   # an approved call explains what it was decided for (reconcile.explained)
                    if tcid in rec["l2"]:
                        tx.set(rec["l2"][tcid], "approved", True)
                    if tcid in rec.get("asked_hosts", {}):
                        tx.set(reconcile.sub(tx.set, rec, "hosts"), rec["asked_hosts"][tcid], True)
                return out
            data = {"tool_use_id": tcid, "rule_ids": [why[0]], "reason": why[1]}
            if a is not None:
                data["approval_id"] = aid
            tx.emit(run, "approval.refused", data, source="signer", **top)
            if call and call["attempt"] == attempt:   # what call_state answers
                tx.set(call, "refused", [why[0]])
            return {"ok": False, **{k: v for k, v in data.items() if k != "tool_use_id"}}
        out = self.log.submit(identity, "approval_consume", req, fn, key)
        if "args" in out:   # T2: the approved copy; a retry, which the cache answers, opened the same commitment
            out["args"] = args if copy is None else \
                loads_strict(copy["exec_args"]) if copy["args_source"] == "raw" else copy["exec_args"]
        if out["ok"] and "approval_id" in out:
            self._drop_args(out["approval_id"])
        return out

    def _approval_get(self, identity, req):
        identity, aid = self._on_behalf(identity, req), req["approval_id"]

        def read(tx):   # committed state only; an approval of a run gone final for ENDED_S
            ended = self.log.ended.get(aid)
            if aid not in self.log.approvals and ended and self._may_read_ended(identity, ended):
                return {**ended, **self._ended_views(aid, ended)}
            return {**self._visible(identity, aid), **self._agent_views(aid, self.log.approvals[aid])}
        a = self.log.write(read)
        copy = self._unseal(aid) or {"args_source": a["args_source"], "args": None}
        copy.pop("exec_args", None)   # the approver sees the redacted copy only
        copy.pop("spend", None)
        return {**self._summary(aid, a, self._a_person(identity)), "binding_digest": a["binding_digest"], **copy}

    def _approval_list(self, identity, req):
        identity = self._on_behalf(identity, req)
        agent_view, people = self._is_agent(identity), self._a_person(identity)
        if agent_view and "run_id" in req:   # an agent never learns which run an approval belongs to
            raise RPCError("forbidden", "an agent approver lists approvals without a run_id")
        # copied on the writer, so only committed states are listed: the live approvals by when they were requested,
        # then with `ended` those of runs gone final (ENDED_S) by when their runs ended, each one's view built only for
        # the page it is on. The cursor is the last one's place in that order (list_cursor), not the approval itself:
        # one whose run ends between two pages moves to the ended ones, and the next page goes on after its place
        live = self.log.write(lambda tx: sorted((
            (aid, {**a, "run_closing": a["state"] == "requested" and self.log.runs[a["run_key"]]["closed"],
                   **self._agent_views(aid, a)})
            for aid, a in self.log.approvals.items()), key=lambda x: (x[1]["requested_at"], x[0])))
        page, limit, (phase, after), marks = [], req.get("limit", LIST_PAGE), list_cursor(req.get("cursor")), []

        def asked(a):   # what the request's filters name
            return req.get("run_id") in (None, a["run_key"][1]) and req.get("state") in (None, a["state"]) and \
                req.get("escalated") in (None, bool(a.get("escalated")))

        def add(aid, a, mark):   # an agent approver keeps whether its answer counts (`agent`); its allow-list drops
            s = {**self._summary(aid, a, people or agent_view), **({"run_closing": True} if a["run_closing"] else {})}
            page.append({k: v for k, v in s.items() if k in rpc_schema.AGENT_SUMMARY["properties"]}   # the rest
                        if agent_view else s)
            marks.append(mark)

        def more():
            return {"approvals": page, "next_cursor": ":".join(map(str, marks[-1]))}
        # lean: every page sorts and scans the approvals; index them by tenant once a signer holds ~100k
        for aid, a in live if phase == "L" else ():   # for: agent, those an agent may still answer (shadow too);
            if (after is None or (a["requested_at"], aid) > after) and asked(a) and self._may_see(identity, a) and (
                    "for" not in req or req["for"] == "agent" and a["agent_mode"] is not None   # person, those it
                    or req["for"] == "person" and a["agent_mode"] != "enforce"):              # can't decide
                if len(page) == limit:
                    return more()
                add(aid, a, ("L", a["requested_at"], aid))
        if not req.get("ended") or agent_view or req.get("for") == "agent" or phase not in ("L", "E"):
            return {"approvals": page, "next_cursor": None}

        def ended(tx):   # (no agent's answer counts on them: never for an agent)
            out = []
            for aid, a in sorted(self.log.ended.items(), key=lambda kv: (kv[1]["ended"], kv[0])):
                if (phase == "L" or (a["ended"], aid) > after) and asked(a) and self._may_read_ended(identity, a):
                    if len(page) + len(out) == limit:
                        return out, True
                    out.append((aid, {**a, "run_closing": False, **self._ended_views(aid, a)}))
            return out, False
        got, full = self.log.write(ended)
        for aid, a in got:
            add(aid, a, ("E", repr(a["ended"]), aid))
        return more() if full else {"approvals": page, "next_cursor": None}

    def _approval_abandon(self, identity, req):
        key, aid = self._authorize(identity, req), req["approval_id"]
        if (identity.scheme, identity.subject, req["request_id"]) not in self.log.done:   # a retry: the writer answers it
            self._approval(key, aid)

        def fn(tx, run):
            a = self._approval(key, aid)
            # takes no caller: an approval of a gateway's call expires on its own, or with its run
            self._hold(run["calls"].get(a["tool_call_id"]), (None, None), a["tool_call_id"])
            if a["state"] not in LIVE:
                raise RPCError("approval_not_pending", a["state"])
            tx.set(a, "state", "expired")
            data = {"approval_id": aid, **({"reason": privacy.redact_text(req["reason"])[0]} if "reason" in req else {})}
            tx.emit(run, "approval.abandoned", data, request_id=req["request_id"], tool_call_id=a["tool_call_id"],
                    attempt=a["attempt"])
            return {"approval_id": aid, "state": "expired"}
        out = self.log.submit(identity, "approval_abandon", req, fn, key)
        self._drop_args(aid)
        with self._cond:
            self._cond.notify_all()
        return out

    def _close_run(self, identity, req):
        # a gateway (`caller`, for a client granted model_event) ends its stream of the client's run: the run stays as
        # it is
        identity, gw = self._as_caller(identity, "model_event", req)
        key = self._authorize(identity, req, gw)
        self.quotas.take_event(identity, gw)
        who = writer(identity, req)

        def fn(tx, run):
            # a gateway's report may come after run.final (it reports when it drops the run from memory or stops): its
            # gaps then go in the tenant's signer run
            run = run or self.log.runs[key]
            into = self.log.signer_run(tx, key[0]) if run["final"] else run
            streams, writers, tails = (run.get(k, {}) for k in ("streams", "writers", "tails"))   # {}: final before 1.2
            wrote = False
            for s in req.get("last_client_seq", ()):
                stream, end = s["stream"], s["client_seq"]
                last = max(streams.get(stream, -1), tails.get(stream, -1))
                # only the closer's own streams, one that never reached the signer, or an owner's stream a restart
                # forgot (run.writer records only another writer's): a gap then rather than none
                if writers.get(stream, who) != who or end <= last:
                    continue
                tx.emit(into, "capture.gap", {
                    "kind": "client_counter_gap", "missed_events": end - last,
                    **({"run_id": key[1]} if into is not run else {}),
                    "reason": f"{who[:256]} said stream {stream} of run {key[1]} ended at client_seq {end}; "
                              f"{last + 1}..{end} had not reached the signer then: the client stopped or lost them "
                              "before they were sent; read its log for what they were"},
                        source="signer", stream=stream)
                wrote = True
                if into is run:   # the counter stays: values that still arrive are taken as usual, with no new gap
                    tx.set(tails, stream, end)
            if run["closed"] and not gw and not wrote:
                raise RPCError("run_closed", key[1])
            if gw or run["closed"]:   # a run the signer closed meanwhile (idle, grace) still gets the client's gaps
                return {"run_id": req["run_id"], "state": "closing" if run["closed"] else "open",
                        "run_seq": run["run_seq"] - 1}
            return {"run_id": req["run_id"], "state": "closing",
                    "run_seq": tx.closing(run, "close_run", request_id=req["request_id"])}
        # not a write to the run but its end: no run check (a closed run's gaps are still taken), no activity
        return self.log.submit(identity, "close_run", req, fn)

    def _tailer_heartbeat(self, identity, req):
        key = self._authorize(identity, req)
        self.quotas.take_event(identity)
        with self._beats_lock:   # final checked under the lock: a sweep drops a final run's beat under it
            if self.log.runs[key]["final"]:
                raise RPCError("run_closed", req["run_id"])
            self._beats[key] = time.monotonic()
        return {}

    def _delegate_run(self, identity, req):
        key = self._authorize(identity, req)
        if lookup(self.authorize, req["identity"]) is None:   # unconfigured, it would keep every method of the run
            raise RPCError("forbidden", f"{req['identity'][:256]} has no authorize entry to delegate the run to")
        to = CallerIdentity(*req["identity"].split(":", 1), True)
        if not self._tailer(to):
            return {"run_token": self.tokens.issue(*key, to)}

        watch = []

        def fn(tx, _):   # a transcript tailer's token: one per run, and watched from now (any state, as any delegation)
            run = self.log.runs[key]
            if not run["final"]:
                # lean: which runs have one is memory and snapshot state; a second token across a restart with no
                # snapshot after the first is not flagged
                if run.get("tailed"):
                    tx.emit(run, "capture.gap", {
                        "kind": "tailer_redelegated",
                        "reason": f"{subject(identity)[:256]} took a second transcript tailer token for this run (for "
                                  f"{req['identity'][:256]}): the run's transcript records and heartbeats may come "
                                  "from a tailer other than the one its hook started; compare them with the transcript "
                                  "itself"}, source="signer")
                tx.set(run, "tailed", True)
                watch.append(key)
            return {"run_token": self.tokens.issue(*key, to)}
        out = self.log.submit(identity, "delegate_run", req, fn)
        with self._beats_lock:   # a tailer killed before its first heartbeat is lost too
            for k in watch:
                self._beats.setdefault(k, time.monotonic())
        return out

    def _tailer_lost(self, identity, req):
        key = self._authorize(identity, req)
        self.quotas.take_event(identity)

        def fn(tx, run):
            return {"run_seq": tx.emit(run, "capture.gap", {
                "kind": "tailer_lost",
                "reason": f"{privacy.redact_text(req['reason'])[0]} (at transcript offset {req['offset']}; "
                          f"reported by {subject(identity)[:256]})"},
                source="signer", request_id=req["request_id"])}
        out = self.log.submit(identity, "tailer_lost", req, fn, key, late=True)
        if self.log.runs[key]["source"] != "import":   # a transcript tailer's last call: its silence is no second loss;
            with self._beats_lock:                     # a log follower goes on after a gap, so it stays watched
                self._beats.pop(key, None)
        return out

    def _observe_effect(self, identity, req):
        """An egress observer's effects (tracekit.egress): each an effect.observed in the run it is attributed to while
        that run is open or closing, then reconciled (a host nothing explains is one reconcile.unexplained_effect);
        else a capture.gap{effect_outside_run} in the tenant's signer run, which a run-set shows. Every call is the
        observer's heartbeat: the runs of its tenant registered while it is alive are covered by it, until another
        process of it (`instance`) takes over, which is an observer_lost gap in each; the process taken over from is
        refused from then on (two live processes of one identity). `check`: refused unless this
        signer issued that run token for that run of the observer's tenant (the proxy asks before it connects).
        A kernel sensor's import (tracekit.sensor; `sensor` and `callers` in every call) is an observer the same way, of
        processes rather than network, covering only the runs of the identities its `runs` map processes to
        (`callers`): its effects (_sensor_effect) are recorded but not reconciled; it says it observed a run only once
        it recorded an event of it (with an import per node, the run's node's alone), and `lost` is an observer_lost gap
        in each run it covers (in the signer run when it covers none) after which it says so of none of them, though
        their watch of its silence goes on; an effect attributed to a run no caller owns is an effect_outside_run
        gap. OpenShell's import (tracekit.openshell, sensor openshell,
        its own identity its one caller) also sends a sandbox policy change (an `ext` record openshell.policy) and a
        loss of one run's events (an observer_lost gap in that run only). A configured gateway may observe the runs it
        registered for the clients it serves: it is not their agent."""
        obs, tenant, sensor = subject(identity), self._tenant_of(identity), req.get("sensor")
        callers = frozenset(req.get("callers", ()))
        if len(obs) > 256:   # each record names it in full
            raise RPCError("forbidden", f"{obs[:64]}...: an observer's identity is at most 256 characters")
        if any((x["kind"] == "net") == bool(sensor) or x["kind"] in ("policy", "lost") and sensor != "openshell"
               for x in req["effects"]) or bool(sensor) != ("callers" in req) or "lost" in req and not sensor:
            raise RPCError("invalid_request", "net effects go without `sensor`; a kernel sensor's events and `lost` "
                                              "go with it, and `callers` with every call of it; policy and lost "
                                              "effects are OpenShell's")
        if sensor == "openshell" and callers != {owner(identity)}:   # it observes the runs it registered, no other
            raise RPCError("invalid_request", f"OpenShell's import observes the runs it registered: its callers are "
                                              f"its own identity, [{owner(identity)[:256]}]")
        was = self._observers.get((tenant, obs))
        if was and was[2] != sensor:   # run.final classes its coverage by its kind (_finish_run)
            kind = f"the {was[2]} import" if was[2] else "an egress observer"
            raise RPCError("invalid_request", f"{obs[:256]} observes as {kind}: one identity is one observer; give "
                                              "each its own")
        if "check" in req:   # before anything is charged: a made-up token must not spend the observer's events
            why = self._attributed(tenant, req["check"])[2]
            if why:
                raise RPCError("run_token_invalid", why)
        if req["effects"] or "check" not in req:   # one token check per proxied connection costs no event
            self.quotas.take_event(identity)
        now = time.monotonic()
        # coverage ends only once the gap that ends it is written: until then the old process stays the one on record,
        # so a call sent again after a failed write still finds the runs it covered
        with self._beats_lock:
            if req["instance"] in self._superseded.get((tenant, obs), ()):
                raise RPCError("conflict", f"another process of observer {obs[:256]} took over from this one, which "
                                           "still sends: two processes share one identity (an import per node under "
                                           "one identity?); give each its own identity, or run one")
            before = self._observers.get((tenant, obs))
            self._observers[(tenant, obs)] = (now, before[1] if before else req["instance"], sensor, callers)
            covered = [k for k in self._beats if len(k) == 3 and k[0] == tenant and k[2] == obs]
            restarted = covered if before and before[1] != req["instance"] else []
            lost = covered if "lost" in req and not restarted else []
            for k in [] if restarted else covered:   # after a loss it stays watched: its silence is a gap still
                if sensor and self.log.runs[k[:2]]["owner"] not in callers:   # its runs map no longer names the owner
                    self._beats.pop(k)
                else:
                    self._beats[k] = now
        if restarted:
            self.log.write(lambda tx: [self._observer_lost(tx, self.log.runs[k[:2]], obs) for k in restarted
                                       if not self.log.runs[k[:2]]["final"]])
        with self._beats_lock:
            self._observers[(tenant, obs)] = (now, req["instance"], sensor, callers)
            if before and before[1] != req["instance"]:
                self._superseded[(tenant, obs)].append(before[1])
            for k in restarted:
                self._beats.pop(k, None)
        if not req["effects"] and "lost" not in req:
            return {"recorded": 0}
        labels = {r["id"]: r["label"] for _, r, *_ in self.policy.rules if "label" in r}
        explains = self.policy.policy.get("explains", ())
        gateway = lookup(self._gateways, obs, False)
        sensed = set()

        def fn(tx, _):
            if "lost" in req:
                for run in [self.log.runs[k[:2]] for k in lost if not self.log.runs[k[:2]]["final"]] or [
                        self.log.signer_run(tx, tenant)]:
                    self._observer_lost(tx, run, obs, lost=req["lost"])
            for x in req["effects"]:
                key, how, why = self._attributed(tenant, x)
                run = key and self.log.runs.get(key)
                if run and run["owner"] == owner(identity) and not gateway:
                    raise RPCError("forbidden", f"{obs[:256]} owns run {key[1]}: an observer is never the agent's "
                                                f"identity; give the {'sensor import' if sensor else 'egress proxy'} "
                                                "its own")
                if run and sensor and run["owner"] not in callers:   # an import covers its callers' runs alone
                    why, run = f"run {key[1]} is {run['owner'][:256]}'s, none of the import's callers", None
                if not run or run["final"]:
                    why = why or (f"run {key[1]} was final by then (raise observe_grace_s if the observer's reports "
                                  "often come this late)" if run else f"there is no run {key[1]}")
                    claimed = x.get("run_id") or key and key[1]
                    target = f" {x['host']}:{x['port']}" if "host" in x else f" {x['path'][:256]}" if "path" in x else ""
                    saw = (f"a loss: {privacy.redact_text(x['reason'])[0]}" if x["kind"] == "lost" else
                           f"a policy change ({x['change']}) at {x['ts']}" if x["kind"] == "policy" else
                           f"{x['kind']}{target} by pid {x['pid']} ({x['binary'][:256]}) at {x['ts']}" if sensor else
                           f"{x['host']}:{x['port']} ({x['bytes_out']} bytes out, {x['bytes_in']} in, "
                           f"{x['connections']} connection(s), {x['first_ts']} to {x['last_ts']})")
                    tx.emit(self.log.signer_run(tx, tenant), "capture.gap", {
                        "kind": "effect_outside_run", **({"run_id": claimed} if claimed else {}),
                        "reason": f"{sensor or 'egress observer'} {obs[:256]} saw {saw} that no open run holds: "
                                  f"{why}"}, source="signer")
                    continue
                if x["kind"] == "lost":
                    self._observer_lost(tx, run, obs, lost=x["reason"])
                    continue
                if x["kind"] == "policy":
                    tx.emit(run, "ext", self._policy_change(obs, x, how), source="signer")
                    continue
                if sensor:
                    tx.emit(run, "effect.observed", self._sensor_effect(obs, sensor, x, how), source="signer")
                    sensed.add((*key, obs))
                    continue
                rec = run.get("rec")
                by = rec is not None and reconcile.explained(rec, x["host"], explains, labels) or None
                tx.emit(run, "effect.observed", {"observer": obs, **{k: x[k] for k in (
                    "kind", "host", "port", "bytes_out", "bytes_in", "connections", "first_ts", "last_ts")},
                    "attribution": how, **({"explained_by": by} if by else {})}, source="signer")
                if by or rec is None or x["host"] in rec.get("effects", {}):   # once per host
                    continue
                tx.set(reconcile.sub(tx.set, rec, "effects"), x["host"], True)
                tx.emit(run, "reconcile.unexplained_effect", {
                    "layers": ["L6"], "observer": obs, "kind": x["kind"], "host": x["host"], "port": x["port"],
                    "detail": f"the run reached {x['host'][:253]}:{x['port']} and no http or model call to it nor "
                              "explains entry of the policy covers it: if one of the run's tools needs it (a CDN, a "
                              "package index), add it to the policy's explains; else find which call opened it"},
                        source="signer")
            return {"recorded": len(req["effects"])}
        out = self.log.submit(identity, "observe_effect", req, fn)
        with self._beats_lock:
            for k in sensed:
                self._sensed.setdefault(k, True)
            for k in lost:   # its loss ends what it may say of the run, not the watch of its silence
                self._sensed[k] = False
        return out

    def _sensor_effect(self, obs, sensor, x, how):
        """effect.observed of kernel sensor event `x`: the arguments' digest as a commitment. The tool call id the
        process's environment carried is the agent's claim, recorded as such: the agent sets that environment, so the
        signer never takes it as explaining the effect (tracekit analyze --v2's TK-X206 checks it against the call)."""
        # lean: an effect nothing explains is not reconciled (no reconcile.unexplained_effect, no count in run.final);
        # add it once runs carry a tool call id into every process (Codex does, Claude Code doesn't)
        d = {"observer": obs, "sensor": sensor, **{k: x[k] for k in (
            "kind", "ts", "pid", "binary", "exec_id", "parent_exec_id", "status", "signal", "host", "port", "path",
            "tool_call_id", "denied")
            if k in x}, "attribution": how}
        if "args_digest" in x:
            sid = secrets.token_hex(16)
            d.update(args_commitment=self._commit(salt_label({"type": "effect.observed", "data": {"salt_id": sid}}),
                                                  x["args_digest"]), salt_id=sid)
        return d

    def _policy_change(self, obs, x, how):
        """The `ext` record openshell.policy of OpenShell's sandbox policy change `x`: its message as a commitment."""
        d = {"name": "openshell.policy", "observer": obs, **{k: x[k] for k in ("ts", "change", "policy_hash", "by")
                                                             if k in x}, "attribution": how}
        if "detail_digest" in x:
            sid = secrets.token_hex(16)
            d.update(detail_commitment=self._commit(salt_label({"type": "ext", "data": {"salt_id": sid}}),
                                                    x["detail_digest"]), salt_id=sid)
        return d

    def _attributed(self, tenant, x):
        """(run key or None, attribution, why there is none) of effect `x` of an observer of `tenant` (on the writer):
        the run its run token names, unless this signer didn't issue that token for that run of `tenant`, or issued it
        to another identity than the client's (`caller`); else the latest open run of `caller` registered by the
        effect's `ts` (a kernel sensor's: an event read late goes to the run it happened in, an old one to none), or
        with none, its first registered up to SENSOR_SKEW_S after `ts`."""
        why = None
        if "run_token" in x:
            try:
                claims = self.tokens.claims(x["run_token"])
            except RPCError:
                claims = {}
            if (claims.get("tenant"), claims.get("run_id")) != (tenant, x.get("run_id")):
                why = "the run token the client presented is not one this signer issued for that run of its tenant"
            elif x.get("caller", claims["sub"]) != claims["sub"]:
                why = f"the run token the client presented was issued to {claims['sub'][:256]}, not {x['caller']}"
            else:
                return (tenant, claims["run_id"]), "token", None
        if "caller" not in x:
            return None, "token", why or "the client presented neither a run token nor an identity"
        why = why + ", and " if why else ""
        c = CallerIdentity(*x["caller"].split(":", 1), True)
        if self._tenant_of(c) != tenant:
            return None, "identity", f"{why}{x['caller'][:256]} is of another tenant than the observer"
        # lean: the owner's latest open run registered by the effect's time takes it, else its first registered within
        # SENSOR_SKEW_S after (the sensor's clock behind the signer's); with concurrent runs of one owner, send the run
        # token instead
        runs = [k for k in self.log.live if k[0] == tenant and self.log.runs[k]["owner"] == owner(c)]
        at = x.get("ts", "~")
        key = next((k for k in reversed(runs) if self.log.runs[k].get("registered", "") <= at), None) or next(
            (k for k in runs if "ts" in x and self.log.runs[k].get("registered", "") <= _iso(
                epoch(at) + SENSOR_SKEW_S)), None)
        return key, "identity", None if key else f"{why}{x['caller'][:256]} has no open run" + (
            f" registered by {at}" if "ts" in x else "")

    def _finding(self, identity, req, method, type_, data, cites=()):
        """Write a `type_` record of `data` in the caller's findings run (registered with `analyzes`, which only an
        identity signer.yaml `analyzers` lists may do); refused in any other run, and refused unless each of `cites`
        is a record of the analysed run with that hash (a verifier fails a bundle on one that isn't, so a made-up cite
        would turn an intact run's bundle FAILED)."""
        key = self._authorize(identity, req)
        self.quotas.take_event(identity)   # before the reads: a refused call costs them too
        try:
            first = next(iter(self.log.storage.iter_run(*key)))["event"]
            if "analyzes" not in first["data"]:
                raise RPCError("forbidden", f"a {type_} goes in a findings run: register_run with `analyzes` "
                                            "(signer.yaml `analyzers` lists who may)")
            bad = self._bad_cite(key[0], first["data"]["analyzes"], cites)
        except (OSError, StorageUnavailable) as e:
            raise RPCError("unavailable", f"storage read failed: {e}") from None
        if bad:
            raise RPCError("invalid_request", f"cites {bad}: cite records of the analysed run, with their hashes")

        def fn(tx, run):
            return {"run_seq": tx.emit(run, type_, data, request_id=req["request_id"])}
        return self.log.submit(identity, method, req, fn, key)

    def _why_finding(self, identity, req):
        return self._finding(identity, req, "why_finding", "why.finding", req["finding"])

    def _constraint_add(self, identity, req):
        """A live constraint of the caller's run (module docstring): constraint.added, with the commitment of its file
        name under the record's own salt, never the name; tighten-only, so any client of the run may add one. One
        equal to a live constraint of the run (the same kind, and for a file the same name: its commitment opens) is
        that one: its run_seq, nothing written. Past MAX_CONSTRAINTS file constraints (keep_away, only_change; a kind
        that names no file has at most one each and is always added) a new file constraint is a signed capture.gap
        constraint_refused (its run_seq, and `refused` for the hook to warn), never dropped unrecorded, and the run
        fails closed: every later write is held (_constrained), so made-up constraints only make the agent wait."""
        key, c = self._authorize(identity, req), req["constraint"]
        name = self._constraint_name(c)
        self.quotas.take_event(identity)
        data = {"kind": c["kind"]}
        if name:
            data["salt_id"] = secrets.token_hex(16)
            data["object_commitment"] = self._commit(salt_label({"type": "constraint.added", "data": data}), name)

        def fn(tx, run):
            have = run.get("constraints") or []
            same = next((seq for kind, label, commitment, seq in have if kind == c["kind"] and (
                not name or self._opens(commitment, label, name))), None)
            if same is not None:
                return {"run_seq": same}
            if name and sum(kind in constraints.OBJECT_KINDS for kind, *_ in have) >= MAX_CONSTRAINTS:
                tx.set(run, "constraints_full", True)
                return {"run_seq": tx.emit(run, "capture.gap", {"kind": "constraint_refused", "reason": (
                    f"the run has {MAX_CONSTRAINTS} live file constraints, the most it takes: a further {c['kind']} "
                    "constraint was not added, so every write of the run is held for a person's approval")},
                    source="signer"), "refused": True}
            seq = tx.emit(run, "constraint.added", data, request_id=req["request_id"])
            tx.set(run, "constraints", [*have, constraint_state({"type": "constraint.added", "data": data,
                                                                 "run_seq": seq})])
            return {"run_seq": seq}
        return self.log.submit(identity, "constraint_add", req, fn, key)

    @staticmethod
    def _constraint_name(c):
        """The digest a constraint's file name is committed as (constraints.digest), None for a kind that names none."""
        if (c["kind"] in constraints.OBJECT_KINDS) != ("object" in c) or "object" in c and not constraints.norm(
                c["object"]):
            raise RPCError("invalid_request", "keep_away and only_change name the file (`object`); the other kinds "
                                              "name none")
        return constraints.digest(c["object"]) if "object" in c else None

    def _constraint_lift(self, identity, req):
        """A later prompt of the person lifts the live constraint of the caller's run equal to `constraint` (as
        _constraint_add matches one): an ext constraint.lifted record with its kind, its constraint.added's run_seq
        and `cites`, the prompt's record, which comes after that constraint.added and before this record; the run then
        holds no call for it (module docstring). None live that matches, or a cite out of that range: nothing
        written, no run_seq."""
        key, c = self._authorize(identity, req), req["constraint"]
        name = self._constraint_name(c)
        self.quotas.take_event(identity)

        def fn(tx, run):
            have = run.get("constraints") or []
            hit = next((x for x in have if x[0] == c["kind"] and (not name or self._opens(x[2], x[1], name))), None)
            if hit is None or not hit[3] < req["cites"] < run["run_seq"]:
                return {}
            seq = tx.emit(run, "ext", {"name": "constraint.lifted", "kind": c["kind"], "constraint_seq": hit[3],
                                       "cites": req["cites"]}, request_id=req["request_id"])
            tx.set(run, "constraints", [x for x in have if x is not hit])
            return {"run_seq": seq}
        return self.log.submit(identity, "constraint_lift", req, fn, key)

    def _facts(self, key, tool, args, cls, run=None):
        """What run `key`'s live constraints look at in a call (constraints.facts), or None when it has none: its
        distinct file names, at most MAX_NAMES (`many`: more), with `opens`, the names whose commitment under each file
        constraint's salt opens it, by salt label. Off the writer (`run` None: the run's state as it is now), so the
        writer only checks a constraint added since (_constrained)."""
        live = list((run or self.log.runs.get(key) or {}).get("constraints") or ())
        if not live:
            return None
        f = constraints.facts(tool, args, cls)
        names = list(dict.fromkeys(f["names"]))
        f.update(names=names[:MAX_NAMES], many=len(names) > MAX_NAMES, digests=None, opens={})
        for _, label, commitment, _ in live:
            if commitment and not f["many"]:
                f["opens"][label] = self._opened(f, label, commitment)
        return f

    def _opened(self, f, label, commitment):
        """The names of call facts `f` whose commitment under salt `label` is `commitment`: each name digested once,
        the salt derived once."""
        f["digests"] = f["digests"] or [constraints.digest(n) for n in f["names"]]
        salt = _salt(self._salt_key, label)
        return {n for n, d in zip(f["names"], f["digests"]) if hmac.compare_digest(commitment, _commitment(salt, d))}

    def _constrained(self, run, facts):
        """What the agent is told when a call (its _facts) breaks one of `run`'s live constraints, or None: a file it
        writes breaks a file constraint whose commitment its name opens (keep_away) or opens none of (only_change);
        a call writing more than MAX_NAMES files is held whenever the run has a file constraint, and any write once a
        file constraint was refused (constraints_full: past MAX_CONSTRAINTS)."""
        live = run.get("constraints") or ()
        if facts["many"] and any(kind in constraints.OBJECT_KINDS for kind, *_ in live):
            return constraints.held("many", MAX_NAMES)
        opens = facts["opens"]
        for _, label, commitment, _ in live:   # one added after _facts looked
            if commitment and label not in opens:
                opens[label] = self._opened(facts, label, commitment)
        only = [label for kind, label, *_ in live if kind == "only_change"]
        for kind, label, *_ in live:
            name = constraints.breaks(kind, facts, (lambda n: any(n in opens[lb] for lb in only))
                                      if kind == "only_change" else opens.get(label, ()).__contains__)
            if name is not None:
                return constraints.held(kind, name)
        return constraints.held("full", MAX_CONSTRAINTS) if run.get("constraints_full") and facts["write"] else None

    def _review_finding(self, identity, req):
        """A review record: the signed finding, with its rule's fixed title (format-v2.md §3: no text of the run)."""
        v = req["review"]["verdict"]
        return self._finding(identity, req, "review_finding", "review",
                             {**req["review"], "verdict": {**v, "title": rpc_schema.FINDING_TITLES[v["rule"]]}},
                             req["review"]["cites"])

    def _bad_cite(self, tenant, run_id, cites):
        """The first of `cites` that is no record of run `run_id` with that hash, in words, or None."""
        want = {}
        for c in cites:
            want.setdefault(c["run_seq"], set()).add(c["hash"])
        for r in self.log.storage.run_records(tenant, run_id, want) if want else ():   # by run_seq: no scan
            seq = r["event"]["run_seq"]
            if want.pop(seq) != {r["hash"]}:
                return f"run_seq {seq} of run {run_id[:128]}, whose hash differs"
        return f"run_seq {min(want)}, which run {run_id[:128]} does not have" if want else None

    # --- proof-carrying messages (tracekit.pcm, experimental) ---

    def _pcm_agent(self, identity, req):
        """(run key, the run's agent) of a PCM call: only the run's own owner speaks as its agent, never an identity a
        run token was delegated to (a tailer, an observer)."""
        key = self._authorize(identity, req)
        agent = self.log.runs[key]["owner"]
        if owner(identity) != agent:
            raise RPCError("forbidden", f"only the run's own agent, {agent}, makes PCM calls in its run")
        return key, agent

    def _pcm_signed(self, purpose, body):
        """`body` signed for `purpose` by the log key: off the writer, so a KMS call never blocks it."""
        try:
            return pcm.sign(self._log_key, self.vkey, purpose, body)
        except logkey.KeyUnavailable as e:
            raise RPCError("unavailable", f"the log key can't sign: {e}") from None

    def _pcm_write(self, identity, method, req, key, data, out, check=None):
        """`out` with the run_seq of ext record `data` (digests and ids, never args) in run `key`; refused in a
        held or quarantined run (no new authority leaves it while a person looks), or when `check(tx, run)` raises on
        the writer."""
        def fn(tx, run):
            if run.get("quarantined") or run.get("held"):
                raise RPCError("forbidden", self._why_contained(run))
            if check:
                check(tx, run)
            return {**out, "run_seq": tx.emit(run, "ext", data, request_id=req["request_id"])}
        return self.log.submit(identity, method, req, fn, key)

    def _pcm_sign(self, identity, req):
        """A message signed as the calling run's own agent, with the signer's id, ts and nonce, and its pcm.sent."""
        key, agent = self._pcm_agent(identity, req)
        m = req["message"]
        if m["from"] != {"agent": agent, "run": key[1], "tenant": key[0]}:
            raise RPCError("forbidden", f"the signer signs only as the calling run's own agent ({agent}, run {key[1]}, "
                                        f"tenant {key[0]})")
        self.quotas.take_event(identity)
        msg = self._pcm_signed("pcm", {**m, "pcm": 0, "id": secrets.token_hex(16), "ts": _iso(time.time()),
                                       "nonce": secrets.token_hex(16)})
        return self._pcm_write(identity, "pcm_sign", req, key, {
            "name": "pcm.sent", "message": event_hash(msg), "id": msg["id"], "to": m["to"]["agent"],
            "intent": m["intent"]["type"]}, {"message": msg})

    def _pcm_grant(self, identity, req):
        """A root grant of exactly the args of the run's `pcm.grant` call, from its consumed approval: by a person
        approvals.persons names, not self-approved, by neither the run's agent nor the grant's subject, before the call
        completes, once per approval; it expires within MAX_GRANT_S."""
        key, agent = self._pcm_agent(identity, req)
        if self.approvals is None:   # without it any identity of the run's tenant may answer, and none is a person
            raise RPCError("forbidden", "a root grant needs signer.yaml's approvals, which names the people who answer")
        tcid, attempt, args, now = req["tool_call_id"], req.get("attempt", 0), req["args"], time.time()
        if not _iso(now) < args["expires_at"] <= _iso(now + MAX_GRANT_S):
            raise RPCError("forbidden", f"a grant expires within {MAX_GRANT_S // 3600} h from now")
        digest = event_hash({"tool": "pcm.grant", "args": args})
        self.quotas.take_event(identity)

        def approved(run):
            aid = self.log.approval_index.get((*key, tcid, attempt))
            a = self.log.approvals.get(aid)   # consumed by this call (pipeline.ran), not by a retry of it
            if a is None or a["tool"] != "pcm.grant" or a["state"] != "consumed" or ran(a)[:2] != (tcid, attempt):
                raise RPCError("forbidden", "a root grant needs the pcm.grant call approved and consumed")
            if not self._opens(a["commitment"], a["label"], digest):
                raise RPCError("args_mismatch", f"{tcid} was approved with other arguments")
            if a["answered"]["kind"] != "person":   # lean: agent approvers once a caveat bound type exists
                raise RPCError("forbidden", "a root grant needs a person's approval")
            answer = a.get("answer", {"self_approved": True})   # answered before the signer kept it: fail closed
            if answer.get("self_approved") or a["answered"]["by"] == args["subject"]:   # the run's agent: self_approved
                raise RPCError("forbidden", "a root grant needs the approval of a person other than the run's agent "
                                            "and the grant's subject")
            if not answer.get("person"):
                raise RPCError("forbidden", "a root grant needs the approval of a person signer.yaml's "
                                            f"approvals.persons names: {a['answered']['by'][:256]} maps to none")
            if a.get("granted") or ran(a)[2] not in run["decisions"]:   # its grant or its tool.result is written
                raise RPCError("forbidden", "this approval already issued its grant, or its pcm.grant call completed: "
                                            "one grant per approval")
            return aid, a
        rid = (identity.scheme, identity.subject, req["request_id"])
        # read on the writer, so the grant is signed off it; the writer checks it all again (a retry: its cached grant)
        aid, a = self.log.write(lambda tx: (None, None) if rid in self.log.done or self.log.runs[key]["closed"]
                                else approved(self.log.runs[key]))
        grant = aid and self._pcm_signed("pcm-grant", {
            "pcm_grant": 0, "ts": _iso(time.time()), "issuer": {
                "kind": "person", "id": a["answered"]["by"], "run": key[1], "tenant": key[0], "approval_id": aid,
                "person": a["answer"]["person"]},
            "subject": args["subject"], "intent": args["intent"], "caveats": args.get("caveats", []),
            "expires_at": args["expires_at"], "delegable": args["delegable"], "parent": None})

        def check(tx, run):
            now_aid, now_a = approved(run)
            if now_aid != aid:
                raise RPCError("unavailable", "the approval changed while its grant was signed: ask again")
            tx.set(now_a, "granted", True)   # in the write of its pcm.grant record: one grant per approval
        return self._pcm_write(identity, "pcm_grant", req, key, {
            "name": "pcm.grant", "grant": grant and event_hash(grant), "subject": args["subject"],
            "intent": args["intent"], "approval_id": aid}, {"grant": grant}, check)

    def _pcm_delegate(self, identity, req):
        """A child of grant `parent`, which this signer signed for the calling run's agent and which may be passed on:
        the same intent, caveats that narrow the parent's (pcm.narrows) and an expiry after now, no later than its."""
        key, agent = self._pcm_agent(identity, req)
        parent, caveats, now = req["parent"], req.get("caveats", []), _iso(time.time())
        # lean: this signer's own grants only, and no approval, as a child only narrows; accept other pinned signers'
        # and gate delegation with the a2a policy class when the A2A gateway enforces PCM
        if e := pcm.check_grant_sig(parent, {"logs": [self.vkey]}):
            raise RPCError("invalid_request", f"parent: {e}")
        if parent["issuer"]["tenant"] != key[0]:
            raise RPCError("forbidden", f"the grant was issued in tenant {parent['issuer']['tenant']}, not {key[0]}")
        if parent["subject"] != agent:
            raise RPCError("forbidden", f"only the grant's subject, {parent['subject']}, may pass it on")
        if not parent["delegable"]:
            raise RPCError("forbidden", "this grant can't be passed on")
        problems = [f"the parent expired at {parent['expires_at']}"] * (parent["expires_at"] <= now) + [
            f"expires_at {req['expires_at']} is not in the future"] * (req["expires_at"] <= now) + [
            f"expires_at is after the parent's, {parent['expires_at']}"] * (req["expires_at"] > parent["expires_at"]) \
            + pcm.narrows(parent["caveats"], caveats)
        if problems:
            raise RPCError("invalid_request", "; ".join(problems))
        self.quotas.take_event(identity)
        grant = self._pcm_signed("pcm-grant", {
            "pcm_grant": 0, "ts": now, "issuer": {"kind": "agent", "id": agent, "run": key[1], "tenant": key[0]},
            "subject": req["subject"], "intent": parent["intent"], "caveats": caveats, "expires_at": req["expires_at"],
            "delegable": req["delegable"], "parent": event_hash(parent)})
        return self._pcm_write(identity, "pcm_delegate", req, key, {
            "name": "pcm.grant", "grant": event_hash(grant), "subject": req["subject"], "intent": parent["intent"],
            "parent": grant["parent"]}, {"grant": grant})

    def _pcm_evidence(self, identity, req):
        """Records of the calling run with their inclusion proofs under the latest checkpoint, for claim evidence; a
        policy.decision's with its salt, which opens its args commitment, so only the run's own agent may ask.
        `pending`: those the next checkpoint will cover (checkpoint_nudge, then ask again)."""
        key, _ = self._pcm_agent(identity, req)
        self.quotas.take_event(identity)
        want = sorted(set(req["run_seqs"]))

        def read(tx):   # on the writer, which owns the tree's edges (as tlog)
            s, records, pending = self.log.storage, [], []
            try:
                size, note = s.checkpoint_latest() or (0, None)
                found = list(s.run_records(*key, want))
                if len(found) != len(want):
                    have = {r["event"]["run_seq"] for r in found}
                    raise RPCError("invalid_request", f"run {key[1][:128]} has no run_seq "
                                                      f"{', '.join(str(n) for n in want if n not in have)}")
                for r in found:
                    e = r["event"]
                    if e["seq"] >= size:
                        pending.append(e["run_seq"])
                        continue
                    records.append({"run_seq": e["run_seq"], "event": e, "hash": r["hash"], "proof": [
                        base64.b64encode(h).decode("ascii") for h in s.tree.inclusion_proof(e["seq"], size)]} | (
                        {"salt": _salt(self._salt_key, salt_label(e)).hex()} if e["type"] == "policy.decision" else {}))
            except (OSError, StorageUnavailable) as x:
                raise RPCError("unavailable", f"storage read failed: {x}") from None
            return {"checkpoint": note, "records": records, "pending": pending}
        return self.log.write(read)

    def _grant_intent(self, rule_ids):
        """The intent every rule of `rule_ids` (flags aside) opts into with `approval: {grant: <intent>}`, or None:
        a call held by any other rule, or by an id the signer or engine gives itself (TK-HOLD, TK-CONSTRAINT,
        TK-SHELL-PARSE, ...), is never a grant's to release."""
        by, flags = {}, set()
        for sec, r, *_ in self.policy.rules:
            if sec == "flag":
                flags.add(r["id"])
            elif (r.get("approval") or {}).get("grant"):
                by[r["id"]] = r["approval"]["grant"]
        intents = {by.get(i) for i in rule_ids if i not in flags}
        return next(iter(intents)) if len(intents) == 1 and None not in intents else None

    def _approved_twin(self, key, tool, via, rule_ids, digest):
        """(on the writer) Whether a person already approved this very call in run `key` (an approval of the same tool
        and arguments, by the same caller, under this policy, for these rules, not consumed or expired): the agent's
        retry then runs on that approval (_reusable), and no grant counts it again."""
        # lean: scans the signer's live approvals, as _reusable does
        now = _iso(time.time())
        return any(a["run_key"] == key and a["state"] == "approved" and a["tool"] == tool and a.get("via") == via
                   and a["policy_hash"] == self.policy.policy_hash and set(rule_ids) <= set(a["rule_ids"])
                   and a["expires_at"] > now and self._opens(a["commitment"], a["label"], digest)
                   for a in list(self.log.approvals.values()))

    def _grant_release(self, key, run, tool, via, rule_ids, args, digest, gw, now):
        """(on the writer) What run `key`'s intent grants make of call `tool` with `args`, which the policy held (`ask`)
        by `rule_ids`, at ISO time `now` (the release's record's ts, so the verifiers check its expiry at the same
        instant): ({id, fields, used, tier}, what it released, in words) when a grant releases it; (None, exactly why
        not) when the rules opt into an intent the run has grants for and none has room or can read the call; (None,
        None) when no grant applies: the rules don't all opt into one intent, the run has no grants, it is held or
        quarantined, or a person already approved this very call (_approved_twin). `tier`: T2 when an executor or
        gateway decided the call and runs it, else T1, the arguments the harness reported."""
        intent = self._grant_intent(rule_ids)
        if not intent or digest is None or not run.get("grants") or run.get("held") or run.get("quarantined") \
                or self._approved_twin(key, tool, via, rule_ids, digest):
            return None, None
        gid, fields, used, why = grantlib.decide(run["grants"], intent, tool, args, now)
        if gid is None:
            return None, why
        cur = fields["currency"]
        return ({"id": gid, "fields": fields, "used": used, "tier": "T2" if gw else "T1"},
                f"within grant {gid}: {grantlib.show(fields['amount'], cur)} to {fields['payee']}; "
                + grantlib.left({**run["grants"][gid], "used": used}))

    def _granter(self, identity, key):
        """(the person, self_approved) when `identity` may issue a grant for run `key`: as it may answer the run's
        approvals (_answer). With signer.yaml's approvals, an approver of the tenant who is not the run's owner, its
        principal or the same person (unless self_approval: allow); without them (the dev signer), any identity of the
        run's tenant, labelled self_approved when it is the run's own user, which the agent can be. Never an agent
        approver (`call` refuses them), and never in a held, quarantined or ending run."""
        run = self.log.runs.get(key)
        if run is None or run["final"] or not self._may_see(identity, {"run_key": key}):
            raise RPCError("unknown_run", key[1])
        if run["closed"]:
            raise RPCError("run_closed", f"run {key[1]} is ending: a grant is for a run that is still open")
        if run.get("held") or run.get("quarantined"):
            raise RPCError("forbidden", self._why_contained(run))
        sub, own = subject(identity), owner(identity)
        who = person(identity) or self._persons.get(sub)
        owner_person, principal = run.get("people", (None, None))
        if who and who == principal:
            raise RPCError("forbidden", f"{sub[:256]} is the run's principal and may not issue its grants")
        same = self._self_approval({"run_key": key, "requester": run["owner"]}, sub, own, *([who] if who else ())) \
            or bool(who) and who == owner_person
        if self.approvals is not None:
            if same and self.approvals.get("self_approval") != "allow":
                raise RPCError("forbidden", f"{sub[:256]} may not issue a grant for its own run: issue it as an identity "
                                            "signer.yaml's approvals.approvers lists")
            if not same and not self._in(self._approvers, identity):
                raise RPCError("forbidden", f"{sub[:256]} is not an approver: signer.yaml's approvals.approvers lists "
                                            "who may issue grants")
        return who, same

    def _grant_issue(self, identity, req):
        """A grant for run `run_id` (docs/intent-grants.md): a PCM grant of `intent` to the run's agent (its owner),
        within `caveats`, up to `limits` over every call that uses it, until `expires_at` (24 h at most; grantlib's
        problems, and signer.yaml's ceiling), signed into the run as an `intent.grant` record. Issued as _granter
        allows. With `approval_id`: a pending approval of the run, of a call whose rules opt into the intent and whose
        arguments are within the grant; that call is the grant's first use, counted in its totals (its approval then
        runs it, and the agent's retry of it on that approval counts nothing more)."""
        key = (self._tenant_of(identity), req["run_id"])
        who, same = self._granter(identity, key)
        run, now, intent = self.log.runs[key], _iso(time.time()), req["intent"]

        def norm(c):   # caveats as calls are read: a currency in upper case, an EVM address in lower case
            f = {"currency": lambda v: v.upper() if isinstance(v, str) else v, "payee": grantlib.payee}.get(c["field"])
            v = c["value"]
            return dict(c, value=([f(x) for x in v] if isinstance(v, list) else f(v)) if f else v)
        caveats = [norm(c) for c in req.get("caveats", [])]
        aid, first = req.get("approval_id"), None
        held = aid and self._visible(identity, aid)
        # the tools whose calls it covers: those named, and the held call's it is issued from
        tools = list(dict.fromkeys(req.get("tools", []) + ([held["tool"]] if held else [])))
        problems = grantlib.problems(intent, caveats, req["limits"], req["expires_at"], now, self.grant_ceilings, tools)
        if problems:
            raise RPCError("invalid_request", "; ".join(problems))
        grant = {"pcm_grant": 0, "ts": now, "issuer": {
            "kind": "person", "id": subject(identity), "run": key[1], "tenant": key[0],
            **({"approval_id": aid} if aid else {}), **({"person": who} if who else {})},
            "subject": run["owner"], "intent": grantlib.ref(intent), "caveats": caveats,
            "expires_at": req["expires_at"], "delegable": False, "parent": None}
        used = grantlib.zero(req["limits"])
        if aid:   # its first use: the held call it is issued from
            a = held
            if a["run_key"] != key or a["state"] != "requested":
                raise RPCError("invalid_request", f"{aid} is not a pending approval of run {key[1]}")
            if self._grant_intent(a["rule_ids"]) != intent:
                raise RPCError("forbidden", f"{a['tool_call_id'][:128]} is held by {', '.join(a['rule_ids'])}, not "
                                            f"only by rules a {intent} grant releases: approve it on its own")
            copy = self._unseal(aid) or {}   # the real arguments where kept (exec_args), else the shown copy
            args = copy.get("exec_args", copy.get("args"))
            try:
                args = loads_strict(args) if copy.get("args_source") == "raw" and isinstance(args, str) else args
            except StrictJSONError:
                args = None
            fields, why = grantlib.read(intent, args)
            used, out = grantlib.check({"grant": grant, "limits": req["limits"], "used": used}, fields, now) \
                if fields else (None, why)
            if used is None:
                raise RPCError("invalid_request", f"the held call is outside this grant ({out}): approve or reject it "
                                                  "on its own, and grant the calls after it with tracekit grant add")
            first = {"approval_id": aid, "tool_call_id": a["tool_call_id"], "fields": fields}
        self.quotas.take_event(identity)
        grant = self._pcm_signed("intent-grant", grant)   # never a PCM grant: no receiver can check its limits
        gid = grantlib.grant_id(grant)
        data = {"name": "intent.grant", "id": gid, "grant": grant, "tools": tools, "limits": req["limits"], "used": used,
                "self_approved": same, **({"first": first} if first else {}),
                **({"description": req["description"]} if req.get("description") else {})}

        def fn(tx, run):
            if run["closed"] or run["final"]:
                raise RPCError("run_closed", f"run {key[1]} is ending: a grant is for a run that is still open")
            if run.get("held") or run.get("quarantined"):
                raise RPCError("forbidden", self._why_contained(run))
            if aid and self.log.approvals[aid]["state"] != "requested":
                raise RPCError("approval_not_pending", self.log.approvals[aid]["state"])
            return {"grant_id": gid, "grant": grant, "tools": tools, "used": used, "self_approved": same,
                    "run_seq": tx.emit(run, "ext", data, source="signer", request_id=req["request_id"])}
        return self.log.submit(identity, "grant_issue", req, fn, key)

    def _grant_list(self, identity, req):
        """The grants of the open runs `identity` may see (one run with `run_id`), each with its totals and whether it
        may still release a call (live, revoked, expired or used_up)."""
        now, out = _iso(time.time()), []
        for key in list(self.log.live):
            run = self.log.runs.get(key)
            if run is None or not run.get("grants") or req.get("run_id", key[1]) != key[1] \
                    or not self._may_see(identity, {"run_key": key}):
                continue
            out += [{"grant_id": gid, "run_id": key[1], "state": grantlib.state(e, now),
                     **{k: e[k] for k in ("grant", "tools", "limits", "used", "self_approved", "description")
                        if k in e}}
                    for gid, e in list(run["grants"].items())]
        return {"grants": out[:1000]}

    def _grant_revoke(self, identity, req):
        """End grant `grant_id` of an open run `identity` may see: an `intent.revoked` record, after which every call it
        would have released is held again. Revoking only narrows what the agent may do, so the run's own user may too."""
        gid = req["grant_id"]
        key = next((k for k in list(self.log.live) if gid in ((self.log.runs.get(k) or {}).get("grants") or {})), None)
        if key is None or not self._may_see(identity, {"run_key": key}):
            raise RPCError("invalid_request", f"no grant {gid} in an open run you may see")
        self.quotas.take_event(identity)

        def fn(tx, run):
            if run["grants"][gid]["revoked"]:
                raise RPCError("invalid_request", f"grant {gid} is already revoked")
            seq = tx.emit(run, "ext", {"name": "intent.revoked", "id": gid, "by": subject(identity),
                                       **({"reason": req["reason"]} if req.get("reason") else {})},
                          source="signer", request_id=req["request_id"])
            return {"grant_id": gid, "run_id": key[1], "run_seq": seq}
        return self.log.submit(identity, "grant_revoke", req, fn, key)

    def _channel_open(self, identity, req):
        """A box_daemons identity names its own open box run: the rest of this connection is the box's agent channel,
        box:<uid>/<the box id the run's label holds> (transport.Bound), in the box run's tenant."""
        key = self._authorize(identity, req)   # the daemon's token for the run: the run is its own
        run = self.log.runs[key]
        if run["closed"]:
            raise RPCError("run_closed", f"{key[1]}: a box's channel opens only while its box run is open")
        if not run.get("box"):
            raise RPCError("invalid_request", f"{key[1]} is not a box run: register it with `box`")
        box = CallerIdentity("box", f"{identity.subject}/{run['box']['id']}", True,
                             {"tenant": key[0], "run": key[1], "daemon": identity})
        return Bound({"identity": subject(box)}, box)

    def _status(self, identity, req):
        return {"rpc_version": rpc_schema.RPC_VERSION, "signer": {"name": "tracekit-signer", "version": __version__},
                "identity": {"scheme": identity.scheme, "subject": identity.subject[:256], "attested": identity.attested},
                **({"content": {"max_record_bytes": self.content["max_record_bytes"]}} if self.content["retain"] else {})}

    def _read(self, identity, req):
        key, people = self._authorize(identity, req), self._a_person(identity)
        start, limit = req.get("from_seq", 0), req.get("limit", 100)
        events, next_seq = [], None
        try:
            # lean: reads the run from its first record for every page; index by run_seq if runs grow long
            for r in self.log.storage.iter_run(*key):
                e = r["event"]
                if e["run_seq"] < start:
                    continue
                if len(events) == limit:
                    next_seq = e["run_seq"]
                    break
                p = {"run_seq": e["run_seq"], "type": e["type"], "data": e["data"] if people else _unjudged(e)}
                p["event_hash"] = event_hash(p)
                events.append(p)
        except (OSError, StorageUnavailable) as e:
            raise RPCError("unavailable", f"storage read failed: {e}") from None
        return {"events": events, "next_seq": next_seq}

    def _call_state(self, identity, req):
        """What the signer recorded of the latest attempt of a call of the run: its decision and the reason decide gave,
        its approval and whether this attempt consumed it, a refused consume, and its result; {} for a call never
        decided. The LangChain gate reads it to go on with a ToolNode's calls when the node runs again after a resume,
        in any process. Writes nothing."""
        key, tcid = self._authorize(identity, req), req["tool_call_id"]
        replayed = []   # the call, replayed from its record (a crash since the last snapshot)

        def state(tx):
            call = self.log.runs[key].get("calls", {}).get(tcid)
            if call is None:
                return {}
            attempt = call["attempt"]
            out = {"attempt": attempt, "decision": "allow" if call["decision"] == "flag" else call["decision"],
                   "decision_id": call["decision_id"], "rule_ids": call["rule_ids"]}
            if call.get("reason") is None:
                replayed.append(call)
            elif call["reason"]:
                out["reason"] = call["reason"]
            if call.get("tool") and self.policy.untrusted_results(call["tool"]):
                out["send_result"] = True
            if "args_digest" in req:
                out["same_args"] = self._same(call, req["args_digest"])
            aid = self.log.approval_index.get((*key, tcid, attempt))
            a = self.log.approvals.get(aid)
            if a is not None:
                out.update(approval_id=aid, approval="requested" if _waiting(a, time.time()) else a["state"],
                           consumed=a["state"] == "consumed" and ran(a)[:2] == (tcid, attempt))
            if call.get("refused"):
                out["refused"] = call["refused"]
            if call.get("ended"):
                out["result"] = {"run_seq": call["ended"][0], "ok": call["ended"][1]}
            return out
        out = self.log.write(state)
        if replayed and (why := self._recorded_reason(replayed[0])):   # off the writer: it may load a kept policy
            out["reason"] = why
        return out

    def _call_claim(self, identity, req):
        """The one pass of a call's node that goes on with the call after its tool paused the run itself (interrupt()),
        under the approval this attempt consumed: the first claim after `answers` answered interrupts of the node is
        ok, any other is not (another resume of the same thread, in any process). A call this attempt didn't consume,
        or that has a result, has nothing to go on with. Claims are run state in memory, so one whose approval was
        consumed before this process started (it may have gone on under a claim a crash took with it) is refused: a
        person approves the call again. Writes no record."""
        key, tcid, attempt = self._authorize(identity, req), req["tool_call_id"], req["attempt"]
        self.quotas.take_event(identity)

        def fn(tx, run):
            call = run["calls"].get(tcid)
            a = self.log.approvals.get(self.log.approval_index.get((*key, tcid, attempt))) or {}
            if not (call and call["attempt"] == attempt and not call.get("ended") and a.get("state") == "consumed"
                    and ran(a)[:2] == (tcid, attempt)):
                return {"ok": False, "reason": f"{tcid} attempt {attempt} has no consumed approval it goes on under"}
            if a.get("consumed_at", -1) < self._started_at:
                return {"ok": False, "reason": "the signer restarted since this call's approval was used; ask again"}
            claimed = f"{tcid}/{attempt}/{req['answers']}"
            if claimed in run.get("claims", {}):
                return {"ok": False, "reason": f"{tcid} already went on after that pause: its thread was resumed twice "
                                               "at once"}
            if "claims" not in run:
                tx.set(run, "claims", {})
            tx.set(run["claims"], claimed, True)
            return {"ok": True}
        return self.log.submit(identity, "call_claim", req, fn, key)

    def _export_run(self, identity, req):
        """Bytes `offset` on of the .tkb bundle of run `run_id` of the caller's tenant: with `digest`, of that bundle,
        kept since a chunk before (else conflict: the download starts again); else of its bundle now, kept since the
        latest checkpoint or built. The tenant is the identity's own (_export_tenant), so another tenant's run is
        refused as a run that doesn't exist. No build waits for another: one at a time per tenant and EXPORT_BUILDS in
        all, else unavailable; each spends one of the identity's and one of the tenant's (EXPORT_RATES)."""
        key, digest = (self._export_tenant(identity), req["run_id"]), req.get("digest")
        if key not in self.log.runs:
            raise RPCError("unknown_run", req["run_id"])
        self.quotas.take_event(identity)
        # read before the lock (a query on Postgres), and only for a new download: a chunk names its bundle
        latest = None if digest else (self.log.storage.checkpoint_latest() or (0,))[0]
        with self._exports_lock:   # never held while a bundle is built
            kept = self._exports.get(key)
            if digest is not None and (kept is None or kept["sha"] != digest):
                raise RPCError("conflict", f"the signer no longer holds that bundle of run {key[1]} (a newer checkpoint, "
                                           "or unused too long): download it again from its first chunk")
            if kept is not None and (digest is not None or kept["latest"] == latest):
                kept["used"] = time.monotonic()
                self._exports.move_to_end(key)
            elif key[0] in self._building or len(self._building) >= EXPORT_BUILDS:
                raise RPCError("unavailable", "the signer is building " + (
                    "another bundle of your tenant" if key[0] in self._building else
                    "as many bundles as it builds at once") + ": ask again", retry_after_ms=EXPORT_RETRY_MS)
            else:
                for spend in (0, 1):   # check both, then spend both
                    for quotas, bucket, whose in zip(self._export_quotas, (quota_key(identity), key[0]),
                                                     ("your identity's", "your tenant's")):
                        quotas.take(bucket, f"{whose} bundle builds are spent for now (export_run)", spend)
                self._building[key[0]], kept = key[1], None
        if kept is None:
            try:
                data = self._export_bytes(key)
                kept = {"latest": latest, "sha": "sha256:" + hashlib.sha256(data).hexdigest(), "data": data,
                        "used": time.monotonic()}
                with self._exports_lock:
                    self._keep(key, kept)
            finally:
                with self._exports_lock:
                    del self._building[key[0]]
        offset, data = req.get("offset", 0), kept["data"]
        if offset > len(data):
            raise RPCError("invalid_request", f"offset {offset} is past the bundle's {len(data)} bytes")
        return {"digest": kept["sha"], "size": len(data), "offset": offset,
                "data": base64.b64encode(data[offset:offset + EXPORT_CHUNK]).decode("ascii")}

    def _export_tenant(self, identity):
        """The tenant export_run reads: the caller's own, as `tenants` or its token or OIDC issuer names it, never the
        default one. An identity its keys together also grant a call that writes (beyond EXPORT_READS: the startup
        check sees each `authorize` entry alone) may be one an agent writes through: refused."""
        writes = self._granted(identity) - EXPORT_READS - {"export_run"}
        if writes:
            raise RPCError("forbidden", f"{subject(identity)[:256]} is also granted calls that write "
                                        f"({', '.join(sorted(writes))[:512]}): runs are downloaded by an identity that "
                                        "only reads")
        tenant = self._own_tenant(identity)
        if tenant is None:
            raise RPCError("forbidden", f"{subject(identity)[:256]} has no tenant of its own: export_run needs one, from "
                                        "`tenants` or a token issued with --tenant")
        return tenant

    def _keep(self, key, entry):
        """Keep bundle `entry` of run `key` for its later chunks (under _exports_lock), within EXPORT_TENANT_BYTES for
        its tenant and EXPORT_KEPT_BYTES in all: bundles unused for EXPORT_IDLE_S go first, then the tenant's own,
        least recently used first. Another tenant's bundle in use is never dropped: when those leave no room,
        unavailable, with nothing dropped."""
        size = len(entry["data"])
        if size > EXPORT_TENANT_BYTES:
            raise RPCError("quota_exceeded", f"the bundle of run {key[1]} is {size >> 20} MiB, over the "
                                             f"{EXPORT_TENANT_BYTES >> 20} MiB a tenant's downloads may hold: ask the "
                                             "signer's operator for it")
        idle = [k for k, e in self._exports.items() if entry["used"] - e["used"] > EXPORT_IDLE_S]
        if sum(len(e["data"]) for k, e in self._exports.items() if k[0] != key[0] and k not in idle) + size > \
                EXPORT_KEPT_BYTES:
            raise RPCError("unavailable", "the signer holds as many bundles as it keeps, for other tenants' downloads: "
                                          "ask again", retry_after_ms=EXPORT_RETRY_MS)
        for k in [*idle, key]:
            self._exports.pop(k, None)

        def held(tenant=None):
            return sum(len(e["data"]) for k, e in self._exports.items() if tenant in (None, k[0]))
        mine = [k for k in self._exports if k[0] == key[0]]
        while held(key[0]) + size > EXPORT_TENANT_BYTES or held() + size > EXPORT_KEPT_BYTES:
            del self._exports[mine.pop(0)]
        self._exports[key] = entry

    def _export_bytes(self, key):
        """The .tkb bytes of run `key`, as `tracekit export --v2 --run` writes them from this signer's store: read to
        the note bundle_v2.covering picks, by a reader opened after it, with the compiled policies its records cite.
        While no note covers the run's last record: a nudge, and unavailable with a retry hint."""
        cfg = {"data_dir": self.data_dir, "storage": self.storage_config}
        try:
            r = reader(cfg)
            try:
                run = r.runs.get(key)
                note = run and bundle_v2.covering(r, run["seqs"][-1])
            finally:
                r.close()
            if not note:
                self._nudged.set()
                raise RPCError("unavailable", f"no checkpoint covers run {key[1]} yet; the signer is writing one: ask "
                                              "again", retry_after_ms=int(CHECKPOINT_MIN_S * 1000))
            # lean: each reader indexes the whole store, O(records), as the operator's export does; keep one open and
            # update() it once exports are frequent on a large store
            r = reader(cfg)   # opened after the note: holds its records
            try:
                files, _ = bundle_v2.bundle(r, *key, note[1], policy_dir=os.path.join(self.data_dir, "policies"))
            finally:
                r.close()
        except ValueError as e:   # over the format's limits
            raise RPCError("quota_exceeded", str(e)) from None
        except (OSError, StorageUnavailable, StorageCorrupt) as e:
            raise RPCError("unavailable", f"storage read failed: {e}") from None
        # lean: refused whole; per-tenant record keys or a blinded tenant list in certificates is a format change
        named = {t for line in files["keys/records.jsonl"].splitlines()
                 for k in json.loads(line)["event"]["data"].get("keys", ()) if "cert" in k
                 for t in k["cert"]["certificate"]["cert"]["tenants"]}
        if named - {key[0]}:
            raise RPCError("forbidden", "a bundle of this signer holds its record-key certificates, which name tenants "
                                        "other than yours: ask the signer's operator to export the run")
        return bundle_v2.zipped(files)

    def _checkpoint_nudge(self, identity, req):
        self._nudged.set()
        return {"scheduled": True}

    def _decision_import(self, identity, req):
        """Record another system's decision about a tool call of a run of the caller's tenant as `policy.external`
        (source import, tier T3): its own record only as a salted commitment, its signature verified when
        `decision_keys` pins the system's key. reconcile compares it with the signer's decision, which stays
        authoritative."""
        key = (self._tenant_of(identity), req["run_id"])
        raw, sig = req["record"].encode("utf-8"), req.get("signature")
        signature = "unverified"
        if req["system"] in self._decision_keys:
            if sig is None:
                raise RPCError("invalid_request", f"{req['system'][:64]} has a pinned key: its records must be signed")
            try:
                ok = crypto.verify_v2("ed25519", self._decision_keys[req["system"]], raw, base64.b64decode(sig, validate=True))
            except ValueError:
                ok = False
            if not ok:
                raise RPCError("invalid_request", f"the signature does not verify under the pinned key of {req['system']}")
            signature = "verified"
        sid = secrets.token_hex(16)
        data = {"system": req["system"], "decision": req["decision"], "tool_use_id": req["tool_call_id"],
                "tool": req["tool"], "rule_ids": req.get("rule_ids", []), "signature": signature, "salt_id": sid,
                "record": {"hash": self._commit(f"policy.external:{sid}", "sha256:" + hashlib.sha256(raw).hexdigest()),
                           "size": len(raw)},
                "identity": {"scheme": identity.scheme, "subject": identity.subject[:256], "attested": identity.attested}}
        if "reason" in req:
            data["reason"] = privacy.redact_text(req["reason"])[0]
        self.quotas.take_event(identity)

        def fn(tx, run):
            return {"run_seq": tx.emit(run, "policy.external", data, source="import", tier="T3",
                                       request_id=req["request_id"]), "signature": signature}
        return self.log.submit(identity, DECISION_IMPORT, req, fn, key, late=True)

    def _passkey_register(self, identity, req):
        """Register the passkey of the person a bridge acts for; trust on first use: a person keeps the first one."""
        who = person(self._on_behalf(identity, req))
        try:
            spki = webauthn.unb64url(req["public_key"])
            webauthn.public_key(spki)
        except ValueError as e:
            raise RPCError("invalid_request", str(e)) from None
        with self._passkeys_lock:
            # lean: the first registration wins, on the bridge's word for the person (the viewer registers only within
            # minutes of a sign-in), and only an operator removes it (passkeys.json); enrol through an out-of-band
            # proof (an issuer-signed enrolment token) when a bridge must not be trusted with first enrolment, and
            # further passkeys with an assertion of the registered one when people need more than one
            if who in self._passkeys:
                raise RPCError("forbidden", f"{who[:256]} has a passkey already")
            self._save_passkeys(dict(self._passkeys, **{who: {"id": req["credential_id"],
                                                              "key": base64.b64encode(spki).decode(), "count": 0}}))
        return {"credential_id": req["credential_id"]}

    # --- the content vault (see the module docstring) ---

    def _aad(self, key, seq, commitment):
        return canonical({"log_id": self.log.log_id, "run_id": key[1], "seq": seq, "commitment": commitment})

    def _data_key(self, key, create=False):
        """Run `key`'s data key (an AESGCM), made and stored wrapped with `create`; None when it has none, ERASED once
        its content was erased. On the writer, so no two make one."""
        wrapped = self.log.storage.content_key(self.log.log_id, *key)
        if wrapped == b"":
            return ERASED
        aad = canonical({"log_id": self.log.log_id, "tenant": key[0], "run_id": key[1]})
        if wrapped is None:
            if not create:
                return None
            dk, nonce = os.urandom(32), os.urandom(12)
            self.log.storage.content_key_put(self.log.log_id, *key, nonce + self._content_key.encrypt(nonce, dk, aad))
            return AESGCM(dk)
        try:
            return AESGCM(self._content_key.decrypt(wrapped[:12], wrapped[12:], aad))
        except InvalidTag:
            raise RPCError("unavailable", f"the content key of run {key[1]} does not open under keys/content.key: "
                                          "restore that key from a backup") from None

    def _retain(self, key, seq, commitment, value):
        """Keep `value`, the redacted content run `key`'s record `seq` commits to (`commitment`), when the vault is
        on. The record is written by now: a failure here leaves that content not retained, never the call failed."""
        if not self.content["retain"] or commitment is None:
            return
        c = canonical(value)

        def put(tx):
            dk = self._data_key(key, create=True)
            if dk is ERASED:   # nothing more is kept for an erased run
                return
            nonce = os.urandom(12)
            blob = b"" if len(c) > self.content["max_record_bytes"] else \
                nonce + dk.encrypt(nonce, c, self._aad(key, seq, commitment))
            self.log.storage.content_put(self.log.log_id, *key, seq, blob)
        try:
            # lean: on the writer, one more item per kept record, which orders it against erasure; a vault thread of
            # its own if keeping content ever slows the writer
            self.log.write(put)
        except (RPCError, StorageUnavailable, OSError):
            self.metrics.loop_errors.inc("content vault")
            logging.getLogger(__name__).exception("tracekit signer: the content of run_seq %s of run %s was not "
                                                  "retained: check the store (on Postgres, after `tracekit signer "
                                                  "migrate`, grant the signer's role tracekit.storage.postgres.GRANTS "
                                                  "again)", seq, key[1])

    def _vault_run(self, identity, run_id):
        """The key of run `run_id` of the caller's tenant, once the vault exists."""
        if self._content_key is None:
            raise RPCError("invalid_request", "this signer keeps no content: set content: {retain: true} in signer.yaml "
                                              f"({wiki_url('docs/privacy.md')})")
        key = (self._tenant_of(identity), run_id)
        if key not in self.log.runs:
            raise RPCError("unknown_run", run_id)
        return key

    def _content_get(self, identity, req):
        key = self._vault_run(identity, req["run_id"])
        self.quotas.take_event(identity)
        wanted = set(req["seqs"])
        try:
            records = {r["event"]["run_seq"]: r["event"] for r in self.log.storage.run_records(*key, wanted)}
        except (OSError, StorageUnavailable) as e:
            raise RPCError("unavailable", f"storage read failed: {e}") from None
        purpose = privacy.redact_text(req["purpose"])[0][:512]

        def too_large():
            return RPCError("quota_exceeded", "the content of these records is too large for one answer: ask for "
                                              "fewer seqs at a time")

        def fn(tx, _):
            dk, items, size = self._data_key(key), [], 0
            erased_through = None if dk in (None, ERASED) else self.log.storage.content_erased_through(
                self.log.log_id, *key)
            for seq in req["seqs"]:
                e = records.get(seq)
                blob = None if dk in (None, ERASED) or e is None else \
                    self.log.storage.content_get(self.log.log_id, *key, seq)
                if dk is ERASED or not blob:
                    pruned = (blob is None and e is not None and _committed(e) is not None
                              and erased_through is not None and seq <= erased_through)
                    items.append({"seq": seq, "state": "erased" if dk is ERASED or pruned else
                                  "too_large" if blob == b"" else "not_retained"})
                    continue
                size += len(blob)
                if size > MAX_LINE - 4096:
                    raise too_large()
                commitment, label = _committed(e), salt_label(e)
                try:
                    value = loads_strict(dk.decrypt(blob[:12], blob[12:], self._aad(key, seq, commitment)))
                except InvalidTag:
                    raise RPCError("unavailable", f"the retained content of run_seq {seq} does not open against its "
                                                  "record: the vault was altered") from None
                digest = event_hash({"tool": e["data"]["tool"], "args": value}) if e["type"] == "policy.decision" \
                    else "sha256:" + hashlib.sha256(canonical(value)).hexdigest()
                # the salt also opens a model exchange's args_commitments, over the arguments before redaction
                guessable = e["type"] == "model.exchange" and MARK.search(canonical(value).decode()) and any(
                    "args_commitment" in u for u in e["data"].get("tool_uses", ()))
                src = e["data"].get("source") if e["type"] == "input.observed" else None
                kind = {"type": e["type"]} | ({"source": src} if isinstance(src, str) else {})
                items.append({"seq": seq, "content": value} | kind | (
                    {"salt": _salt(self._salt_key, label).hex()} if self._opens(commitment, label, digest)
                    and not guessable else {"redacted": True}))   # no salt: it would test guesses of what redaction removed
            out = {"items": items}
            if len(json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode()) > MAX_LINE - 4096:
                raise too_large()
            tx.emit(self.log.signer_run(tx, key[0]), "content.accessed", {
                "principal": subject(identity)[:256], "run_id": key[1], "seqs": req["seqs"], "purpose": purpose},
                source="signer")
            return out
        return self.log.submit(identity, "content_get", req, fn)

    def _content_erase(self, identity, req):
        key = self._vault_run(identity, req["run_id"])
        self.quotas.take_event(identity)
        reason = privacy.redact_text(req.get("reason") or "erased on request")[0][:1024]
        return self._erase(key, reason, subject(identity)[:256],
                           lambda fn: self.log.submit(identity, "content_erase", req, fn))

    def _vault_replays(self, runs):
        """{(tenant, run_id): [(tenant, replay or findings run id)]}: of `runs` (content_runs), those whose
        run.registered names a run in `replay_of` (tracekit why) or `analyzes` (a findings run, whose reviewer model
        call keeps what it sent of that run), by that run. Each run's first record is read at most once and cached."""
        # lean: caches each run's replay_of/analyzes link in memory once read (and populates new runs in
        # _register_run), so steady-state sweeps do no log reads; the first whole-run expiry or content_erase after a
        # signer start still reads the first record of every uncached vault run, inside the writer item during
        # expire_content. Persist an index by replay_of/analyzes when restarted vaults hold tens of thousands of runs.
        out = {}
        for log_id, tenant, run_id, _ in runs:
            if log_id != self.log.log_id:
                continue
            key = (tenant, run_id)
            if key not in self._vault_links:
                first = next(iter(self.log.storage.iter_run(tenant, run_id)), None)
                of = first and (first["event"]["data"].get("replay_of") or first["event"]["data"].get("analyzes"))
                self._vault_links[key] = (tenant, of) if of else None
            parent = self._vault_links[key]
            if parent:
                out.setdefault(parent, []).append(key)
        return out

    def _erase_keys(self, tx, key, replays, reason, by):
        out = None
        for k in (key, *replays):
            try:
                self.log.storage.content_erase(self.log.log_id, *k)
            except (OSError, StorageUnavailable) as e:
                raise RPCError("unavailable", f"the content of run {k[1]} was not erased: {e}") from None
            self._vault_links.pop(k, None)
            why = reason if k == key else f"{reason} (a replay or findings run of run {key[1]})"[:1024]
            seq = tx.emit(self.log.signer_run(tx, k[0]), "content.erased", {"run_id": k[1], "reason": why, "by": by},
                          source="signer")
            out = out or {"run_seq": seq}
        return out

    def _erase(self, key, reason, by, submit=None, replays=None):
        """Delete run `key`'s data key (replaced by its tombstone) and blobs, and those of its replay and findings runs
        (`replays`, default: every one in the vault), each then a content.erased, in one writer item: a record is signed
        only once the key is gone. A storage failure writes no record and raises unavailable; a retry erases again (blobs a
        failure left behind stay inert: no key opens them)."""
        try:
            if replays is None:
                replays = self._vault_replays(self.log.write(lambda tx: self.log.storage.content_runs())).get(key, [])
        except (OSError, StorageUnavailable) as e:
            raise RPCError("unavailable", f"the content of run {key[1]} was not erased: {e}") from None

        def fn(tx, _=None):
            return self._erase_keys(tx, key, replays, reason, by)
        return (submit or self.log.write)(fn)

    def expire_content(self, now=None, limit=CONTENT_SWEEP_LIMIT):
        """Expire vault content written more than retention_days before `now`, deleting at most `limit` records or
        erased runs per pass (None: unlimited). A long run keeps its recent records and loses only those older than
        retention; once nothing newer than retention remains, the run is erased whole along with its replay and
        findings runs. While a long run is only pruned in part, a replay or findings run keeps its copy for
        retention_days from when the copy was made, and loses it sooner only when the source run is erased whole. The
        dev signer (isolation same-user), where lessons live, keeps a run of a person's answers to lessons alone
        (_answers). Returns True when more expired content remains for a later sweep."""
        days = self.content["retention_days"]
        cutoff = (time.time() if now is None else now) - days * 86400
        due = [r for r in self.log.write(lambda tx: self.log.storage.content_runs(before=cutoff))
               if r[0] == self.log.log_id]
        if not due:
            return False
        replays, done, dev = None, set(), self.isolation == "same-user"
        budget, more = limit, False
        for _, tenant, run_id, _ in due:
            key = (tenant, run_id)
            if key in done or (dev and self._answers(key)):
                continue
            if budget is not None and budget <= 0:
                more = True
                break

            def fn(tx):
                nonlocal replays
                try:
                    action, detail, run_more = self.log.storage.content_expire_run(
                        self.log.log_id, *key, cutoff, limit=budget)
                except (OSError, StorageUnavailable) as e:
                    raise RPCError("unavailable", f"the content of run {key[1]} was not erased: {e}") from None
                if action == "kept":
                    return ("kept", 0, False, ())
                if action == "pruned":
                    span = f"seq {detail[0]}" if len(detail) == 1 else f"seqs {detail[0]}..{detail[-1]}"
                    why = f"retention: kept {days} days ({len(detail)} record(s), {span})"[:1024]
                    tx.emit(self.log.signer_run(tx, key[0]), "content.erased",
                            {"run_id": key[1], "reason": why, "by": "signer"}, source="signer")
                    return ("pruned", len(detail), run_more, ())
                try:
                    if replays is None:
                        replays = self._vault_replays(self.log.storage.content_runs())
                except (OSError, StorageUnavailable) as e:
                    raise RPCError("unavailable", f"the content of run {key[1]} was not erased: {e}") from None
                todo = [k for k in replays.get(key, []) if k not in done]
                self._erase_keys(tx, key, todo, f"retention: kept {days} days", "signer")
                return ("erase_all", max(1, detail) + len(todo), False, (key, *todo))

            _, cost, run_more, erased = self.log.write(fn)
            if erased:
                done.update(erased)
            if budget is not None:
                budget -= max(1, cost)
            if run_more:
                more = True
        return more

    def _answers(self, key):
        """Whether run `key` holds nothing but a person's answers to lessons (input.observed, source LESSON_ANSWERS:
        _observe keeps them to an action, an id and a sha256), at most ANSWERS_KEPT, besides its start and end
        (ANSWER_RUN). Read up to the first record that isn't one (an agent's run costs a record or two), and a closed
        run's verdict is kept, so it is read once."""
        if key in self._answer_runs:
            return self._answer_runs[key]

        def fn(tx):
            n, final = 0, (self.log.runs.get(key) or {}).get("final")
            for r in self.log.storage.iter_run(*key):
                e = r["event"]
                if e["type"] == "input.observed" and e["data"].get("source") == LESSON_ANSWERS and n < ANSWERS_KEPT:
                    n += 1
                elif e["type"] not in ANSWER_RUN:
                    return final, False
            return final, n > 0
        final, out = self.log.write(fn)
        if final:
            self._answer_runs[key] = out
        return out

    # --- OTLP import (tracekit.signer.otel) ---

    def otlp(self, identity, body, content_type, content_encoding):
        """(status, headers, body) of an OTLP/HTTP `POST /v1/traces` from `identity`, which the transport established;
        RPCError forbidden unless `authorize` grants it otlp_import."""
        try:
            self._grant(identity, OTLP_IMPORT)
            self._check_suspended(identity)
        except RPCError as e:
            self._refused(identity, e)
            raise
        return otlp.handle_traces(types.SimpleNamespace(export=lambda spans: self._import(identity, spans)), body,
                                  content_type, content_encoding)

    def _content(self, value, label, dotenv):
        value, manifest = _redact(value, dotenv)
        c = canonical(value)
        return {"hash": self._commit(label, "sha256:" + hashlib.sha256(c).hexdigest()), "size": len(c),
                "redacted": manifest["count"] > 0}, manifest

    def _import(self, identity, spans):
        """Write decoded spans as the records of their imported runs, all in one writer item (nothing on a refusal):
        a dict of counts for otlp.handle_traces. A trace's root span closes its run: its spans are all ended. A trace
        is one run: where a call sits in the application's agent tree is recorded (tracekit.otel_agents) and read when
        the run is, never decided here from the spans that happen to have arrived."""
        res = {"accepted": 0, "duplicate": 0, "skipped": 0, "rejected": 0, "errors": [], "retryable": False}
        if len(spans) > self.otlp_max_spans:
            return dict(res, rejected=len(spans), errors=[f"more than {self.otlp_max_spans} spans in one request"])
        traces, agents, unrecorded = {}, {}, {}   # trace id -> [(span, [(type, data, ext, span id)])]; -> agent name; -> {span id: span}
        ended = {sp["trace_id"] for sp in spans if sp["parent_span_id"] is None}
        for sp in sorted(spans, key=lambda x: (x["start_ns"], x["end_ns"])):
            kind = otlp.classify(sp)
            if kind not in ("tool", "llm", "agent"):
                res["skipped"] += 1
                unrecorded.setdefault(sp["trace_id"], {}).setdefault(sp["span_id"], sp)
                continue
            try:
                recs = [(typ, data, ext, sp["span_id"]) for typ, data, ext in signer_otel.tree_records(kind, sp, self._content)]
            except Exception as e:   # values no record can hold (nesting past the recursion limit, say)
                res["rejected"] += 1
                res["errors"].append(f"span {sp['span_id']}: {type(e).__name__}")
                continue
            traces.setdefault(sp["trace_id"], []).append((sp, recs))
            agents.setdefault(sp["trace_id"], str(sp["attrs"].get("gen_ai.agent.name") or
                                                  sp["resource"].get("service.name") or "otel")[:128] or "otel")
        own = owner(identity)
        tenant = self._tenant_of(identity)
        try:
            self._certified(tenant)
        except RPCError as e:
            return dict(res, rejected=len(spans) - res["skipped"], errors=res["errors"] + [e.message])

        def fn(tx, _):
            out = dict(res, errors=list(res["errors"]))
            for tid in {**traces, **dict.fromkeys(unrecorded)}:   # spans that are no call may be a link in a run
                per_span = traces.get(tid, [])
                key = (tenant, signer_otel.run_id(tid))
                run = self.log.runs.get(key)
                if not per_span and (run is None or run["source"] != "import" or run["final"] or run["owner"] != own):
                    continue
                if run is None:
                    n = self.log.open_runs.get(own, 0)
                    self.quotas.check_count("open_runs", n)
                    run = tx.new_run(*key)
                    for k, v in (("owner", own), ("source", "import"), ("rec", None), ("spans", {}), ("refs", {})):
                        tx.set(run, k, v)
                    tx.set(self.log.open_runs, own, n + 1)
                    tx.emit(run, "run.registered", {
                        "agent": {"name": agents[tid]}, "signer_isolation": "unknown", "fidelity": "none",
                        "identity": {"scheme": identity.scheme, "subject": identity.subject[:256],
                                     "attested": identity.attested}}, tier=signer_otel.TIER)
                elif run["source"] != "import" or run["final"] or run["owner"] != own:
                    out["rejected"] += len(per_span)
                    out["errors"].append(f"trace {tid}: " + ("its run is final" if run["final"] else
                                                             "a run of that id was registered over RPC"
                                                             if run["source"] != "import" else
                                                             "its run was imported by another identity"))
                    continue
                tx.set(run, "active", time.monotonic())
                linked = signer_otel.links([sp["parent_span_id"] for sp, _ in per_span if sp["parent_span_id"]],
                                           unrecorded.get(tid, {}), run["refs"])
                items = [(sp, recs, True) for sp, recs in per_span] + [
                    (sp, [(typ, data, ext, sp["span_id"]) for typ, data, ext in signer_otel.tree_records(None, sp, None)],
                     False) for sp in linked.values()]
                for sp, recs, counted in sorted(items, key=lambda x: (x[0]["start_ns"], x[0]["end_ns"])):
                    sid = sp["span_id"]
                    prints = [otel_agents.fingerprint({"type": typ, "data": data, "ext": ext, "span_id": sid})
                              for typ, data, ext, _ in recs]
                    had, now = run["spans"].get(f"{sid}:@"), next((x for x in prints if x), None)
                    if had and now and had != now:   # a span id again as another kind, name or parent: no copy
                        if counted:
                            out["rejected"] += 1
                        out["errors"].append(f"span {sid}: " + otel_agents.conflict(had, now))
                        continue
                    new = [r for r in recs if f"{r[3]}:{r[0]}" not in run["spans"]]
                    if counted:
                        out["accepted" if new else "duplicate"] += 1
                    if now and not had:   # no first claim, or a string form of one that is no fingerprint
                        tx.set(run["spans"], f"{sid}:@", now)
                    for typ, data, ext, sid in new:
                        tx.emit(run, typ, data, tier=signer_otel.TIER, span_id=sid, **({"ext": ext} if ext else {}))
                        tx.set(run["spans"], f"{sid}:{typ}", True)
                        if parent := otel_agents.parent_of({"type": typ, "data": data, "ext": ext, "span_id": sid}):
                            tx.set(run["refs"], parent, True)
            for tid in ended:   # one open run per trace would spend the importer's open_runs (agentgateway: per call)
                run = self.log.runs.get((tenant, signer_otel.run_id(tid)))
                if run and run["source"] == "import" and run["owner"] == own and not run["closed"]:
                    tx.closing(run, "close_run")
            return out
        try:
            # lean: one event-rate token per request (at most max_spans spans); a token per span if imports need a
            # finer rate limit than events_per_s * max_spans
            self.quotas.take_event(identity)
            return self.log.submit(identity, OTLP_IMPORT, {}, fn)
        except RPCError as e:   # a quota or the storage: the exporter keeps the batch and retries
            self._refused(identity, e)
            return dict(res, retryable=True, errors=[e.message])


# the SignerAPI methods, answered for the in-process identity
for _m in REQUESTS:
    setattr(SignerService, _m, lambda self, req, _m=_m: self.call(self.identity, _m, req))


# --- tracekit signer serve | fsck ---

def load_config(path):
    with open(path, encoding="utf-8") as f:
        cfg = yamlmini.load_any(f.read()) or {}
    unknown = set(cfg) - CONFIG_KEYS
    if unknown or "data_dir" not in cfg:
        raise ValueError(f"{path}: needs data_dir; unknown keys {sorted(unknown)}")
    if "socket_mode" in cfg and not re.fullmatch(r"0?[0-7]{3}", str(cfg["socket_mode"])):
        raise ValueError(f'{path}: socket_mode is an octal mode such as "0666"')
    base = os.path.dirname(os.path.abspath(path))
    for k in ("data_dir", "socket", "tcp_endpoint", "policy"):
        if cfg.get(k):
            cfg[k] = os.path.join(base, cfg[k])
    h = cfg.get("http")
    if h is not None:
        from tracekit.transport import http
        http.resolve(h, base)
        http.configure(h)   # validates the section now; serve() builds it again
    oidc = (cfg.get("view") or {}).get("oidc") if isinstance(cfg.get("view"), dict) else None
    if isinstance(oidc, dict) and isinstance(oidc.get("client_secret_file"), str):
        oidc["client_secret_file"] = os.path.join(base, oidc["client_secret_file"])
    if isinstance(cfg.get("view"), dict) and "logs" in cfg["view"]:
        logs = cfg["view"]["logs"]
        if not (isinstance(logs, list) and logs and all(isinstance(x, str) and x for x in logs)):
            raise ValueError(f"{path}: view.logs is a list of DSN files, one per log")
        cfg["view"]["logs"] = [os.path.join(base, x) for x in logs]
    if "storage" in cfg:
        pg = cfg["storage"].get("postgres") if isinstance(cfg["storage"], dict) and set(cfg["storage"]) == {"postgres"} else None
        if not (isinstance(pg, dict) and set(pg) <= {"dsn_file"} and isinstance(pg.get("dsn_file", ""), str)):
            raise ValueError(f"{path}: storage is {{postgres: {{dsn_file}}}} (the DSN in a file, never inline)")
        if pg.get("dsn_file"):
            pg["dsn_file"] = os.path.join(base, pg["dsn_file"])
    if "log_key" in cfg:
        # lean: AWS KMS only; GCP Cloud KMS (EC_SIGN_ED25519, software-protected) through its REST API once a
        # deployment asks for it
        lk = cfg["log_key"]
        ok = isinstance(lk, dict) and lk and set(lk) <= {"aws_kms", "slh_dsa"}
        kms, slh = (lk.get("aws_kms"), lk.get("slh_dsa")) if ok else (None, None)
        if not (ok and (kms is None or isinstance(kms, dict) and set(kms) == {"key_id", "region"}
                        and all(isinstance(v, str) and v for v in kms.values()))
                and (slh is None or isinstance(slh, dict) and set(slh) == {"file"} and isinstance(slh["file"], str)
                     and slh["file"])):
            raise ValueError(f"{path}: log_key is {{aws_kms: {{key_id, region}}}} and/or {{slh_dsa: {{file}}}} "
                             "(default: keys/log.key, no hybrid line)")
        if slh:
            slh["file"] = os.path.join(base, slh["file"])
    if "route" in cfg and not (isinstance(cfg["route"], str) and re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?",
                                                                              cfg["route"])):
        raise ValueError(f"{path}: route is a DNS label (the replica's host name)")
    if "record_key" in cfg:
        from tracekit import issuer
        issuer.check_signer_section(cfg["record_key"], path)
    if "webhook" in cfg:
        cfg["webhook"] = webhook.load(cfg["webhook"], base, path)
    if "notices" in cfg:
        cfg["notices"] = notice.load(cfg["notices"], base, path)
    approvals = cfg.get("approvals") if isinstance(cfg.get("approvals"), dict) else {}
    if any(len(str(k)) > 256 for k in cfg.get("gateways") or ()):   # each record names its gateway in full (`via`)
        raise ValueError(f"{path}: gateways: an identity is at most 256 characters")
    for table in (cfg.get("tenants"), cfg.get("authorize"), approvals.get("approvers"), approvals.get("break_glass"),
                  cfg.get("gateways")):
        for k in table or ():
            if "*" in str(k) and not (str(k).endswith(PREFIX_ENDS) and str(k).count("*") == 1):
                raise ValueError(f"{path}: {k!r}: a prefix key must end in :* or /*")
    names, keys = set(), {}
    if isinstance(cfg.get("witnesses"), list) and "public" in cfg["witnesses"]:
        try:
            cfg["witnesses"] = [public_witness.entry() if w == "public" else w for w in cfg["witnesses"]]
        except ValueError as e:
            raise ValueError(f"{path}: witnesses: public: {e}") from None
        if not public_witness.ORIGIN.fullmatch(str(cfg.get("origin", "tracekit.local/log"))):
            raise ValueError(f"{path}: origin: the public witness takes origins shaped {public_witness.ORIGIN_FORMAT}")
    for w in cfg.get("witnesses") or ():
        if not (isinstance(w, dict) and set(w) == {"url", "vkey", "class"} and w["class"] in CLASSES):
            raise ValueError(f"{path}: each witness is {{url, vkey, class}}, class one of {', '.join(CLASSES)}")
        name = TlogWitness(w["url"], w["vkey"]).name   # a cosignature vkey
        if name in names:
            raise ValueError(f"{path}: two witnesses named {name}")
        names.add(name)
        other = keys.setdefault(checkpoint.parse_vkey(w["vkey"])[3], name)   # verifiers count each witness key once
        if other != name:
            raise ValueError(f"{path}: witnesses {other} and {name} have one key: a key is one witness, so list it "
                             "once, under the name it cosigns with")
    if "anchors" in cfg:
        r = cfg["anchors"].get("rekor") if isinstance(cfg["anchors"], dict) and set(cfg["anchors"]) == {"rekor"} else None
        if not (isinstance(r, dict) and {"signing_config", "trusted_root"} <= set(r) <= {"signing_config", "trusted_root",
                                                                                      "every_s"}
                and all(isinstance(r[k], str) and r[k] for k in ("signing_config", "trusted_root"))
                and isinstance(r.get("every_s", rekor2.MIN_EVERY_S), (int, float))
                and r.get("every_s", rekor2.MIN_EVERY_S) >= rekor2.MIN_EVERY_S):
            raise ValueError(f"{path}: anchors is {{rekor: {{signing_config, trusted_root, every_s}}}}, every_s at least "
                             f"{rekor2.MIN_EVERY_S:g}")
        r.update({k: os.path.join(base, r[k]) for k in ("signing_config", "trusted_root")})
    return cfg


def signer_config(path=None, data_dir=None):
    """The config at `path`, a bare signer data dir `data_dir` (as `tracekit view --data-dir` reads one: no socket,
    witnesses or other settings), or the same-user dev signer's (data_dir and socket)."""
    if path:
        return load_config(path)
    if data_dir:
        return {"data_dir": data_dir_at(data_dir)}
    from tracekit.sdk.autospawn import SOCK, signer_dir
    d = dev_data_dir(create=False)
    return {"data_dir": d, "socket": os.path.join(signer_dir(), SOCK), "witnesses": dev_witnesses(d)}


def dev_witnesses(data_dir=None):
    """The configured public witness for the dev signer, unless this data dir opted out."""
    from tracekit import public_witness
    data_dir = data_dir or dev_data_dir(create=False)
    return [public_witness.entry()] if public_witness.configured() and not os.path.exists(os.path.join(data_dir, NO_WITNESS)) else []


def set_dev_witness(disabled, data_dir=None):
    """Set or clear the dev signer's persistent witness opt-out marker."""
    data_dir = data_dir or dev_data_dir()
    marker = os.path.join(data_dir, NO_WITNESS)
    if disabled:
        with open(marker, "w", encoding="ascii") as f:
            f.write("no-witness\n")
    else:
        try:
            os.unlink(marker)
        except FileNotFoundError:
            pass


def open_dev():
    """Construct the same-user signer with its default public witness and short startup allowance."""
    data_dir = dev_data_dir()
    return SignerService(data_dir, isolation="same-user", fsck_every_s=0, analyzers=[_dev_identity()],
                         witnesses=[TlogWitness(w["url"], w["vkey"]) for w in dev_witnesses(data_dir)],
                         witness_start_s=DEV_WITNESS_START_S, notices=notice.dev(),
                         grace_s=float(os.environ.get("TRACEKIT_DEV_GRACE", GRACE_S)), **dev_content())


def data_dir_at(path):
    """`path`, absolute: a signer data dir to read. ValueError when no directory is there."""
    if not os.path.isdir(path):
        raise ValueError(f"no signer data dir at {os.path.abspath(path)}")
    return os.path.abspath(path)


def reader(cfg, against=None):
    """A read-only view of the store of config `cfg`, safe while the signer writes it: a FileReader of data_dir/store
    (compared with `against`, a FileReader of it opened before: FileReader.differs), or a PostgresReader on the DSN of
    its storage section. Close it when done."""
    if cfg.get("storage"):
        from tracekit.storage import postgres
        return postgres.PostgresReader(postgres.read_dsn(cfg["storage"]["postgres"]))
    from tracekit.storage import file
    return file.FileReader(os.path.join(cfg["data_dir"], "store"), against)


def read_vkeys(data_dir):
    """The vkeys of the log key, then of the hybrid key when configured, the signer of `data_dir` wrote on start."""
    d = files.open_dir(data_dir)
    try:
        data = files.read(d, "log.vkey")
    finally:
        files.close(d)
    if data is None:
        raise ValueError(f"{data_dir} has no log.vkey yet: start the signer once")
    vkeys = data.decode("ascii").split()
    for k in vkeys:
        checkpoint.parse_vkey(k)
    return vkeys


def read_rekor_pub(data_dir):
    """The Rekor publishing key (base64 SPKI) the signer of `data_dir` wrote on start."""
    d = files.open_dir(data_dir)
    try:
        data = files.read(d, "rekor.pub")
    finally:
        files.close(d)
    if data is None:
        raise ValueError(f"{data_dir} has no rekor.pub yet: start the signer with anchors once")
    return data.decode("ascii").strip()


def open_service(cfg, **kw):
    if cfg.get("policy"):
        kw.setdefault("policy", load_policy(cfg["policy"]))
    kw.setdefault("witnesses", [TlogWitness(w["url"], w["vkey"]) for w in cfg.get("witnesses", ())])
    lk = cfg.get("log_key") or {}
    if lk.get("aws_kms") and "log_key" not in kw:
        kw["log_key"] = logkey.from_config(lk)
    if lk.get("slh_dsa"):
        kw.setdefault("slh_dsa_file", lk["slh_dsa"]["file"])
    if "oidc" not in kw:
        kw["oidc"] = _oidc(cfg)
    return SignerService(cfg["data_dir"], durability=cfg.get("durability", ACK_ON_WRITE),
                         tenant=cfg.get("tenant", "default"), tenants=cfg.get("tenants"),
                         limits=Limits(**cfg.get("limits", {})),
                         acknowledge_rollback=bool(cfg.get("acknowledge_rollback")),
                         multi_tenant_apps=cfg.get("multi_tenant_apps", ()), migrators=cfg.get("migrators", ()),
                         analyzers=cfg.get("analyzers", ()), importers=cfg.get("importers", ()),
                         fail_modes=cfg.get("fail_modes"),
                         grace_s=float(cfg.get("grace_s", GRACE_S)), idle_s=float(cfg.get("idle_s", IDLE_S)),
                         origin=cfg.get("origin"), contact=cfg.get("contact"), approvals=cfg.get("approvals") or {},
                         authorize=cfg.get("authorize"), lock_timeout_s=float(cfg.get("lock_timeout_s", LOCK_TIMEOUT_S)),
                         fsck_every_s=float(cfg.get("fsck_every_s", FSCK_S)),
                         clock_skew_s=float(cfg.get("clock_skew_s", CLOCK_SKEW_S)),
                         rekor=(cfg.get("anchors") or {}).get("rekor"), otlp=cfg.get("otlp"),
                         otel_out=cfg.get("otel_out"), storage_config=cfg.get("storage"), gateways=cfg.get("gateways", ()),
                         gateway_mandatory=cfg.get("gateway_mandatory") is True,
                         harness_binding=cfg.get("harness_binding"), record_key=cfg.get("record_key"),
                         route=cfg.get("route"), decision_keys=cfg.get("decision_keys"), webhooks=cfg.get("webhook", ()),
                         notices=cfg.get("notices"),
                         content=cfg.get("content"), gateway_wait_s=float(cfg.get("gateway_wait_s", GATEWAY_WAIT_S)),
                         posture=cfg.get("posture"), observe_grace_s=float(cfg.get("observe_grace_s", OBSERVE_GRACE_S)),
                         verify_tool_results=cfg.get("verify_tool_results"), box_daemons=cfg.get("box_daemons"),
                         grants=cfg.get("grants"),
                         **kw)


def _oidc(cfg):
    """The OidcAuthenticator of the config's http.oidc section, or None."""
    section = (cfg.get("http") or {}).get("oidc")
    if section is None:
        return None
    from tracekit.identity.oidc import OidcAuthenticator
    return OidcAuthenticator(section)


def serve(cfg, service):
    """Bind the configured transports for `service` (whose storage lock is already held) and start answering.
    Returns the servers; stop each with shutdown() and server_close()."""
    if not (cfg.get("socket") or cfg.get("tcp_endpoint") or cfg.get("http")):
        raise ValueError("configure socket, tcp_endpoint and/or http")
    if "otlp" in cfg and not cfg.get("http"):
        raise ValueError("otlp is served on the http listener: configure http")
    servers = [metrics.server(cfg["metrics"], service.metrics, service.logs_list,
                              lambda p: service.tlog(p, cfg["metrics"].get("serve_records") is True))
               ] if "metrics" in cfg else []
    handle = answering_hello(service.handle_frame, hello())
    if cfg.get("socket"):
        from tracekit.transport.unix import UnixServer
        try:
            os.unlink(cfg["socket"])   # a dead signer's socket: safe to remove, this process holds the storage lock
        except FileNotFoundError:
            pass
        servers.append(UnixServer(cfg["socket"], handle))
        if cfg.get("socket_mode"):
            os.chmod(cfg["socket"], int(str(cfg["socket_mode"]), 8))
    if cfg.get("tcp_endpoint"):
        from tracekit.transport.tcp_dev import TcpDevServer
        servers.append(TcpDevServer(cfg["tcp_endpoint"], _dev_token(), handle))
    if cfg.get("http"):
        from tracekit.transport import http
        servers.append(http.HttpServer(*http.configure(cfg["http"], service.oidc), handle,
                                       otlp=service.otlp if "otlp" in cfg else None,
                                       on_auth_failure=service.metrics.auth_failures.inc))
    for s in servers:
        threading.Thread(target=s.serve_forever, args=(0.2,), daemon=True).start()
    return servers


def _dev_token():
    from tracekit.identity.token import DevToken
    return DevToken("dev", [*REQUESTS, "hello"], ttl_s=365 * 86400)


def dev_data_dir(create=True):
    """The dev signer's per-user data dir (keys and store), created 0700. A reader passes create=False: the plugin's
    hook blocks the calls it can't record once this dir exists (#515), so reading makes nothing, and a dir no dev
    signer has made yet is a FileNotFoundError that names `tracekit up`."""
    from tracekit.sdk.autospawn import data_dir
    d = data_dir()
    if not create:
        if not os.path.isdir(d):
            raise FileNotFoundError(f"no dev signer data dir at {d} yet: start the dev signer once (tracekit up)")
        return d
    os.makedirs(d, 0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def serve_dev(runtime_dir, open_handler, proto=(rpc_schema.RPC_MIN, rpc_schema.RPC_VERSION), version=__version__,
              idle_s=900, data_dir=None, stacks=None):
    """Serve as the dev signer of `runtime_dir` (decision S3) until SIGTERM, or until `idle_s` seconds (0: never) pass
    with no connection open. Takes signer.lock before anything else (gives up after 1 s) and holds it for life, and logs
    STARTING (a client waits longer for it: autospawn); then `open_handler()` -> (handle_frame, close); then binds the
    socket (loopback TCP without Unix sockets) and publishes endpoint.json, which names `data_dir` as hello does
    (autospawn takes only its own HOME's), and `stacks`, the signal on which this process writes every thread's stack to
    its log (autospawn.down sends it to a stop that hangs); before returning, unpublishes both, then calls close(). Call
    it from the main thread; returns an exit code."""
    from tracekit.deploy import files
    from tracekit.sdk import autospawn

    lock = open(os.path.join(runtime_dir, autospawn.LOCK), "a")
    deadline = time.monotonic() + 1
    while True:
        try:
            lock_file(lock, blocking=False)
            break
        except OSError:
            if time.monotonic() > deadline:
                print("LOST: another dev signer holds signer.lock", file=sys.stderr)
                return 1
            time.sleep(0.05)
    print(f"STARTING pid {os.getpid()}", file=sys.stderr, flush=True)
    stop = []   # not an Event: its set() in the handler waits forever on the lock a wait() it interrupts holds
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    sock, endpoint = os.path.join(runtime_dir, autospawn.SOCK), os.path.join(runtime_dir, autospawn.ENDPOINT)
    for p in (sock, endpoint):
        pathlib.Path(p).unlink(missing_ok=True)
    handle_frame, close = open_handler()
    info = {**hello(proto, version), **({"data_dir": data_dir} if data_dir else {})}
    handle = answering_hello(handle_frame, info)
    if hasattr(socket, "AF_UNIX"):
        from tracekit.transport.unix import UnixServer
        server = UnixServer(sock, handle)
        files.write_json(endpoint, {**info, **({"stacks": stacks} if stacks else {})})
    else:
        from tracekit.transport.tcp_dev import TcpDevServer
        server = TcpDevServer(endpoint, _dev_token(), handle, publish=info)
    active, last, mutex = [0], [time.monotonic()], threading.Lock()

    def finish_request(request, address, inner=server.finish_request):   # counts the open connections
        with mutex:
            active[0] += 1
        try:
            inner(request, address)
        finally:
            with mutex:
                active[0] -= 1
                last[0] = time.monotonic()
    server.finish_request = finish_request
    threading.Thread(target=server.serve_forever, args=(0.2,), daemon=True).start()
    print(f"SERVING pid {os.getpid()}", file=sys.stderr, flush=True)
    try:
        while not stop:
            time.sleep(0.1)
            with mutex:
                if idle_s and not active[0] and time.monotonic() - last[0] > idle_s:
                    break
    except KeyboardInterrupt:
        pass
    for p in (endpoint, sock):
        pathlib.Path(p).unlink(missing_ok=True)
    server.shutdown()
    server.server_close()
    close()
    return 0


def dev_content():
    """The dev signer's content vault and who may read it: it keeps each call's redacted arguments and results for
    DEV_RETENTION_DAYS, so `tracekit view --dev` can show what the agent ran, and grants this user (already the holder
    of every dev key) `content_read`. TRACEKIT_DEV_CONTENT=0 keeps nothing."""
    if os.environ.get("TRACEKIT_DEV_CONTENT", "1") == "0":
        return {}
    return {"content": {**CONTENT, "retain": True, "retention_days": DEV_RETENTION_DAYS},
            "authorize": {_dev_identity(): sorted(DEFAULT_GRANTS | {CONTENT_READ})}}


def _dev_identity():
    """The identity the dev signer sees its user as."""
    return "token:dev" if os.name == "nt" else f"uid:{os.getuid()}"


def _serve_dev():
    from tracekit.sdk.autospawn import runtime_dir

    logkey.harden()

    def open_handler():   # the user may sign findings about their own runs: they read self-asserted (docs/verdicts.md)
        service = open_dev()
        viewer = notice.Viewer(dev_data_dir())   # the links in the notices open in it
        viewer.start()
        return service.handle_frame, lambda: (service.close(), viewer.stop())
    stacks = None
    if hasattr(signal, "SIGUSR1"):
        try:   # faulthandler writes them from C, so it does even with the main thread stuck (#517)
            faulthandler.register(signal.SIGUSR1)
            stacks = "SIGUSR1"
        except (RuntimeError, OSError, ValueError):   # no stderr, or one with no file under it
            pass
    try:
        return serve_dev(runtime_dir(), open_handler, idle_s=float(os.environ.get("TRACEKIT_DEV_IDLE", 900)),
                         data_dir=dev_data_dir(), stacks=stacks)
    except BlockingIOError:
        print(f"tracekit signer: another signer holds {dev_data_dir()}", file=sys.stderr)
    except Exception as e:
        print(f"tracekit signer: {e}", file=sys.stderr)
    return 1


def fsck(data_dir, upto=None, storage=None, record_key=None):
    """Every problem in the store (the `storage` config section's, else data_dir/store): the storage check (hashes,
    chains) plus every record's signature, under keys/record.key or, with `record_key` (the config section), the
    keys its issuer certified. `upto`: see storage.file.fsck (a Postgres check reads one consistent snapshot
    instead)."""
    keys = os.path.join(data_dir, "keys")
    if record_key:
        from tracekit import issuer
        verify = issuer.record_verifier(record_key["issuer"])
    else:
        with open(os.path.join(keys, "record.key"), "rb") as f:
            sign = RecordSigner(f.read())
        verify = functools.partial(verify_record, keys=[sign.spki], algs={sign.alg})
    if storage:
        from tracekit.storage import postgres
        return postgres.fsck(postgres.read_dsn(storage["postgres"]), _snapshot_key(keys), verify)
    return fsck_store(os.path.join(data_dir, "store"), upto, _snapshot_key(keys), verify)


def reveal(data_dir, seq, storage=None):
    """{"seq", "type", "salt"}: the salt of record `seq`'s commitments, for an auditor who holds that record's content.
    Only the owner of the signer's keys may ask. `storage`: the config's storage section, else the file store."""
    keys = os.path.join(data_dir, "keys")
    if hasattr(os, "getuid") and os.stat(keys).st_uid != os.getuid():
        raise PermissionError(f"{keys} belongs to another user: only the signer's owner reveals salts")
    r = reader({"data_dir": data_dir, "storage": storage})
    try:
        e = next((x["event"] for x in r.iter_range(seq, seq + 1)), None)
    finally:
        r.close()
    label = e and salt_label(e)
    if label is None:
        raise ValueError(f"record {seq} " + ("does not exist" if e is None else f"({e['type']}) has no commitments"))
    with open(os.path.join(keys, "args_salt.key"), "rb") as f:
        return {"seq": seq, "type": e["type"], "salt": _salt(f.read(), label).hex()}


def _token_cmd(a, cfg):
    from tracekit.identity.token import TokenStore, parse_ttl
    path = (cfg.get("http") or {}).get("tokens")
    if not path:
        raise ValueError("the config's http section names no tokens file (http.tokens)")
    store = TokenStore(path)
    if a.token_cmd == "add":
        print(store.add(a.name, parse_ttl(a.ttl), a.tenant))
        print(f"(identity token:{a.name}; this is the only time the token is shown)", file=sys.stderr)
    elif a.token_cmd == "revoke":
        store.revoke(a.name)
    else:
        print(json.dumps([{"name": name, **{k: rec[k] for k in ("tenant", "created", "expires", "revoked")}}
                          for name, rec in sorted(store.load().items())], indent=2))
    return 0


INCIDENT_CMDS = {"list": "incident_list", "show": "incident_show", "resolve": "incident_resolve", "hold": "run_hold",
                 "quarantine": "run_quarantine", "resume": "run_resume", "pause": "response_pause",
                 "unpause": "response_resume", "suspend": "suspend", "unsuspend": "unsuspend",
                 "clear-label": "run_label_clear"}


def _incidents_cmd(a):
    """`tracekit signer incidents`: each call goes to every `--signer` named (default $TRACEKIT_SIGNER, else the dev
    signer). list merges what each replica holds, pause and unpause reach each replica's own response engine; the
    rest stop at the first replica that knows the incident or run."""
    from tracekit.sdk.client import Client
    method = INCIDENT_CMDS[a.action]
    key = {"show": "incident_id", "resolve": "incident_id", "hold": "run_id", "quarantine": "run_id",
           "resume": "run_id", "clear-label": "run_id", "suspend": "identity", "unsuspend": "identity"}.get(a.action)
    if key and not a.target:
        raise ValueError(f"tracekit signer incidents {a.action} needs the {key.replace('_', ' ')}")
    if (a.action == "clear-label") != bool(a.label):
        raise ValueError("--label goes with clear-label, which needs it")
    req = {**({key: a.target} if key else {}), **({"reason": a.reason} if a.reason else {}),
           **({"state": a.state} if a.action == "list" and a.state else {}), **({"label": a.label} if a.label else {})}
    out, last = [], None
    for url in a.signer or [None]:
        c = Client(url)
        try:
            out.append(c.call(method, req))
        except RPCError as e:
            if e.code not in ("unknown_incident", "unknown_run") or a.action in ("list", "pause", "unpause"):
                raise
            last = e
            continue
        finally:
            c.close()
        if a.action not in ("list", "pause", "unpause"):
            break
    if not out:
        raise last
    if a.action == "list":
        for x in [i for o in out for i in o["incidents"]]:
            print(f"{x['incident_id']}  {x['state']}  {x['trigger']} {','.join(x['rule_ids'])}  run={x['run_id']}  "
                  f"{x['mode']} {'+'.join(x['actions']) or 'no action'}  " +
                  " ".join(f"{r['run_id']}:{r['state']}" for r in x["runs"]))
    else:
        print(json.dumps(out if len(out) > 1 else out[0], indent=2))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit signer", description="the v2 signer service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("serve", help="run the signer in the foreground")
    q.add_argument("--close-on-stop", metavar="FILE",
                   help="on SIGTERM, when FILE exists, close the log for good first (a scaled-down central replica)")
    q.add_argument("--log-level", choices=("warning", "info", "debug"),
                   help="log Tracekit's lines to stderr from this level up: warning (the default), info (adds the HTTP "
                        "request log) or debug; other libraries print only warnings and errors")
    mode = q.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config")
    mode.add_argument("--dev", action="store_true",
                      help="the same-user dev signer of the runtime dir ($TRACEKIT_RUNTIME_DIR); clients start it")
    sub.add_parser("fsck", help="check every record of the store").add_argument("--config", required=True)
    sub.add_parser("migrate", help="create or check the Postgres store's tables").add_argument("--config", required=True)
    sub.add_parser("close-log", help="close the log for good: write log.closed and the final notes (signer stopped)"
                   ).add_argument("--config", required=True)
    for name, text in (("vkey", "print the log key's verifier key (C2SP vkey), then the hybrid key's"),
                       ("trust", "write a v2 trust config that pins the log keys and the configured witnesses")):
        q = sub.add_parser(name, help=text)
        g = q.add_mutually_exclusive_group()
        g.add_argument("--config")
        g.add_argument("--dev", action="store_true", help="the same-user dev signer (the default)")
        g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey), as tracekit view reads one: "
                                          "its log key only, not a signer.yaml's witnesses")
        if name == "trust":
            q.add_argument("-o", "--out", required=True)
    q = sub.add_parser("reveal", help="print the salt of one record's commitments (the signer's owner only)")
    q.add_argument("--record", type=int, required=True, metavar="SEQ")
    g = q.add_mutually_exclusive_group()
    g.add_argument("--config")
    g.add_argument("--dev", action="store_true", help="the same-user dev signer (the default)")
    t = sub.add_parser("token", help="named, expiring bearer tokens of the http transport (http.tokens)"
                       ).add_subparsers(dest="token_cmd", required=True)
    q = t.add_parser("add", help="create a token for identity token:NAME and print it (the only time it is shown)")
    q.add_argument("name")
    q.add_argument("--ttl", default="30d", help="lifetime: a number and s, m, h or d (default 30d)")
    q.add_argument("--tenant", help="the tenant of its runs (the config's `tenants` map wins)")
    t.add_parser("list", help="names, tenants, created, expires and revoked times (never the tokens)")
    t.add_parser("revoke", help="refuse the token from its next request").add_argument("name")
    for q in t.choices.values():
        q.add_argument("--config", required=True)
    c = sub.add_parser("content", help=f"the content vault: read or erase a run's retained content ({wiki_url('docs/privacy.md')})"
                       ).add_subparsers(dest="content_cmd", required=True)
    q = c.add_parser("get", help="print the retained content of records of a run, each with its salt (recorded as "
                                 "content.accessed)")
    q.add_argument("--seq", type=int, nargs="+", required=True, help="the records' run_seqs")
    q.add_argument("--purpose", required=True, help="why, e.g. a case id (recorded)")
    q = c.add_parser("erase", help="delete a run's retained content for good (recorded as content.erased)")
    q.add_argument("--reason")
    for q in c.choices.values():
        q.add_argument("--run", required=True)
        q.add_argument("--config", help="reach the signer on this config's socket (default: $TRACEKIT_SIGNER, else "
                                        "the dev signer)")
    q = sub.add_parser("incidents", help=f"containment's operator calls on the running signer ({wiki_url('docs/incidents.md')})")
    q.add_argument("action", choices=sorted(INCIDENT_CMDS))
    q.add_argument("target", nargs="?", help="the incident (show, resolve), run (hold, quarantine, resume, clear-label) "
                                              "or identity (suspend, unsuspend)")
    q.add_argument("--signer", action="append", help="a replica to reach, repeatable (default: $TRACEKIT_SIGNER, else "
                                                     "the dev signer)")
    q.add_argument("--reason", help="recorded with the call (redacted); a break-glass resolve or resume needs one")
    q.add_argument("--state", choices=("open", "resolved"), help="list: only incidents in this state")
    q.add_argument("--label", choices=policy_compile.RUN_LABELS, help="clear-label: the run label a person ends "
                                                                      f"({wiki_url('docs/policy-v2.md', 'run-conditions')})")
    p = sub.add_parser("bridge", help="continue a v1 ledger in this signer's log and destroy the v1 key")
    p.add_argument("--v1-home", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--config")
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's data dir")
    a = ap.parse_args(argv)
    if a.cmd == "serve" and a.log_level:
        # Tracekit's loggers only: other libraries stay at warning, as botocore's debug log prints AWS credentials
        logging.basicConfig()
        logging.getLogger("tracekit").setLevel(a.log_level.upper())
    if a.cmd == "serve" and a.dev:
        return _serve_dev()
    if a.cmd == "reveal":
        try:
            cfg = signer_config(a.config)
            print(json.dumps(reveal(cfg["data_dir"], a.record, cfg.get("storage"))))
        except (OSError, ValueError, StorageUnavailable) as e:
            print(f"tracekit signer: {e}", file=sys.stderr)
            return 2
        return 0
    if a.cmd == "incidents":
        from tracekit.sdk.client import Incompatible, SignerUnavailable
        try:
            return _incidents_cmd(a)
        except (OSError, ValueError, RPCError, SignerUnavailable, Incompatible) as e:
            print(f"tracekit signer incidents: {e}", file=sys.stderr)
            return 1
    if a.cmd == "content":
        from tracekit.sdk.client import Client, Incompatible, SignerUnavailable
        try:
            sock = a.config and load_config(a.config).get("socket")
            if a.config and not sock:
                raise ValueError(f"{a.config} names no socket: reach the signer with $TRACEKIT_SIGNER instead")
            c = Client(sock or None)
            try:
                out = c.content_get({"run_id": a.run, "seqs": a.seq, "purpose": a.purpose}) if a.content_cmd == "get" \
                    else c.content_erase({"run_id": a.run, **({"reason": a.reason} if a.reason else {})})
            finally:
                c.close()
        except (OSError, ValueError, RPCError, SignerUnavailable, Incompatible) as e:
            print(f"tracekit signer content: {e}", file=sys.stderr)
            return 1
        print(json.dumps(out, indent=2))
        return 0
    if a.cmd in ("vkey", "trust"):
        from tracekit.sdk.client import SignerUnavailable
        try:
            cfg = signer_config(a.config, a.data_dir)
            vkeys = read_vkeys(cfg["data_dir"])
            if a.cmd == "trust":
                witnesses = [{"vkey": w["vkey"], "class": w["class"]} for w in cfg.get("witnesses") or ()]
                rekor = (cfg.get("anchors") or {}).get("rekor")
                if rekor:
                    with open(rekor["trusted_root"], "rb") as f:
                        rekor = {"trusted_root": json.loads(f.read()), "publishing_key": read_rekor_pub(cfg["data_dir"]),
                                 "class": "public"}
                files.write_json(a.out, {"logs": vkeys, "witnesses": witnesses, "algs": [RecordSigner.alg],
                                         "witnesses_required": 0, **({"rekor": rekor} if rekor else {})}, 0o644)
        except (OSError, ValueError, SignerUnavailable) as e:
            print(f"tracekit signer: {e}", file=sys.stderr)
            return 2
        print("\n".join(vkeys) if a.cmd == "vkey" else f"wrote {a.out}: pins log {vkeys[0].split('+')[0]}"
              f"{' (Ed25519 + SLH-DSA)' if len(vkeys) > 1 else ''} and {len(witnesses) or 'no'} witness(es)"
              + ("; a data dir names none: --config signer.yaml pins a signer's witnesses" if a.data_dir else ""))
        return 0
    from tracekit.signer import format_bridge
    try:
        cfg = {"data_dir": dev_data_dir()} if getattr(a, "dev", False) else load_config(a.config)
        if a.cmd == "token":
            return _token_cmd(a, cfg)
    except (OSError, ValueError) as e:
        print(f"tracekit signer: {e}", file=sys.stderr)
        return 2
    if a.cmd == "bridge":
        # lean: run by hand while v1 hooks still sign with the v1 key; run the bridge on first v2 start once the hook
        # speaks the RPC (M1a-14)
        try:
            print(json.dumps(format_bridge.bridge(a.v1_home, cfg["data_dir"], cfg.get("storage"), cfg.get("origin"))))
        except (OSError, ValueError, StorageUnavailable, format_bridge.BridgeError) as e:
            print(f"tracekit signer bridge: {e}", file=sys.stderr)
            return 1
        return 0
    if a.cmd == "migrate":
        if not cfg.get("storage"):
            print("tracekit signer migrate: the config has no storage: {postgres: ...} section", file=sys.stderr)
            return 2
        from tracekit.storage import postgres
        try:
            dsn = postgres.read_dsn(cfg["storage"]["postgres"])
            before = postgres.version(dsn)
            print(f"schema version {postgres.migrate(dsn)}")
            if before == 1:   # it added the content vault's tables, and granted nothing on them (a fresh store's
                # first deploy grants all of GRANTS)
                print("the content vault's tables are new: grant the signer's role these, or every item it keeps "
                      "reads back not_retained:\n" + postgres.VAULT_GRANTS.format(role="<the signer's role>"))
        except (OSError, ValueError, StorageUnavailable) as e:
            print(f"tracekit signer migrate: {e}", file=sys.stderr)
            return 1
        return 0
    if a.cmd == "fsck":
        try:
            problems = fsck(cfg["data_dir"], storage=cfg.get("storage"), record_key=cfg.get("record_key"))
        except (OSError, ValueError, StorageUnavailable) as e:
            print(f"tracekit signer fsck: {e}", file=sys.stderr)
            return 2
        for p in problems:
            print(p)
        print("ok" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if a.cmd == "serve":
        logkey.harden()   # before any key is read
        extra = [k for k in EXPERIMENTAL_KEYS if cfg.get(k)] + [
            f"approvals.{k}" for k in ("agents", "webauthn") if isinstance(cfg.get("approvals"), dict) and cfg["approvals"].get(k)]
        if extra:
            print(f"tracekit: the signer's {', '.join(extra)} setting(s) are experimental: they work and are tested, "
                  f"but may change ({wiki_url('docs/support.md')})", file=sys.stderr)
    try:
        service = open_service(cfg)
    except BlockingIOError as e:
        print(f"tracekit signer: {e.strerror}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"tracekit signer: {e}", file=sys.stderr)
        return 1
    if a.cmd == "close-log":
        try:
            service.close_log()
        except (RPCError, StorageUnavailable, OSError) as e:
            print(f"tracekit signer close-log: {e}", file=sys.stderr)
            return 1
        finally:
            service.close()
        print(f"log closed at seq {service.log.head['seq'] - 1}")
        return 0
    if service.log.head["closed"]:
        service.close()
        print("tracekit signer: the log is closed (log.closed) and takes no more records: give this signer a new store "
              "(a new data_dir; with storage postgres, a new database or schema) and either a new log key (a new "
              "data_dir makes one; with log_key aws_kms, a new KMS key) or a new origin in signer.yaml", file=sys.stderr)
        return 1
    # the log's origin, kept once set (in signer.yaml or not), and the name its key gives it
    named = public_witness.named_origin(cfg, service.origin, checkpoint.key_origin(checkpoint.parse_vkey(service.vkey)[3]))
    if named:
        print(f"tracekit: warning: {named}", file=sys.stderr)
    stop = []   # not an Event, as in serve_dev
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    try:
        servers = serve(cfg, service)
    except Exception as e:
        service.close()
        print(f"tracekit signer: {e}", file=sys.stderr)
        return 1
    where = ""
    if cfg.get("http"):   # the address it bound: http.listen may ask for port 0, and a script reads the port here
        from tracekit.transport.http import HttpServer
        host, port = next(s for s in servers if isinstance(s, HttpServer)).server_address[:2]
        where = f" on {host}:{port}"
    print(f"tracekit signer {__version__} serving{where}", flush=True)
    try:
        while not stop:
            time.sleep(0.1)   # a sleep goes on after the handler runs: it is how late a SIGTERM stops serving
    except KeyboardInterrupt:
        pass
    for s in servers:
        s.shutdown()
        s.server_close()
    if cfg.get("socket"):
        try:
            os.unlink(cfg["socket"])
        except FileNotFoundError:
            pass
    if a.close_on_stop and os.path.exists(a.close_on_stop):
        try:
            if not service.close_log(CLOSE_WAIT_S):
                print(f"tracekit signer: the log is closed; a witness did not cosign its final notes within "
                      f"{CLOSE_WAIT_S:g}s", file=sys.stderr)
        except (RPCError, StorageUnavailable, OSError) as e:
            print(f"tracekit signer close-log: {e}", file=sys.stderr)
    service.close()
    return 0
