# Reading a v2 verify report

`tracekit verify bundle.tkb --trust trust.json` (and `tracekit last`, and `tracekit demo`) prints a short result in
plain words: the verdict, with the tool calls and signed records it covers, the warnings by name, and whether the
record is proof against the agent. A dev signer's bundle:

```text
VERIFIED: 3 tool calls in 11 signed records, none changed, removed or added after signing.
NOT PROOF AGAINST THE AGENT: in this setup the agent can reach the signing key, so it could have rewritten the record.
To make it proof, keep the key away from the agent: https://github.com/Cygnux-Labs/Tracekit/wiki/Deploy
NOT ANCHORED: no independent witness or anchor cosigned the log (https://github.com/Cygnux-Labs/Tracekit/wiki/Witnesses).
Pinned log key SHA-256 fingerprint: <64 hex digits>.
```

A signer the agent can't reach says `PROOF AGAINST THE AGENT: the signing key was out of the agent's reach
(separate-user).` It says so only when something outside the bundle vouches for the signing key: always for a v2 bundle
(your trust file pins it), and for a v1 bundle only with `--key` or `--witness`. Without them a v1 bundle of a same-user signer that is whole, with no gaps or findings, is two lines:

```text
VERIFIED, NOT ANCHORED: 6 calls, none changed since signing. Not proof against the agent (same-user signer).
Next: --key signer.pub, the signer's public key. --verbose lists the warnings.
```

`--verbose` prints the longer form instead (`VERIFIED BUT UNANCHORED: ...`, the warnings by name, and `NOT SHOWN: nothing
outside the bundle vouches for the signing key. Pin it with --key, or use a witness.`), which a bundle with gaps or
findings prints without it. With several runs, the weakest isolation counts.

A v2 bundle then says whether it is anchored ([witnesses](witnesses.md)):

- `ANCHORED: an independent witness (witness.example.org/w1) cosigned this log at size 42, so a later rewrite would
  fail this check.`: a pinned witness or Rekor anchor the operator doesn't run cosigned the checkpoint, as many as the
  trust file's `witnesses_required` (at least one).
- `NOT ANCHORED: ...`: none did, or fewer than the trust file asks for (the line names who did and how many it asks
  for). Whoever holds the log key could then rewrite the log and re-sign it, and the bundle would still verify. When
  the line before already says the agent could reach the key (dev mode), it doesn't say so twice.
- `FAILED: the witness's (witness.example.org/w1) cosignature doesn't match this log: the log was changed after the
  witness saw it, or the cosignature is damaged.` (exit 1): the bundle carries a pinned witness's cosignature that
  doesn't verify over its checkpoint. A rewritten log carrying the cosignature of the version the witness saw reads
  so, and so does a cosignature damaged on the way (a flipped bit, an altered time): this check can't tell which, so
  get the bundle again from its source and check that copy. One of the wrong length reads `FAILED: the witness's
  (...) cosignature is malformed.`

The last line is the SHA-256 of the log key that signed the checkpoint, the same fingerprint `tracekit init --dev --v2`
and `tracekit up --wait` print, so you can check the trust file pins the key you expect.

The counts are of what was signed: the tool calls the records name, in that many signed records. A verified bundle shows
that what was signed is intact, not that every call was captured. `none changed, removed or added` is said only when no
check warned. Signed gaps, records the signer wrote about what it missed (a run-set's tenant-level ones among them; its
informational ones, like a stretch with no witness, are a `Note:` line instead), read
`VERIFIED WITH GAPS: 1 tool call in 6 signed records, none changed after signing; 2 signed gaps (things Tracekit knows
it missed)`. A call that ran against the signer's decision, or an imported decision that disagrees with it, was
recorded, not missed: `1 policy mismatch recorded (see --detail)`. A bundle that fails says where it breaks, by the record's log `seq`, in plain words:

```text
TAMPERED at event 4: its content was changed after it was signed.
Add --detail to see each check.
```

`TAMPERED` is for a record that was changed, forged, removed or reordered (`the record before it is missing, extra or
out of order`); anything else is `FAILED at event n:` or `FAILED:` with the reason in one line. A bundle that can't be
checked at all (exit 2) says why (`UNUSABLE BUNDLE: ...`), with the commands to run when it needs a newer verifier.

`tracekit verify bundle.tkb --trust trust.json --detail` prints one line per check, then two summary lines, and a third
when the bundle holds `review` records (signed findings, or reviews imported with no citations). The rest of this page
reads that report; scripts that parse the text use it, or `--json`:

```text
[PASS] manifest — every file is listed with its SHA-256 and nothing else is in the bundle
[PASS] checkpoint — tracekit.example.org/log/1 at tree size 42, signed by its pinned log key
...
Integrity: VERIFIED.
Assurance: witnessed; records ed25519; checkpoint Ed25519 only (tracekit.example.org/log/1); cosigned ed25519 by ...
Findings: 2 finding(s) (1 high, 1 medium) and 1 coverage review(s); 3 independent (an opinion of the run, not its integrity).
```

Each line is `PASS`, `WARN` or `FAIL`. A `FAIL` line says what failed: a line that counts problems reads `n problem(s)
in ...` (for example `[FAIL] signatures — 1 problem(s) in 336 record(s)`), and the indented lines under it name each
one, records by their log `seq`. A failed bundle's printed line is `Assurance: not rated (the bundle failed
verification).`: a level rates only evidence that verified, so `--json` gives the same text as its `"assurance"` (a v1
bundle's `--json` keeps its level). `--json` prints the same as `{"exit_code", "checks", "failures", "warnings",
"integrity", "assurance", "notes"}`, with `"findings"` when there is a Findings line. The algorithm behind each line is in [format v2](format-v2.md#11-verification-algorithm);
this page says what each one means, and what it does not. The v1 report is described in [signing](signing.md).

## Exit codes

| Code | When |
|---|---|
| 0 | no line failed |
| 1 | at least one line failed: `Integrity: FAILED` (a v1 bundle's reads `Integrity: VERIFICATION FAILED`) |
| 2 | the trust config or the bundle could not be used at all (`UNVERIFIABLE (the trust file can't be used)`, `UNUSABLE BUNDLE`, `UNVERIFIABLE`), or the flags were wrong |
| 3 | `--strict` and no line failed but at least one is a warning |

Use `--strict` in CI or an audit when a warning should stop the pipeline: every `WARN` line below makes it exit 3.

## Verify in GitHub Actions

The composite action can verify v2 bundles against a pinned trust config. Pass its path with `trust`; the file must be
available to the workflow. Get the trust file from the sender directly, not from the pull request or the
`<run>.trust.json` file that `tracekit last` writes next to the bundle. A trust file in the repository is only as
trusted as the commit it's read from, so on a pull request the action reads a `trust`, `key` or `witness: file:` file
in the pull request's checkout (at its merge or head commit, or one with its head in it, such as a `pull_request_target`
checkout of the merge ref) from its base commit, by the path as given, fetching the commit when the checkout is
shallow. The step fails for a file that isn't at the base commit (one the pull request adds, or one the workflow wrote
into the checkout), a path with `..` or through a symlink, a file in a submodule, a file in `$GITHUB_WORKSPACE` outside any git
checkout, and a `witness: git:` path that is the pull request's checkout. Files outside `$GITHUB_WORKSPACE` (write the
workflow's own to `$RUNNER_TEMP`), and those in another checkout there, are used as given. The step's Python and pip
run isolated from the checkout. On `pull_request` GitHub runs the workflow file as the pull request has it, so its
author can still change the
step itself: make the check a required workflow in a repository ruleset, or have CODEOWNERS review
`.github/workflows/` ([limits](limits.md#evidence-and-verification)). The default `require-anchor: true`
accepts a v2 bundle only when verification with that trust config succeeds. For v1 bundles, continue to pass `key` or
`witness`; the action checks the v1 `trust root` result.

```yaml
- uses: Cygnux-Labs/Tracekit@v1.8.2   # a release tag or its commit SHA, not main
  with:
    bundle: run.tkb
    trust: .tracekit/trust.json
    strict: "true"
```

## Integrity

| Verdict | Means |
|---|---|
| `VERIFIED` | every check this verifier implements passed and every run in the bundle ends in its `run.final`. Records carrying an ext name it doesn't interpret verified like every other; what the name says is on a `not interpreted` warning |
| `VERIFIED TO HEAD n (open)` | the bundle's one run has no `run.final` yet; its records up to `run_seq` n verify. Records after n may exist |
| `VERIFIED (k run(s) open)` | a run-set bundle in which k runs have no `run.final` yet |
| `FAILED` | at least one check failed; the failed lines say which |
| `UNUSABLE BUNDLE` | the zip could not be read (`the bundle file is damaged: ...` when the file isn't a zip, has no manifest, or an entry doesn't match its CRC-32 or won't inflate), or the manifest is not `tracekit.bundle.v2` |
| `UNVERIFIABLE (the trust file can't be used)` | your trust config could not be read or is not a valid one; the `trust config` line says why. Nothing in the bundle was checked |
| `UNVERIFIABLE (needs tracekit >= x)` | the bundle asks for a newer verifier (`verifier_min_version`); nothing failed. The `bundle readable` line lists the commands that verify it ([below](#a-bundle-that-needs-a-newer-verifier)) |
| `UNVERIFIABLE (key revoked)` | records signed by a record key whose certificate a passed `--revocations` file revokes ([issuer.md](issuer.md)) |
| `UNVERIFIABLE (no trust config: ...)` | the [browser page](#verify-in-your-browser) without a trust file: nothing failed, but no pinned key checked the checkpoint |

`VERIFIED` means: the records were signed by keys the log declared and had not retired; they form one unbroken run
chain; the run's first and last records are in a tree whose checkpoint the pinned log key signed; nothing was edited,
dropped, reordered or added after signing. It does **not** mean the run did everything the agent did (see coverage and
tiers), that a tool result is true, or that the signer was out of the agent's reach (see isolation and assurance).

## A bundle that needs a newer verifier

`UNVERIFIABLE (needs tracekit >= x)` means the bundle uses something your verifier doesn't know; nothing failed.
Verify it with a newer one. From 1.4.0 the `bundle readable` line prints these with your own paths (1.3 and earlier
print only the verdict):

```text
[FAIL] bundle readable — UNVERIFIABLE (needs tracekit >= 1.4.0)
        uvx --from "tracekit-ai>=1.4.0" tracekit verify run.tkb --trust trust.json
        npx -y @cygnuxlabs/tracekit@latest verify run.tkb --trust trust.json
        or open https://cygnux-labs.github.io/Tracekit/verify/ and choose both files: the page verifies them in your browser and sends nothing
```

`uvx` (from [uv](https://docs.astral.sh/uv/)) runs the Python verifier of that version without installing it; `npx`
runs the TypeScript one (Node ≥ 20.12), which lists itself first. The page is the TypeScript verifier too: its Content
Security Policy lets it load and send nothing, so the bundle never leaves your browser. For evidence, use a copy you
checked against the release (`gh attestation verify verify.html --repo Cygnux-Labs/Tracekit`, [releasing](RELEASING.md#verifying-a-release)).

## Verify in your browser

`verify.html`, a release asset (also at https://cygnux-labs.github.io/Tracekit/verify/), is the TypeScript verifier as
one page: nothing to install. Drop the `.tkb` on it, with the trust file the sender gave you. Its Content Security
Policy lets it load and send nothing, so the files never leave your browser; it verifies in a worker started from its
own script, which inherits that policy.

It shows, in this order:

- the verdict, **VERIFIED** (exit 0), **FAILED** (exit 1), or **UNVERIFIABLE** or **UNUSABLE BUNDLE** (exit 2, the word
  the command-line verifiers print), with what it means and what it doesn't: VERIFIED means the record is intact and
  signed by the signer your trust file names, not that the agent behaved well;
- what to do next, with the commands to run, for every result that isn't plainly VERIFIED;
- when nothing failed, a summary: records and time span, signer, assurance, agents, tool calls, calls held for
  approval and who answered them, gaps, and findings with their author labels;
- every line exactly as `tracekit verify --detail` prints it, each with what it means, then **copy report** and **download
  JSON**, the JSON of `tracekit verify --json`.

Without a trust file it checks everything that needs no pinned key: a changed, missing or reordered record still
FAILS, but an intact bundle is `UNVERIFIABLE (no trust config: ...)`, after a `trust config` warning line. Anyone can
sign a bundle and its checkpoint with keys of their own; the trust file says whose you accept, so get it from the
sender directly, not with the bundle. A v1 bundle isn't checked in the page: it says so and prints
`uvx --from tracekit-ai tracekit verify run.tkb --key signer.pub`. The **samples** buttons load a small bundle of a dev
signer, and a copy whose approval was edited after signing.

`scripts/verify_page_check.py` (with Playwright) opens the page in a real browser and checks that it reports what both
command-line verifiers do.

From 1.4.0, what an older verifier can leave unread is non-critical (`ext`, [format v2](format-v2.md#9-bundle-layout)):
a 1.4.0 verifier verifies a later bundle and names each ext name it did not interpret on a `not interpreted` warning,
with the version that checks it.

## Assurance

The first word is the level; the rest lists what it rests on.

| Level | When |
|---|---|
| `dev` | no pinned witness cosigned the checkpoint and no pinned anchor verified, **or** the bundle holds a self-approval (an answer, or an [intent grant](intent-grants.md#who-may-issue-a-grant), from the run's own user) |
| `local` | only `operator`-class witnesses or anchors vouch for the checkpoint |
| `witnessed` | at least `max(1, witnesses_required)` independent (non-`operator`) cosignatures or anchors |

Then the algorithms each conclusion rests on: `records <algs>`; `checkpoint Ed25519 only (<origin>)`, or `checkpoint
Ed25519 + SLH-DSA-SHA2-128s (<origin>)` when your trust config pins the log's hybrid key ([format v2](format-v2.md#hybrid-checkpoint-signature));
each pinned cosignature (Ed25519) with its witness class and time (or `no witness cosignature`); each Rekor anchor
with its class, time and algorithms (ECDSA P-256 entry, RFC 3161 time); `earliest independent anchor <time>`, the earliest time a
non-`operator` witness or anchor vouches the checkpoint existed; `capped by the run-set's registry notes (<level>)`
when a run-set's registry notes, judged by the same rule from their own cosignatures, earn a lower level than the
checkpoint (the level shown is then theirs); `approvals: self` when a run holds a self-approval; and `key retirements
not proven complete` when no run-set from registry size 0 reaches the bundle's last record, so a withheld `key.retire`
would not show (a `keys` warning too when the bundle's key records show a retired key).

The level describes who vouches for the checkpoint, not how the signer was isolated: a same-user dev signer whose
checkpoints a public witness cosigns verifies as `witnessed`. A witness proves the log was not rolled back or forked
after it cosigned. Witness classes come from **your** trust config, never from the bundle. `witnessed+monitored`
is `witnessed` plus a fresh, conflict-free report of a monitor your trust config pins, passed with `--monitor-report`
([monitor.md](monitor.md)).

## Lines

### Integrity checks (a `FAIL` here fails the bundle)

| Line | Pass means | On failure |
|---|---|---|
| `trust config` | — | the trust config can't be read or is malformed, and the line says how in plain words: `UNVERIFIABLE (the trust file can't be used)`, exit 2. A log key pinned under `witnesses` is no trust config error: it fails `checkpoint` (exit 1). In the browser page without one: a warning, and the bundle is never VERIFIED |
| `bundle readable` | — | not a zip, unsafe entries, no manifest, or too new (exit 2): then it lists the commands that verify the bundle ([above](#a-bundle-that-needs-a-newer-verifier)) |
| `manifest` | the files are exactly those listed, with those hashes | a file was added, removed or changed after export, or the bundle holds a file no bundle holds (`files no bundle holds: ...`: a name outside [format-v2 §9](format-v2.md#9-bundle-layout), such as a trust config or a script) |
| `checkpoint` | the note is signed by the pinned log key named after its origin (and by its pinned hybrid SLH-DSA key, if any), and is of the proofs' tree size | wrong key, wrong origin, edited note, a pinned hybrid line missing or bad |
| `witness quorum` | at least `witnesses_required` pinned cosignatures (any class) | too few |
| `rekor anchor` | the checkpoint is in Rekor, timestamped by a pinned TSA. Only when the trust config pins `rekor` and the bundle has an anchor | a bad anchor fails the bundle |
| `keys` | the key records are in the checkpointed tree, in order, and every declared key matches its SPKI | a key record is missing from the tree, out of order, or retires an unknown key; a `key.retire` the registry has is withheld |
| `signatures` | every record verifies under a key valid at its position | names the record; "after its key.retire" when signed by a retired key |
| `run parts` | only for a run in parts (format 1.4, a run past 64 MiB of records): `n run(s) in k parts, each part continuing the one before it`, read in order as the run's one file ([format v2](format-v2.md#9-bundle-layout)) | names the part: `runs/<id>.part-0002.jsonl is missing` (a gap in the numbers; `, and n more part(s)`), `<part>: not a part's name (part-0001, part-0002, ...)`, `<part> holds no records`, `<part> does not continue <the part before it>` (parts out of order, an extra or repeated part), `runs/<id>.jsonl and runs/<id>.part-0001.jsonl: one run in one file and in parts`. A part over 64 MiB is `UNUSABLE BUNDLE`, as any file |
| `run chain` | each run is contiguous from `run_seq` 0, one tenant and run, increasing seq, nothing after `run.final`, its first record its one `run.registered` (a run `tracekit/signer` holds none), and each run in one file (or one set of parts) named after it | a record deleted, swapped, spliced from another run, or appended after `run.final`; `run '<id>' run_seq 0 (seq n) is not its run.registered`: a run without its registration; `... is a run.registered after its first record`: a second registration in a run's chain, a second run under its name; `... is a run.registered in a signer run`; `run '<id>' of tenant '<t>' again in <file>`: a run's records copied under a second name, which would count them twice; `run '<id>' of tenant '<t>' in <file>: its file is <name>`: a run filed under a name not its own. `run '<id>': n record(s) from run_seq k on not checked, after 20 problems in the run`: past a run's 20th problem (signatures and chain together) its later records are checked no further, and the `signatures` line counts the records checked |
| `inclusion` | each run's first and last record is in the checkpointed tree | the run was rebuilt or the proofs are for another tree. For a run in parts, `run '<id>': the last record of <part> is not in the checkpointed tree, so a later part may be missing`: its last part, or records at its end, are gone. A run cut back with a proof of its new last record passes this line and reads open (`VERIFIED TO HEAD n`), never `VERIFIED`: only `run.final` or a run-set proves a run complete |
| `policy snapshot` | the snapshot file is named by its own SHA-256 | the snapshot was edited |
| `policy binding` | each `policy.decision` names the `policy_hash`/`engine` its run's last `ext.policy.bound` named before it ([format-v2.md](format-v2.md#11-verification-algorithm), #1367) | the signer changed its policy or engine without recording it; a rollback to a policy the run already bound still passes, since the signer writes a fresh `policy.bound` for it |
| `run-set` | `COMPLETE, registry a..b of tenant 't' (r runs registered, f final, o open)` | `INCOMPLETE`: a registry note without `witnesses_required` pinned cosignatures, a leaf is missing or points elsewhere, `registry/records.jsonl` other than the record each leaf points to in leaf order, a final run's records are missing, `a second run.registered for run '<id>' (seq n)` or a second `run.final` (one each per run among all the range's leaves, whether or not the bundle holds the run: a second registration is a second run under its name, which would hide the first), `run '<id>' is registered in the range by a record that is not its first` (a bundled open run is another chain than the one registered in the range), an unrelated run or a run of another tenant, a consistency proof for a range from 0 (which has none), or records after `log.closed` |
| `format bridge` | the v1 ledger verifies up to the bridge and ends in its key retirement (only with `--v1-ledger`) | a v1 record after the bridge, wrong key, broken v1 chain |
| `bundle structure` | — | the bundle is malformed in a way no other line covers |

### Warnings (`--strict` exits 3)

| Line | Means | Does not mean |
|---|---|---|
| `keys` (second line) `retirements not proven complete` | the bundle's key records show a retired key (a `key.retire`, or more than one record key), and no run-set from registry size 0 reaches the bundle's last record, so another withheld `key.retire` would not show. With one key never retired, only the assurance line says so | that a key was retired |
| `gaps` | the runs hold signer-written records a person should read: a `capture.gap` of a kind listed under [signed gaps](#signed-gaps) as a warning, an `approval.binding_mismatch` (a consume with other arguments than the approved ones, e.g. a checkpoint edited between pause and resume) or a `trace.tamper`; counted by kind, each listed with its reason | that the agent did something wrong: a gap can be an outage |
| `fail-open classes` | the run declares tool classes that run when the signer is down (`fail_modes`), so calls the agent classed as one of those may have run unrecorded (the class is the agent's own reading of the tool, [FAQ](faq.md#what-happens-when-the-signer-is-down)). An outage the client recovered from is a `client_counter_gap` (`gaps`); one it never recovered from leaves no record | that any call ran unrecorded |
| `run-set` (second line) `registrations before the range aren't checked` | the run-set's range starts after registry size 0: a run registered before it has its `run.registered` leaf outside the range, so a second registration of it would not show. Check a run-set from 0 or run `tracekit monitor` | that a run was registered twice |
| `tenant-level gaps` | the run-set range holds signer gaps that concern every tenant (witness failures, clock skew, startup without a witness, rollbacks), or the tenant's own signer run's (`late_activity`: writes after a run's `run.final`), counted by kind | that the runs in the range lost records |
| `log tail` | records after the checkpoint are unproven: the range has no `log.closed` at the checkpoint's last record | that records were hidden |
| `policy` | a tool call ran against a deny, or an `ask` with no consumed approval, and the signer recorded it as `capture.gap{executed_against_policy}` | that the call did harm |
| `coverage` | the signer's reconciliation found calls it could not match across capture layers (`unreconciled: hook_missing 1, ...`), or a host an [egress observer](egress.md) saw the run reach that no http or model call nor `explains` entry covers (`unexplained_effect 1`) | that the agent hid a call; a layer may simply not have reported, and an unexplained host may be a tool's own dependency the policy's `explains` doesn't list yet |
| `observers` | an egress observer covering the run went silent or restarted while the run was open, and the signer wrote a `capture.gap{observer_lost}`: the run's traffic after that (on a restart, what the old process had not reported) was not observed. A [kernel sensor's import](integrations/tetragon.md) writes the same gap when it goes silent, restarts or reports lost events, and so does the [OpenShell middleware's OCSF import](integrations/openshell.md#openshells-ocsf-events), also when OpenShell reports dropped events or a sandbox's export stops | that the run sent anything unobserved, or ran anything unrecorded |
| `break-glass approvals` | an approval was answered under the break-glass role, with its approver and reason | that the approval was wrong |
| `held calls` | the signer wrote a `held_call_unresolved` gap: a call the executor or a gateway decided and may have run got no result before its run ended (after `gateway_wait_s`) | that the call ran, or did harm |
| `tiers` (`decided and completed by different capture paths`) | a tool call's decision and result records name different `source` or `tier`, for example a call a gateway decided (T2) completed by the agent, which a current signer refuses; each such call is listed and counted at the weaker tier | which record is false, or that the call didn't run |
| `gateway amendments` | `ext.amended` is on a record other than an LLM gateway's model request, or isn't a list of JSON pointers: the signer never writes that. It passes otherwise: `gateway amended n request(s) to show reasoning (/thinking/display: n)`, the requests the [gateway](gateway.md#readable-reasoning) sent with a field changed so the provider shows reasoning, each record committing to the request as sent | that the records are false: they verified like every other |
| `approval decision` | an `approval.consumed`'s `ext.approval.decision` is no string, or names no `policy.decision` of the same run, `tool_call_id` and attempt that comes before the consume: the signer never writes that. It passes otherwise: `n record(s) name a policy.decision of their run, call id and attempt before them`, each used approval with the decision it ran under ([approvals](approvals.md#approve-then-retry)) | that the call ran: a result, or a gap, says that |
| `openshell policy` | `ext.openshell.policy` is on anything but a signer-written `ext` record with OpenShell's name for the change and the observer: the signer never writes that. It passes otherwise: `OpenShell changed the sandbox policy or configuration n time(s) (approved: n, ...), as OpenShell reported it`, from the [OpenShell middleware's OCSF import](integrations/openshell.md#openshells-ocsf-events) | that OpenShell's report is true, or complete: it is what OpenShell said |
| `constraint lifts` | an `ext.constraint.lifted` names no earlier `constraint.added` of its run of the same kind, cites no trusted `input.observed` of a `UserPromptSubmit` in its run between that constraint and the lift, or lifts a constraint a second time ([format-v2.md](format-v2.md#3-events)). It passes otherwise: `n live constraint(s) lifted by a later prompt of the person, as their client reported it` | that the person lifted it: the hook reports the lift, which a process the agent controls can send; the after-run check (TK-X204) reads lifts from the person's prompts |
| `app approvals` | `ext.approval.harness` is on anything but a signer-written `ext` record in the shape [format-v2.md](format-v2.md#3-events) gives (the hook's `tool_call_id`, `source` `hook`, the app's name, `via` `prompt`, `in_place_of_gap`): the signer never writes that. It passes otherwise: `n held call(s) ran after the person allowed them in the app's own prompt (claude-code); n of them without a gap record. The app's word, not a Tracekit approval` | that the person allowed the call: it is the app's word, which a process the agent controls can send, and it is no Tracekit approval |
| `otel import` | `ext.otel` is on anything but an `import` record in the shape [format-v2.md](format-v2.md#3-events) gives (a call's `ext.otel.parent`, or an `ext` record of kind `agent` or `link` with a span id, a 16-hex-digit `parent_span_id` or null, and an agent's name of at most 128 characters): the signer never writes that. It passes otherwise: `n record(s) carry ext.otel (n agent, n link, n call parent): the application's report of its span tree, not checked for truth` | that the application's spans began as it said, or that the agent shown made a call: it is the application's word (tier T3) |
| `workspace effects` | `ext.workspace.effect` is on anything but a signer-written `ext` record in the shape [format-v2.md](format-v2.md#3-events) gives (the hook's `tool_call_id`, `source` `hook`, `scan` `git` or `walk`, at most 200 changes of `created`, `modified` or `deleted` with salted `path_commitment`, `size` and optional `digest_commitment`): the signer never writes that. It passes otherwise: `the hook saw n file(s) change around n call(s): n file(s) around call t1 (1 created, ...)`, from the agent hook's look at the folder before and after each call | that the hook saw every change, or that the file's content is what the commitment says: it is the hook's report, and a process the agent controls can change files between the hook's two looks |
| `signer outages` | `ext.spool.window` or `ext.spool.event` is on anything but a signer-written `ext` record in the shape [format-v2.md](format-v2.md#spool) gives; a window has no `client_counter_gap` of its run before it, holds other lines than it counts, or (the first of its gap) counts what the gap doesn't; a window's integrity isn't `ok` (a line edited, an index missing, the seal wrong), a line's MAC failed, a line is timed outside the window, or the signer was already running when it began; or the windows hold fewer lines than the seal counts (warn). It passes otherwise: `the hook's account of signer outages: n window(s), n event(s); the signer signed them after the gap, the hook's word and not a decision or a result` | that what the hook says happened happened: it is the hook's word, which the agent's own process can influence |
| `intent grants` | fails when a released payment breaks its grant: outside its caveats or past a limit, after the grant was revoked or expired, of a tool the grant doesn't cover, an amount or totals that aren't whole numbers, totals that don't add up, or a tier that isn't its record's; when its grant isn't in the bundle earlier in its run, or is only in a grant record no signer writes; and when a decision flagged `TK-GRANT` names no grant. Warns when any other grant, revocation or release record isn't as the signer writes them (a grant that isn't a person's for its own run, with no release under it). It passes otherwise: `n grant(s) by alice` (and how many were self-approved, issued by the run's own user, which the agent can be), the revocations, and the payments released at T2 and at T1, each re-checked against its grant and its running totals ([intent grants](intent-grants.md)) | that a payment was right to make: it was within what the person granted |
| `boxed agent` | `ext.box` is on anything but a `run.registered` under a uid's identity, or isn't a box label the signer writes ({id, image_digest, allow, engine `firecracker`, channel `agent`}): no claim is made, and the short result says `NOT SHOWN`. It passes otherwise, for the runs the bundle holds (not a run-set's records of other runs) of a [Tracekit Box](limits.md#tracekit-box-experimental) box and its agent's channel: `PROOF AGAINST THE BOXED AGENT (micro-VM): the signing key was outside its box for this run.`, then that an agent run's records are its own account and the box's doors (its connections and file writes) are the record of what it could do, to review what the box wrote before running it, and `anchored by <witness> at <time>` for each pinned cosignature. The short result prints these lines in place of the general claim, never `PROOF AGAINST THE AGENT` for a box's run | that the agent's records are true or complete, or anything about a process running as the Box daemon's or the signer's user on the host |
| `verifier minimum` | the manifest's `verifier_min_version` is below what the records need (1.6 recomputes it, as export does): the manifest isn't signed, so it was edited down, and an older verifier given this bundle may have claimed more than its records show (a self-issued grant read as witnessed, signed findings unchecked). The problems name the records that need more | that this verifier's report is wrong: it read every record |
| `not interpreted` | records carry an ext name (format 1.4's non-critical slot) this verifier doesn't check, one line per name for the first 20 (`n record(s) carry ext.<name>`), then one line for the rest (`n more ext name(s)`). They verified like every record (signature, chain, inclusion); what the name says is not checked. `tracekit >= x checks it` names a verifier that does (from the manifest, advisory) | that anything is wrong: a later Tracekit wrote something this verifier doesn't read |
| `external decisions` | another policy system's imported decision (`policy.external`) disagreed with the signer's for the same call (or named another tool, or a call the signer never decided), recorded as `capture.gap{decision_mismatch}`; the line also counts imports by system and by verified signature | that either decision was wrong: the signer's decision is the one that applied |

### Informational lines (always `PASS`)

| Line | Shows | Read it as |
|---|---|---|
| `coverage` (no unreconciled calls) | the capture layers that reported (`L1`–`L6`; `(L3 absent)` when no model calls were seen) and the number of calls reconciled | completeness is only as good as the layers listed |
| `coverage matrix` | per action class, how the run was covered: `model calls enforced (gateway, asserted), tool calls reported (adapter), network observed (egress), processes not covered, services not covered`. `enforced`: custody, the only way to act records it; `observed`: an observer outside the agent saw it and the signer reconciled it; `reported`: only the agent's own process reported it; `not covered`: nothing did. The layers behind each, and `asserted` where it rests on the operator's [posture](egress.md#posture); across several runs, each class's weakest | never that a run is complete: `reported` and `not covered` classes are where the agent could act unseen |
| `tiers` (each call decided and completed by one capture path) | tool calls by evidence tier: `T1` adapter, `T2` gateway or executor, `T3` import; `untiered` when no record names one. A call whose records disagree counts at the weakest (untiered < T3 < T1 < T2), its decision or result naming none counting as untiered | T3 (OTLP import) proves receipt only |
| `args source` | records by `args_source`: `raw` (the exact bytes the model produced), `parsed`, `coerced` (after the framework changed them) | coerced arguments can't be matched to the model's call byte for byte |
| `isolation` | the `signer_isolation` the signer measured for each run: `same-user`, `separate-user`, `remote`, `unknown` | `signer-reported`: the signer's own measurement of its caller, never the client's claim |
| `fail-open classes` (`none`) | no tool class runs when the signer is down | every call needed the signer |
| `key assurance` | `asserted`: the log declares its own record keys; `certified: n of m` when a pinned [issuer](issuer.md) certifies them | with `asserted`, trust in the keys is trust in the pinned log key |
| `policy binding (unverifiable)` | decisions with no `ext.policy.bound` before them in their own run (#1367): a bundle from before this ext name existed, or a run whose first decision an older signer or verifier made | never read as a mismatch: it is not checked, not cleared |

## Approvals in the report

A run with a self-approval (the approver was the requester or the run's owner: the dev signer, or `self_approval: allow`) caps assurance at
`dev` and adds `approvals: self`. Break-glass answers are a warning line. Approvals themselves are records in the run;
see [approvals](approvals.md).

When a bundle holds an approval an agent gave, approvals are counted on separate lines (both verifiers; a bundle
without one keeps the report it always had):

| Line | Pass means | Warning / failure |
|---|---|---|
| `approvals by people` | `n approval(s) answered by people` (always `PASS`) | — |
| `approvals by agents` | for each approval an [agent approver](approvals.md#agent-approvers) gave (model output): its run holds the `approval.request` and `policy.decision` it answered; the request is agent-eligible (`agent.eligible: true`) and no `approval.escalated` or `approval.revoked` of it comes before the approval; the decision has no `provenance` and `provenance_state: complete` (or none, as the signer writes a decision with nothing untrusted); the approval needs no passkey; the agent is neither the requester nor the run's owner; and with the policy snapshot of the decision's `policy_hash` in the bundle, every rule the call was held by (flags aside) is an ask rule with `approval.agent` and no passkey | **warn** `agent approval bounds unchecked`: the bundle has no snapshot of that policy. **fail**: any check above, naming the approval |

The argument bounds themselves are not checkable offline: the records hold the arguments as salted commitments, so the
line says so in its detail. To audit one approval, `tracekit signer reveal --record <seq>` prints the salt of that
record and an auditor holding the arguments recomputes the commitment ([privacy](privacy.md#the-v2-signer)).

## Reviews

A signed finding is what `tracekit analyze --v2` found in a run, signed by the signer in a findings run of the
analyzer's own ([findings](findings.md), [format v2](format-v2.md#3-events)). It holds a rule, a severity, the rule's
fixed title and citations of the records it rests on, never text of the run. When a bundle holds `review` records,
both verifiers add:

| Line | Pass means | Warning / failure |
|---|---|---|
| `reviews` | `n review(s): 1 imported, 2 independent`, labels in alphabetical order: the reviews counted by label (below), and each citation of a signed finding is a record of the analysed run, in the bundle, with that `run_seq` and hash, and its verdict has a signed finding's shape | **warn** when a finding is `self-asserted`, naming its findings run and why. **fail** when a citation names a record the analysed run doesn't have, or one with another hash (the records are intact; the finding misstates them), a signed finding is outside a findings run, or its verdict holds a value no signer of its format signs (an alignment, reason code, model family or window outside what `review_finding` allows) |
| `reviews counted` | — | **warn**: a findings run is in the bundle without the run it analyses, so its citations are not counted. Export the analysed run with `tracekit export --v2 --run <run> --with-findings` |

The label says who wrote a finding: its author, the identity the signer measured when the findings run registered.
Only `independent` vouches for the author; read every other label as the analyzer's word:

| Label | Means |
|---|---|
| `independent` | your trust config's `analyzers` lists the author ([format v2](format-v2.md#10-the-trust-config)), and the author is not the analysed run's identity |
| `unpinned author <id>` | the author is not the analysed run's identity, but your trust config doesn't list it. If you trust that identity to analyse runs, add it to `analyzers` |
| `self-asserted` | the agent could have written the finding about itself: the author is the analysed run's own identity, or a run's `signer_isolation` is `same-user` (the signer runs as its client's user, which can then use its keys). Every finding of the dev signer reads this |
| `author not checked` | the analysed run is not in the bundle |
| `imported` | a review without citations, such as a v1 judge verdict carried over; never checked |

A finding says that a check fired on these records, not that the agent did wrong. A bundle with signed findings needs
`verifier_min_version` 1.4.0: an older verifier reports `UNVERIFIABLE (needs tracekit >= 1.4.0)`.

The `Findings:` line, after `Integrity` and `Assurance`, sums them up: how many signed findings by severity, the
coverage reviews, and the author labels (an imported review is counted as `imported`, its severity not at all). It is kept apart on purpose. Integrity depends only on the cryptographic and structural
checks; a finding is someone's opinion of the run and never changes it. Only a citation that doesn't match fails the
bundle (`reviews`), because then the analyzer misstated the evidence or the evidence changed.

## Live constraints

A [live constraint](policy-v2.md#live-constraints) is what the person's request said not to do in the rest of a run
(`constraint.added`); the signer held each later call that broke one for a person's approval (`TK-CONSTRAINT`). When a
bundle holds either, both verifiers add:

| Line | Pass means | Failure |
|---|---|---|
| `constraints` | `n live constraint(s) added; m call(s) held by them`: each decision held by `TK-CONSTRAINT` is an `ask` that comes after a `constraint.added` in its run | a decision held by `TK-CONSTRAINT` before any constraint in its run, or one that is not an `ask`: the signer never writes either |

The line counts holds, not breaches: a held call ran only if a person approved it (`approvals by people`). A
constraint holds a file's commitment, never its name; the person's prompt it came from is in the content vault.

## Signed gaps

Gaps inside a run (`capture.gap`, written by the signer only) are signed records of the run, visible in the bundle.
Every kind is a warning except the informational ones below, which say nothing against the run's own records:

| Kind | Report line |
|---|---|
| `executed_against_policy` | `policy` (warning) |
| `held_call_unresolved` | `held calls` (warning) |
| `decision_mismatch` | `external decisions` (warning) |
| `observer_lost` | `observers` (warning) |
| `state_tamper`, `client_counter_gap`, `signer_unavailable`, `tailer_lost`, `decision_flip`, `class_mismatch`, `log_closed`, `quota_refused`, `identity_refused`, `policy_timeout`, `retry_conflict`, `run_abandoned`, `rollback`, `key_revoked`, and any kind not listed here | `gaps` (warning), with `approval.binding_mismatch` and `trace.tamper` records |
| `witness_late`, `witness_failed`, `degraded_unanchored`, `clock_skew` | informational: the witness and checkpoint lines judge cosignatures themselves |
| `format_upgrade`, `key_retired` | informational: the format bridge and `keys` lines check them |
| `args_coerced` | informational: `args source` counts coerced arguments |
| `approval_expired` | informational: an approval no one answered in time is not a missing record |

Tenant-level gaps, `effect_outside_run` (an observation no open run held) among them, show on the run-set line
(`tenant-level gaps`, a warning). Reconciliation records (`reconcile.*`) are on the `coverage` line.
