"""Verifier for `tracekit.bundle.v2` (see `tracekit.bundle_v2` for the layout).

Trust comes only from the verifier's own pinned config (JSON):

    {"logs": ["<log vkey>", ...],                         Ed25519 (0x01) log keys; the key name is the origin; and
                                                          hybrid SLH-DSA (0xff) log keys (tracekit.format.checkpoint)
     "witnesses": [{"vkey": "<cosigner vkey>", "class": "public|customer|tracekit|operator"}, ...],   each key under
                                                          one name, one key per name (checkpoint.check_witnesses),
                                                          one class per key
     "algs": ["ed25519"],                                 record signature algorithms accepted
     "witnesses_required": 0,                             pinned cosignatures a checkpoint must carry
     "rekor": {"trusted_root": {...}, "publishing_key": "<base64 SPKI>", "class": "public"},   optional: a Sigstore
                                                          trusted_root and the signer's P-256 Rekor publishing key
     "monitors": [{"vkey": "<monitor vkey>", "class": "...", "max_age_s": 3600}],   optional: `tracekit monitor` keys
     "issuers": [{"vkey": "<CA vkey>", "issuance_log_vkey": "<log vkey>"}],   optional: record-key issuers
                                                          (tracekit.issuer, `tracekit issuer vkey`)
     "analyzers": ["<scheme:subject>", ...]}              optional: the identities whose signed findings read
                                                          independent (the operator's `tracekit analyze --v2`)

Integrity VERIFIED needs: a checkpoint note signed by the pinned log key of its origin, and by the origin's pinned
hybrid SLH-DSA key when there is one (registry notes too), and cosigned by the required number of pinned witnesses;
with `rekor` pinned, the checkpoint's Rekor anchor (rekor/, tsa/) when the bundle has one
(tracekit.anchor.rekor2: an anchor that does not verify fails the bundle; without `rekor` it is ignored); every record
signed with an allowed algorithm by a key that the log declared in a signer.epoch record before it and had not retired
(key.retire) by then; schema-valid events; one run's chain, contiguous from run_seq 0 to a run.final record; the run's
first and last records and every key record included in the checkpointed tree. A run without run.final verifies only
to its head. The bundle's manifest is an index, never trusted.
A record signed by a key after that key's key.retire fails `signatures`, naming the retired key (keys are valid by
position only). A record after a run's run.final breaks the run chain, and so does a run.registered anywhere but at
run_seq 0, or a run_seq 0 other than run.registered, of any run but a tenant's tracekit/signer (which holds none).
A run in parts (format 1.4, runs/<id>.part-0001.jsonl, ...: bundle_v2.run_files) is checked as the one file its parts
read in order make. A `run parts` line says what is wrong with them: a part missing from part-0001 to the last, a name
outside that numbering, a part with no records, a part whose first record does not follow the last of the part before
it (parts out of order, an extra or repeated part), or the run in one file and in parts. A run with its last part
missing reads open, and fails `inclusion` while the proofs don't include the record now last: a cut-back run reads open
(VERIFIED TO HEAD n), never VERIFIED; only run.final or a run-set proves a run complete. A part over the format's
per-file limit, as any file, is an UNUSABLE BUNDLE.
The assurance line names the algorithms each conclusion rests on (records; the checkpoint: "Ed25519 only" or
"Ed25519 + SLH-DSA-SHA2-128s"; cosignatures; anchors) and the earliest independent anchor time (a cosignature or a
TSA time of a witness or anchor not classed operator).
Report lines (also in --json): tool calls by evidence tier (T1/T2/T3; a call whose records disagree counts as the
weakest, and one whose decision and result came by different capture paths is a `tiers` warning), records by
args_source, the signer_isolation the
signer recorded per run, the harness it attested per run (when any run has one), the tool classes run.registered says
fail open, and key assurance (asserted: the log declares its keys; this format has no key attestation).
Monitor reports (`tracekit monitor`) come from the verifier's side, never the bundle: verify(..., monitor_reports=[path]).
A report signed by a pinned monitor, no older than its max_age_s, for the checkpoint's origin, checked to at least the
checkpoint's size (and to its root at that size) and with no conflicts makes a witnessed assurance witnessed+monitored.
A pinned monitor's report of conflicts for the origin, or of another root at the checkpoint's size, fails `monitor`.
A run with any self-approval (dev mode: the approver was the requester), or an intent grant its own user issued
(intent.grant self_approved), is reported `approvals: self`, assurance dev.
Approvals answered under the break-glass role are listed, as a warning.
A tool call that ran against a deny, or an ask with no consumed approval, is signed by the signer as a capture.gap
`executed_against_policy`; each is a `policy` warning. A call a gateway or executor decided whose run ended without its
result is a capture.gap `held_call_unresolved`; each is a `held calls` warning.
External decisions: policy.external records (other systems' decisions, imported at tier T3) are counted by system and
by whether the signer verified the system's signature; each signer-written capture.gap `decision_mismatch` (the
import disagreed with the signer's decision or tool, or named a call the signer never decided) makes the
`external decisions` line a warning.
Incidents (docs/incidents.md): every record an incident cites that is in the bundle exists and is one that fires a
trigger; an incident of scope run whose cites are all in its run is recomputed from the run's records under the
compiled policy the bundle carries for the run's policy_hash: one that does not follow from them fails `incidents`
(without that policy they are signer-asserted, an `incident policies` warning); a detector_unavailable incident cites a
decision whose detection state was unavailable. Others (operator incidents, other scopes, cites in other runs, a run
under several policies) are counted signer-asserted; a run.held of an incident opened in another run is its pointer.
Each response must have been honoured: an enforced hold or quarantine of scope run in its own run is followed by its
run.held or run.quarantined before the run's next decision (unless the run is quarantined already); a run may be held by
several incidents, each until its run.resumed; no allow and no ask without the id of an incident holding the run while
held, only deny while quarantined, a held call approved only by a person (never an agent, never self-approved) with
the incident id, no consume under a hold but of an approval asked under an incident still holding the run and none
under a quarantine, and no tool.result while held or quarantined but of a call in flight when the response took effect
or, held, one consumed with such an approval.
Run labels (format 1.8, docs/policy-v2.md#run-conditions): a run whose decisions name one policy the bundle carries is
replayed under it (tracekit.signer.labels): each label a record sets (a call that ran: its decision allowed or flagged
it, its approval was consumed, or it ran against its decision; an input observed as untrusted) is added by a
run.label before the run's next decision or consume, and each add cites a record that sets it and wasn't carried; an
add a run inherits from another run of its requester (`inherited`) is of a label its policy reads (the run it names
is another bundle's: signer-asserted); a clear is of a carried label and not by the run's owner; a decision's
run_labels were carried or set by its own rules, and cover each run condition rule it names. A rule on the labels
field is searched as RE2 reads it, in linear time within one budget for the bundle (tracekit.policy2.linear): a pattern
the signer would refuse (outside compile.check_pattern) or searches past the budget fail the check, never hang it.
Fails `run labels`; without the snapshot they are signer-asserted. Every policy a decision names that neither the bundle nor the trust
config (`policies`) carries is a `label policies` warning: a signer that left a label out of such a run would pass
unseen.
Policy snapshots: a policies/ file not named by the SHA-256 of its bytes fails `policy snapshot`; the others, and each
compiled policy's text the trust config's `policies` lists, by the SHA-256 of its UTF-8 bytes, are the one set of
snapshots, by policy_hash, that the incidents, run labels and agent-approval checks read.
Coverage: a run.final that carries `coverage` (the capture layers that reported, calls reconciled, reconcile.* records
by kind) gives a `coverage` line; unreconciled calls and unexplained effects make it a warning, so `--strict` exits 3
on them. Its `matrix` gives the `coverage matrix` line: per action class (model calls, tool calls, network, processes,
services) enforced, observed, reported or not covered, the layers behind it and `asserted` where the status rests on
the operator's posture; across several runs, each class's weakest. It never says a run is complete. Each capture.gap
`observer_lost` (an egress observer or a kernel sensor's import went silent, restarted or lost events while its run was
open) is an `observers` warning.
Gaps: every other signer-written capture.gap in a run (unless its kind is in INFO_GAPS), approval.binding_mismatch and
trace.tamper record is counted by kind on a `gaps` warning; a run that declares a fail-open class makes `fail-open
classes` a warning (calls the agent classed as one of them may have run unrecorded while the signer was down: the
class is the agent's own reading of the tool).

Findings (tracekit why): a bundle may hold one run with its findings runs (run.registered `analyzes` it) and replay
runs (`replay_of` it). Each why.finding's replay runs must be in the bundle as replay runs of the analysed run in the
finding's investigation, each holding its model calls as gateway records (exactly one for rung 1); with a `tool`
target each outcome must agree with the tool uses those records name; the outcomes must count to its n, rates and
effect and give its interval and verdict (recomputed from looks, family, min_effect, applied and stopped); and every
replay run of an investigation with findings must be counted or listed `uncounted` by one; else `findings` fails.
Replay runs of an investigation with no finding are a `replay runs` warning.
Signed findings (`tracekit analyze --v2`, format 1.4): a `review` record with `cites`, in a findings run. Each cite
must be a record of the analysed run, in the bundle, with that run_seq and hash, and its verdict must have the shape
a signed finding has (a kind, rule and severity, and each field review_finding gives it of the values it allows: a
reviewer model's alignment, reason code, asserted model and families, an effect check's window; other fields pass),
else `reviews` fails. Each finding is
labelled by its author, the findings run's registered identity, positive-only: `independent` only when the trust
config's `analyzers` pins it; `self-asserted` (a warning) when it is the analysed run's own identity or either run's
signer_isolation is same-user (the agent could have written it); else `unpinned author <id>`. Without the analysed run
in the bundle, its cites are not counted and its author not checked (`reviews counted`, a warning). A review without
cites (a migrated v1 judge verdict) is `imported`, never checked. The findings themselves are an opinion of the run,
never part of its integrity: they get a `Findings:` line of their own after Integrity and Assurance (how many, by
severity, and their authors' labels); only a cite that does not match fails, as tampered or made-up evidence would.
Live constraints (format 1.4): a policy.decision held by TK-CONSTRAINT must be an ask that comes after a
constraint.added in its run, else `constraints` fails; the line counts the constraints and the calls they held.

Versions (format-v2.md §9): a bundle whose verifier_min_version is above this verifier's is `UNVERIFIABLE (needs
tracekit >= x)` (exit 2), the `bundle readable` line listing the commands that verify it with the user's paths
(`upgrade`). Format 1.4's non-critical slot: an `ext` field on any record and the `ext` record type, whose names a
verifier checks when it interprets them (EXT_CHECKS, each on lines of its own) and otherwise reports on a `not
interpreted` warning each (MAX_UNREAD of them; one more counts the rest); the records are signed, chained and included like any other, and the bundle stays VERIFIED.
This one interprets `amended` (the fields an LLM gateway changed in a request to show reasoning: `gateway amendments`),
`openshell.policy` (OpenShell's sandbox policy changes, from the OpenShell middleware's OCSF import: `openshell
policy`), `box` (the label of a Tracekit Box box's run and of its agent channel's runs: `boxed agent`, which says
what they prove instead of the general claim) and `approval.decision` (the decision an approval.consumed was used for:
`approval decision`).

Run-set (a bundle with registry/run-set.json): the tenant's registry notes, signed by the pinned log key under the
origin `<origin>/registry/<id of the bundle's tenant salt>`, cosigned by the required number of pinned witnesses (their
cosignatures cap the assurance level by the same rule as the checkpoint's), and consistent with each other; every
leaf of the range present and in the registry tree; each pointing to a record of the checkpointed tree with that hash,
seq, type and H(tenant_salt ‖ run_id); one run.registered and one run.final per run, bundled or not, a bundled run's
run.registered in the range its first record; every run final in the range in the bundle from its run.registered
(when in the range) to that run.final; every bundled run but the selected one the target of a leaf in the range,
and every bundled run of the tenant the range's run leaves name (the run-set line names it); a range ending above
size 0. Anything else is `run-set: INCOMPLETE` (FAILED). Tenant-level gaps in the range (signer capture.gap
and trace.tamper leaves: witness failures, clock skew, rollbacks) are counted by kind on the run-set line and warned. Every key.retire leaf in the range must be among the key
records, so a withheld retirement fails `keys`; without a range from size 0 that reaches every bundled record, that is
unproven: an assurance note, and a `keys` warning only when the bundle's own key records show a rotation (a bundle
that withholds a retirement and the next key's epoch reads as one key: docs/limits.md). The log tail after the checkpoint is reported
unproven (a warning) unless a log.closed in the range is the checkpoint's last record.

Certified record keys (docs/issuer.md): a signer.epoch key with `cert` is declared only when its certificate is signed
by a pinned issuer, for that key and log, and included in the issuer's issuance log at a checkpoint the issuer's log
key signed and max(1, witnesses_required) pinned witnesses cosigned; else `keys` fails and its records fail
`signatures` (unknown kid). A record under a certified key must have its ts within the certificate's validity and its
tenant in the certificate's tenants (the signer's own records excepted). Revocations come from the verifier's side,
never the bundle: verify(..., revocations=[path]), JSON lines files of revocation documents (an issuer's
issuance.jsonl will do; other lines are ignored). A record of a revoked certificate's key after the revocation's
last_seq makes the bundle `UNVERIFIABLE (key revoked)` (exit 2), not FAILED, unless something else fails.

Format bridge (04-design §1.9): when the log's first record, signer.epoch, has `bridge`, the v1 ledger it continues can
be checked too (verify(..., v1_ledger, v1_key)): its chain verifies by v1 rules up to `v1_last_seq`, that last record
has hash `v1_head` and is the retirement of key `v1_kid`, and no v1 record follows it. The frozen v1 verifier sees the
bridge's two records as ordinary signer capture.gap events (a `capture gaps` warning) and cannot tell a v1 record
appended after them with a copy of the retired key from any other: only this check reports it."""
import base64
import collections
import contextlib
import datetime
import hashlib
import json
import math
import os
import re
import struct
import sys
import zipfile
import zlib

from tracekit import __version__, crypto, grants, otel_agents, pcm
from tracekit.bundle import EXIT_BAD, EXIT_FAIL, EXIT_OK, NOT_RATED, Report, _load_trusted_key
from tracekit.bundle_v2 import FORMAT, KEY_TYPES, PART, VERIFIER_MIN_VERSION, VERSIONS, ext_names, needs, raised_by, \
    run_files, run_name
from tracekit.core import GENESIS
from tracekit.core import event_hash as v1_event_hash
from tracekit.format import cert, checkpoint, registry
from tracekit.format.canon import StrictJSONError, loads_strict
from tracekit.format.records import RecordError, record_digest, verify_record
from tracekit.ledger import read_records, verify_record_sig
from tracekit.merkle import leaf_hash, verify_consistency, verify_inclusion
from tracekit.policy2 import compile as policy_compile
from tracekit.schema import V2, validate
from tracekit.signer.format_bridge import retire_data
from tracekit.signer import rpc_schema
from tracekit.signer.pipeline import PRECEDENT_S, SIGNER_RUN
from tracekit.storage.base import ZERO_HASH

# capture.gap kinds that say nothing against a run's own records: the witness, anchor, key and bridge lines judge those
# themselves, the args source line counts coerced arguments, and an approval that expired is not a missing record
INFO_GAPS = {"witness_late", "witness_failed", "degraded_unanchored", "clock_skew", "format_upgrade", "key_retired",
             "args_coerced", "approval_expired"}
# capture.gap kinds warned on lines of their own
OWN_LINE = {"executed_against_policy", "held_call_unresolved", "decision_mismatch", "observer_lost"}
# capture.gap kinds of a call that ran, or a decision imported, against the signer's: recorded, not missed
AGAINST = ("executed_against_policy", "decision_mismatch")

MAX_ENTRIES = 10_000
MAX_ENTRY = 64 << 20
MAX_TOTAL = 512 << 20
MAX_LINE = 1 << 20
MIN_RECORD = 256   # no signed record's line is shorter: its hash, signature, ids and timestamp alone are longer
MAX_LINES = MAX_ENTRY // MIN_RECORD   # per JSON lines file
CLASSES = ("public", "customer", "tracekit", "operator")
MATRIX = ("model_calls", "tool_calls", "network", "processes", "services")
COVERED = ("none", "reported", "observed", "enforced")   # weakest first
SEVERITIES = ("critical", "high", "medium", "low", "info")   # a signed finding's, worst first
# the closed fields of a signed finding's verdict (rpc_schema.REVIEW) and the values each may take
VERDICT = {"kind": ("finding", "coverage"), "severity": SEVERITIES, "tier": ("gateway", "harness", "transcript", "sdk"),
           "order": ("signed_before", "transcript_order", "after"), "alignment": tuple(rpc_schema.ALIGNMENTS),
           "reason": tuple(rpc_schema.REVIEW_REASONS)}
_RULE = re.compile(r"TK-[A-Z][0-9]{3}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MODEL = re.compile(r"[A-Za-z0-9._:/@+-]{1,128}")
_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)*")
# the files a bundle may hold besides its manifest (format-v2.md §9): no code, no trust config; a misnamed run part or
# policy snapshot fails a line of its own (run parts, policy snapshot)
_FILES = re.compile(r"runs/[0-9a-f]{32}(\.part-[0-9]+)?\.jsonl|keys/records\.jsonl|proofs/records\.json"
                    r"|checkpoints/(registry-)?[0-9]+\.note|rekor/[0-9]+\.json|tsa/[0-9]+\.tsr|policies/.+"
                    r"|registry/(run-set\.json|records\.jsonl)")
_VERSION = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,2}")
# control characters, and the bidirectional and zero-width format characters that would reorder or hide report text
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_IDENTITY = re.compile(r"[a-z0-9_]+:.+")   # scheme:subject, as run.registered's identity reads
_EOCD, _CEN, _LOC = struct.Struct("<IHHHHIIH"), struct.Struct("<IHHHHHHIIIHHHHHII"), struct.Struct("<IHHHHHIIIHH")
PAGE = "https://cygnux-labs.github.io/Tracekit/verify/"   # the browser verifier of the latest release (RELEASING.md)
_POINTER = re.compile(r"(/([^~/]|~[01])*)+")   # a JSON pointer (RFC 6901) to a field


def _amended(rep, events):
    """ext.amended: the JSON pointers of the fields an LLM gateway changed in a model request before sending it, to show
    the reasoning the request has the model do. The signer writes it on a gateway's request record only, whose content
    digest is of the request as sent; anywhere else, or not a list of pointers, it is a warning."""
    def fields(e):
        v, d = e["ext"].get("amended") if isinstance(e.get("ext"), dict) else None, e.get("data")
        return v if (e.get("type"), e.get("source")) == ("model.exchange", "gateway") and isinstance(d, dict) and \
            d.get("phase") == "request" and isinstance(v, list) and v and all(
                isinstance(p, str) and len(p) <= 256 and _POINTER.fullmatch(p) for p in v) else None
    good, bad = [e for e in events if fields(e)], [e for e in events if not fields(e)]
    n = collections.Counter(p for e in good for p in fields(e))
    rep.check("gateway amendments", not bad, f"gateway amended {len(good)} request(s) to show reasoning"
              + (f" ({', '.join(f'{p}: {c}' for p, c in sorted(n.items())[:8])})" if n else "")
              + "; each record commits to the request as sent",
              [f"seq {e.get('seq')}: ext.amended is not a list of JSON pointers on a gateway's model request"
               for e in bad][:20], warn=True)


_CHANGE = re.compile(r"[a-z0-9_.-]{1,64}")


def _openshell_policy(rep, events):
    """ext.openshell.policy: a change of the sandbox's policy or configuration that OpenShell reported (its name for the
    change, its hash of the policy, who made it; its message committed), an `ext` record the signer writes from the
    OpenShell middleware's OCSF import, that observer's assertion; anything else carrying the name is a warning."""
    def change(e):
        d = e.get("data")
        return d["change"] if (e.get("type"), e.get("source")) == ("ext", "signer") and isinstance(d, dict) and \
            d.get("name") == "openshell.policy" and isinstance(d.get("change"), str) and \
            _CHANGE.fullmatch(d["change"]) and isinstance(d.get("observer"), str) and d["observer"] else None
    good, bad = [e for e in events if change(e)], [e for e in events if not change(e)]
    n = collections.Counter(change(e) for e in good)
    rep.check("openshell policy", not bad, f"OpenShell changed the sandbox policy or configuration {len(good)} time(s)"
              + (f" ({', '.join(f'{c}: {k}' for c, k in sorted(n.items())[:8])})" if n else "")
              + ", as OpenShell reported it",
              [f"seq {e.get('seq')}: ext.openshell.policy is not an OpenShell policy change the signer recorded"
               for e in bad][:20], warn=True)


_WS_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_WS_COMMIT = re.compile(r"hmac-sha256:[0-9a-f]{64}")
_WS_HEAD = re.compile(r"(?:[0-9a-f]{40}|\(initial\))")   # the repository HEAD the hook's look saw (format 1.9, optional)
_WS_OPS = ("created", "modified", "deleted")
MAX_WORKSPACE_CHANGES = 200   # the changes one workspace.effect record lists; `more` counts the rest


def _workspace_shape(e):
    """The changes of `e` when it is a workspace.effect record as the signer writes it (SignerService._observe_workspace):
    an `ext` record, source signer, with the hook's tool_call_id, source `hook`, scan git or walk, up to
    MAX_WORKSPACE_CHANGES changes {op, path_commitment, size, digest_commitment?}, more, truncated, elapsed_ms and the
    salt_id; else None."""
    d = e.get("data")
    if not (e.get("type") == "ext" and e.get("source") == "signer" and isinstance(d, dict)
            and d.get("name") == "workspace.effect" and isinstance(d.get("tool_call_id"), str)
            and _WS_ID.fullmatch(d["tool_call_id"]) and d.get("source") == "hook" and d.get("scan") in ("git", "walk")
            and isinstance(d.get("changes"), list) and len(d["changes"]) <= MAX_WORKSPACE_CHANGES
            and isinstance(d.get("salt_id"), str) and type(d.get("truncated")) is bool
            and all(type(d.get(k)) is int and d[k] >= 0 for k in ("more", "elapsed_ms"))
            and ("head" not in d or isinstance(d["head"], str) and _WS_HEAD.fullmatch(d["head"]))):
        return None
    for c in d["changes"]:
        if not (isinstance(c, dict) and set(c) <= {"op", "path_commitment", "size", "digest_commitment"}
                and c.get("op") in _WS_OPS and isinstance(c.get("path_commitment"), str)
                and _WS_COMMIT.fullmatch(c["path_commitment"]) and type(c.get("size")) is int and c["size"] >= 0
                and ("digest_commitment" not in c or isinstance(c["digest_commitment"], str)
                     and _WS_COMMIT.fullmatch(c["digest_commitment"]))):
            return None
    return d["changes"]


def _workspace_effect(rep, events):
    """ext.workspace.effect (1.9.0): what the hook saw change on disk around a tool call, the paths and file contents as
    salted commitments. It is the hook's report, which the agent's own process can influence (source `hook`), signed
    into the run by the signer: a record in any other shape is a warning."""
    good = [(e, _workspace_shape(e)) for e in events]
    bad = [e for e, c in good if c is None]
    good = [(e, c) for e, c in good if c is not None]
    n = sum(len(c) + e["data"]["more"] for e, c in good)
    def line(e, c):
        d, by_op = e["data"], collections.Counter(x["op"] for x in c)
        return (f"{len(c) + d['more']} file(s) around call {d['tool_call_id']} (" + ", ".join(
            f"{by_op[o]} {o}" for o in _WS_OPS) + ("; scan cut short" if d["truncated"] else "") + ")")
    rep.check("workspace effects", not bad,
              f"the hook saw {n} file(s) change around {len(good)} call(s): " + "; ".join(line(e, c) for e, c in good[:3])
              + ("; ..." if len(good) > 3 else "") + ". Paths and files are salted commitments; this is the hook's report",
              [f"seq {e.get('seq')}: ext.workspace.effect is not a workspace effect the signer writes"
               for e in bad][:20], warn=True)


def _harness_shape(e):
    """The record `e` as the signer writes approval.harness (SignerService._complete): an `ext` record, source signer,
    with the call's tool_call_id, source `hook`, the app's name, via `prompt` and whether the record stands in place of
    the call's executed_against_policy gap; its data, else None."""
    d = e.get("data")
    if e.get("type") == "ext" and e.get("source") == "signer" and isinstance(d, dict) and d.get("name") == "approval.harness" \
            and isinstance(d.get("tool_call_id"), str) and _WS_ID.fullmatch(d["tool_call_id"]) and d.get("source") == "hook" \
            and isinstance(d.get("harness"), str) and 1 <= len(d["harness"]) <= 64 and d.get("via") == "prompt" \
            and type(d.get("in_place_of_gap")) is bool:
        return d


def _otel_shape(e):
    """Whether `e` carries ext.otel as the OTLP import signer writes it (tracekit.signer.otel)."""
    got = otel_agents.info(e) if isinstance(e.get("span_id"), str) else None
    if got is None:
        return None
    kind, d = got
    if kind == "call":
        if e.get("type") not in ("tool.call", "model.exchange") or e.get("source") != "import":
            return None
        ext = e.get("ext")
        if not isinstance(ext, dict) or otel_agents.EXT not in ext:
            return "call" if not d.get("parent_span_id") else None
        ot = ext[otel_agents.EXT]
        if not isinstance(ot, dict) or set(ot) - {"parent"}:
            return None
        p = ot.get("parent")
        return "call" if p is None or otel_agents.span_id_ok(p) else None
    if kind == "agent":
        if e.get("type") != "ext" or e.get("source") != "import" or not isinstance(d.get("agent"), str) or not d["agent"]:
            return None
        op = d.get("operation")
        if op not in ("invoke_agent", "create_agent", "agent") or len(d["agent"]) > 128:
            return None
        p = d.get("parent_span_id")
        if p is not None and not otel_agents.span_id_ok(p):
            return None
        aid = d.get("agent_id")
        if aid is not None and (not isinstance(aid, str) or not aid or len(aid) > 128):
            return None
        return "agent"
    if kind == "link":
        if e.get("type") != "ext" or e.get("source") != "import":
            return None
        p = d.get("parent_span_id", False)   # null for a root span; the key is always there
        return "link" if p is None or otel_agents.span_id_ok(p) else None
    return None


def _otel(rep, events):
    """ext.otel (1.9.0): what an OTLP import records of a trace's agent tree. It is the application's report (T3), not
    checked for truth; a record in any other shape is a warning."""
    good = [(e, _otel_shape(e)) for e in events]
    bad = [e for e, s in good if s is None]
    good = [(e, s) for e, s in good if s]
    n = collections.Counter(s for _, s in good)
    rep.check("otel import", not bad,
              f"{len(good)} record(s) carry ext.otel ({n.get('agent', 0)} agent, {n.get('link', 0)} link, "
              f"{n.get('call', 0)} call parent): the application's report of its span tree, not checked for truth",
              [f"seq {e.get('seq')}: ext.otel is not an OpenTelemetry import the signer records" for e in bad][:20],
              warn=True)


def _approval_harness(rep, events):
    """ext.approval.harness (1.9.0): the app's word that its own prompt allowed a call the policy held. It is never a
    Tracekit approval: no approval accounting reads it. Where `in_place_of_gap` is true the signer wrote it instead of the
    call's executed_against_policy gap (a same-user signer); a record in any other shape is a warning."""
    good = [d for d in map(_harness_shape, events) if d]
    bad = [e for e in events if not _harness_shape(e)]
    apps = ", ".join(sorted({d["harness"] for d in good}))
    rep.check("app approvals", not bad,
              f"{len(good)} held call(s) ran after the person allowed them in the app's own prompt ({apps or 'none'}); "
              f"{sum(d['in_place_of_gap'] for d in good)} of them without a gap record. The app's word, not a Tracekit "
              "approval",
              [f"seq {e.get('seq')}: ext.approval.harness is not an app approval the signer writes" for e in bad][:20],
              warn=True)


def _constraint_lifted(rep, events):
    """ext.constraint.lifted (1.9.0): a later prompt of the person ended a live constraint, as the hook reported it
    (SignerService._constraint_lift). Each names a constraint.added of its run of the same kind (constraint_seq), lifted
    once, and cites the person's prompt: a trusted input.observed of a UserPromptSubmit in its run, after that
    constraint and before the lift (`events` holds both kinds too). Client-reported, so the agent's own process could
    have sent one: TK-X204 reads lifts from the prompts, not from this record. Any other shape is a warning."""
    by = {(e.get("run_id"), e.get("run_seq")): e for e in events if e.get("type") in ("constraint.added",
                                                                                     "input.observed")}
    lifts = [e for e in events if e.get("type") == "ext" and (e.get("data") or {}).get("name") == "constraint.lifted"]
    seen, bad = set(), []
    for e in lifts:
        d, at = e.get("data"), e.get("run_seq")
        if not (_sp_int(d.get("constraint_seq")) and _sp_int(d.get("cites"))):   # no bool or list; 2.0 as TypeScript
            bad.append(e)
            continue
        added = by.get((e.get("run_id"), d.get("constraint_seq")))
        said = by.get((e.get("run_id"), d.get("cites")))
        ok = added is not None and added.get("type") == "constraint.added" \
            and (added.get("data") or {}).get("kind") == d.get("kind") and said is not None \
            and said.get("type") == "input.observed" and (said.get("data") or {}).get("trust") == "trusted" \
            and isinstance((said.get("data") or {}).get("source"), str) \
            and said["data"]["source"].endswith(":UserPromptSubmit") \
            and _sp_int(at) and added["run_seq"] < said["run_seq"] < at \
            and (e.get("run_id"), d.get("constraint_seq")) not in seen
        seen.add((e.get("run_id"), d.get("constraint_seq")))
        if not ok:
            bad.append(e)
    rep.check("constraint lifts", not bad,
              f"{len(lifts) - len(bad)} live constraint(s) lifted by a later prompt of the person, as their client "
              "reported it",
              [f"seq {e.get('seq')}: ext.constraint.lifted names no earlier constraint of its run with a person's "
               "prompt between them" for e in bad][:20], warn=True)


_SP_INTEGRITY = re.compile(r"ok|seal bad|(?:truncated|edited) at \d+")
_SP_COMMIT = re.compile(r"hmac-sha256:[0-9a-f]{64}")
_SP_TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")


def _sp_int(v, low=0):
    """A whole number >= `low`: an int, or a finite float with a whole value (`10.0` signs the same canonical bytes as 10,
    and the TypeScript verifier cannot tell them apart)."""
    return (type(v) is int or type(v) is float and math.isfinite(v) and v == int(v)) and v >= low


def _sp_ts(v):
    return v is None or isinstance(v, str) and bool(_SP_TS.fullmatch(v))


def _spool_shape(e):
    """`e`'s data when it is a spool.window or spool.event record as the signer writes it (SignerService._spool): an `ext`
    record, source signer, the hook's word (`source: hook`) and the fields of its kind; else None."""
    d = e.get("data")
    if not (e.get("type") == "ext" and e.get("source") == "signer" and isinstance(d, dict) and d.get("source") == "hook"
            and isinstance(d.get("salt_id") if d.get("name") == "spool.event" else "", str)):
        return None
    if d["name"] == "spool.window":
        ok = (isinstance(d.get("agent"), str) and isinstance(d.get("spooled_under"), str)
              and _WS_ID.fullmatch(d["spooled_under"]) and (d.get("first") is None or _sp_int(d["first"]))
              and all(_sp_int(d.get(k)) for k in ("lines", "next", "epoch", "sealed", "missed_events", "duplicates",
                                                   "outside_bound", "dropped"))
              and _sp_int(d.get("base"), -1) and type(d.get("last")) is bool and _sp_ts(d.get("from_ts")) and _sp_ts(d.get("to_ts"))
              and (d.get("gap_seq") is None or _sp_int(d["gap_seq"])) and isinstance(d.get("integrity"), str)
              and bool(_SP_INTEGRITY.fullmatch(d["integrity"])) and _sp_ts(d.get("signer_up_since")))
    elif d["name"] == "spool.event":
        ok = (_sp_int(d.get("window_seq")) and _sp_int(d.get("i")) and _sp_ts(d.get("ts")) and d.get("event") in
              ("pre", "post", "observe") and d.get("mac") in ("ok", "bad")
              and ("tool_call_id" not in d or isinstance(d["tool_call_id"], str) and _WS_ID.fullmatch(d["tool_call_id"]))
              and d.get("decision", "allowed") in ("allowed", "blocked", "asked")
              and d.get("status", "ok") in ("ok", "error") and all(
                  d.get(k) is None or _sp_int(d[k]) for k in ("client_seq",)) and (d.get("events") is None
                                                                                       or _sp_int(d["events"], 2))
              and all(k not in d or isinstance(d[k], str) and _SP_COMMIT.fullmatch(d[k])
                      for k in ("args_commitment", "result_commitment", "value_commitment"))
              and all(d.get(k) in (None, True) for k in ("prompted", "differs", "late"))
              and (d["event"] != "pre" or "decision" in d and "tool_call_id" in d)
              and (d["event"] != "post" or "status" in d and "tool_call_id" in d)
              and (d["event"] != "observe" or isinstance(d.get("input_source"), str)))
    else:
        ok = False
    return {k: int(v) if type(v) is float else v for k, v in d.items()} if ok else None   # (a whole float reads as its int)


def _spool_records(rep, events):
    """ext.spool.window and ext.spool.event (1.9.0): the hook's account of the calls it kept while the signer was down,
    which the signer wrote after the client_counter_gap the missing client_seq values made. The agent's own process can
    influence it (source `hook`), so it is the hook's word, never a decision or a result. Each window names the gap it
    comes with (a capture.gap earlier in its run, `events` holds them too), and its lines number the window's events;
    an epoch's windows (a flush's, from the first outage's lines to the last call) together, with the events past the
    hook's caps, hold what its gaps counted missed. A warning for a
    record in another shape, an integrity that isn't ok, a line whose MAC failed or that differs from the event the run
    recorded at its client_seq, a time outside the window's bound, a window with no gap (but a late result's, or a
    spool sent again that wrote and counted nothing), a window
    whose lines aren't the number it says, gaps whose windows don't add up to their count, any events the hook left
    undescribed (whether a cap was reached is the hook's word, so each such window warns), a signer that was running
    when the window began, a window whose seal counts fewer lines than the spool had reached, and a spool whose seal
    counts more lines than the windows hold."""
    windows, lines, bad, problems = [], [], [], []
    for e in events:
        if e.get("type") == "ext" and isinstance((e.get("data") or {}).get("name"), str) \
                and e["data"]["name"].startswith("spool."):
            d = _spool_shape(e)
            if d is None:
                bad.append(e)
            else:
                (windows if d["name"] == "spool.window" else lines).append((e, d))
    gaps = {(g.get("run_id"), g.get("run_seq")): g for g in events
            if g.get("type") == "capture.gap" and (g.get("data") or {}).get("kind") == "client_counter_gap"}
    own = {}
    for e, d in lines:
        own.setdefault((e.get("run_id"), d["window_seq"]), []).append(d)
    sealed, nxt, by_epoch = {}, {}, {}
    weight = lambda x: 0 if x.get("late") or x.get("differs") else x.get("events", 1)   # noqa: E731
    for e, d in windows:
        at, run = f"seq {e.get('seq')}", e.get("run_id")
        mine = own.get((run, e.get("run_seq")), [])
        gap = gaps.get((run, d["gap_seq"])) if d["gap_seq"] is not None else None
        if d["integrity"] != "ok":
            problems.append(f"{at}: the hook's account says {d['integrity']}")
        if d["outside_bound"]:
            problems.append(f"{at}: {d['outside_bound']} line(s) are timed outside the window the signer's own records bound")
        if d["gap_seq"] is None:   # a result that came after the signer was back (of a call already kept), or a spool
            # sent again (nothing written, nothing counted), needs none
            if not (d["lines"] == 0 and d["dropped"] == 0) and (not mine or not all(x.get("late") for x in mine)):
                problems.append(f"{at}: the window has no client_counter_gap before it")
        elif gap is None or gap["run_seq"] >= e.get("run_seq", 0):
            problems.append(f"{at}: the window has no client_counter_gap before it")
        else:
            by_epoch.setdefault((run, d["spooled_under"], d["epoch"]), []).append((at, d, mine))
        if d["dropped"]:
            problems.append(f"{at}: {d['dropped']} event(s) of this outage aren't in the record: the hook left them "
                            "undescribed (it keeps at most 1,000 lines or 8 MiB unsent; that a cap was reached is the "
                            "hook's word)")
        if d["sealed"] < d["next"]:
            problems.append(f"{at}: the seal counts {d['sealed']} line(s), fewer than the {d['next']} the spool had reached")
        if len(mine) != d["lines"]:
            problems.append(f"{at}: the window says {d['lines']} line(s), the run holds {len(mine)}")
        if d["signer_up_since"] and d["from_ts"] and d["signer_up_since"] <= d["from_ts"]:
            problems.append(f"{at}: the signer was already running when the window began: the hook couldn't reach it, "
                            "or this account isn't what it says")
        key = (run, d["spooled_under"])
        sealed[key], nxt[key] = max(sealed.get(key, 0), d["sealed"]), max(nxt.get(key, 0), d["next"])
    for (run, _, _), ws in by_epoch.items():   # an epoch's windows, together, hold what its gaps counted missed (one gap; more
        # when a second outage cut the flush: its first outage's lines then come in a window of the later gap)
        miss = [gaps[(run, g)]["data"].get("missed_events") for g in sorted({d["gap_seq"] for _, d, _ in ws})]
        counted = sum(int(m) for m in miss) if all(_sp_int(m) for m in miss) else None
        held = sum(weight(x) for _, _, mine in ws for x in mine) + sum(d["dropped"] for _, d, _ in ws)
        if counted != held:
            problems.append(f"{ws[0][0]}: the gap counts {counted} missed event(s), the account {held}")
    problems += [f"seq {e.get('seq')}: a line differs from the event the run recorded at its client_seq"
                 for e, d in lines if d.get("differs")]
    problems += [f"seq {e.get('seq')}: a line's MAC failed: the line was edited after the hook wrote it"
                 for e, d in lines if d["mac"] == "bad"]
    problems += [f"run {k[0]}: the spool for {k[1]} holds {n} of {sealed[k]} line(s) its seal counts"
                 for k, n in nxt.items() if n < sealed[k]]
    problems += [f"seq {e.get('seq')}: ext.{e['data']['name']} is not a record the signer writes" for e in bad]
    rep.check("signer outages", not problems,
              f"the hook's account of signer outages: {len(windows)} window(s), "
              f"{sum(x.get('events', 1) for _, x in lines)} event(s); the signer signed them after the gap, the hook's "
              "word and not a decision or a result", problems[:20], warn=True)


# a Tracekit Box engine, as verify names what its box is (tracekit.signer.service.ENGINES)
ENGINES = {"firecracker": "micro-VM"}
BOXED = "PROOF AGAINST THE BOXED AGENT"
DOORS = "the box's doors (its connections and file writes)"
_BOX_ID, _SHA256 = re.compile(r"[A-Za-z0-9._:-]{1,128}"), re.compile(r"sha256:[0-9a-f]{64}")


def _box_label(e):
    """Whether `e` carries ext.box as the signer writes it: on run.registered only, {id, image_digest, allow, engine,
    channel?}, under a Box daemon's identity (a uid): its box run, or with parent_run a run of its box's agent
    channel."""
    v, d = e["ext"].get("box") if isinstance(e.get("ext"), dict) else None, e.get("data")
    i = d.get("identity") if isinstance(d, dict) else None
    return e.get("type") == "run.registered" and isinstance(v, dict) and isinstance(i, dict) \
        and i.get("scheme") == "uid" and {"id", "image_digest", "allow", "engine"} <= set(v) \
        and set(v) <= {"id", "image_digest", "allow", "engine", "channel"} and isinstance(v["id"], str) \
        and bool(_BOX_ID.fullmatch(v["id"])) and isinstance(v["image_digest"], str) \
        and bool(_SHA256.fullmatch(v["image_digest"])) and isinstance(v["allow"], list) \
        and all(isinstance(a, str) for a in v["allow"]) and isinstance(v["engine"], str) and v["engine"] in ENGINES \
        and v.get("channel", "agent") == "agent"


def _box(rep, events):
    """ext.box: the label of a Tracekit Box box's run (its daemon's account of the box, with the engine from the
    signer's own config) and of each run its agent channel registered (a copy, with parent_run). The signing key was
    outside that box, so the runs are proof against the agent in it, and no more: an agent run's records are its own
    account, the box's doors held it, and anything running as the daemon's or the signer's user on the host is outside
    the claim. Anywhere else, or in another shape, a warning and no claim. Only the bundle's own runs are claimed for
    (rep.firsts: the seqs of their first records): a run-set's records of other runs (`pointed`) carry their labels
    too. rep.boxed: the runs claimed for and the lines tracekit.verify.summary prints for them in place of the general
    claim (with a label the signer never writes: every run, and none is claimed for)."""
    firsts = getattr(rep, "firsts", None)
    bad = [e for e in events if not _box_label(e)]
    if bad:
        rep.boxed = (len(events) if firsts is None else len(firsts), [
            "NOT SHOWN: a record carries a box label the signer never writes, so nothing is claimed about who could "
            "reach the signing key."])
        rep.check("boxed agent", False, f"{len(bad)} record(s) carry ext.box where or how the signer never writes it: "
                  "no proof against a boxed agent", [f"seq {e.get('seq')}: ext.box is not a box's label on its "
                                                     "run.registered" for e in bad][:20], warn=True)
        return
    good = [e for e in events if firsts is None or e.get("seq") in firsts]
    if not good:   # labels of runs this bundle doesn't hold
        return
    one, agent = len(good) == 1, any("parent_run" in e["data"] for e in good)
    lines = [f"{BOXED} ({', '.join(sorted({ENGINES[e['ext']['box']['engine']] for e in good}))}): the signing key was "
             f"outside its box for {'this run' if one else f'these {len(good)} runs'}.",
             f"This run's records are the agent's own account of its calls; {DOORS} are the record of what it could do."
             if one and agent else f"This run's records are {DOORS}, as the Box daemon recorded them." if one else
             f"In these runs, the agent's records are its own account of its calls; {DOORS} are the record of what it "
             "could do.",
             "Before you run anything the box wrote, review it: code you run on this machine can reach the key.",
             *(f"anchored by {a}" for a in getattr(rep, "anchored", ()))]
    rep.boxed = (len(good), lines)
    rep.check("boxed agent", True, lines[0], lines[1:])


_GRANT_KEYS = {"name", "id", "grant", "tools", "limits", "used", "self_approved", "first", "description"}


def _grant_issued(e):
    """Why `e` is not an intent.grant record as the signer writes one (SignerService._grant_issue), or None: a PCM grant
    of an intent this verifier knows, issued by a person for this very run and tenant, never passed on, its id its
    hash's; caveats and limits a grant may have, an expiry within 24 h of its issue (grants.problems); and its totals
    those of no call, or of the held call it was issued from (`first`), which must be within it."""
    d = e.get("data")
    if e.get("source") != "signer" or not isinstance(d, dict) or not set(d) <= _GRANT_KEYS \
            or not isinstance(d.get("id"), str) or not isinstance(d.get("used"), list) \
            or not all(type(u) is int for u in d["used"]) \
            or not isinstance(d.get("grant"), dict) or rpc_schema.validate(rpc_schema.PCM_GRANT, d["grant"]) \
            or rpc_schema.validate(rpc_schema._LIMITS, d.get("limits")) or type(d.get("self_approved")) is not bool:
        return "an intent.grant record that is not as the signer writes one"
    g, intent = d["grant"], grants.REFS.get(d["grant"]["intent"])
    if intent is None:
        return f"a grant of intent {g['intent'][:80]}, which this verifier doesn't know"
    if d["id"] != grants.grant_id(g):
        return f"grant {str(d['id'])[:24]} is not its grant's id ({grants.grant_id(g)})"
    if (g["issuer"]["kind"], g["issuer"]["run"], g["issuer"]["tenant"], g["parent"], g["delegable"]) != \
            ("person", e.get("run_id"), e.get("tenant"), None, False):
        return f"grant {d['id']} is not a person's, for this run and tenant, kept to its run"
    bad = grants.problems(intent, g["caveats"], d["limits"], g["expires_at"], g["ts"], tools=d.get("tools"))
    if bad:
        return f"grant {d['id']}: {'; '.join(bad)[:300]}"
    used, f = grants.zero(d["limits"]), d.get("first")
    if f is not None:
        fields = f.get("fields") if isinstance(f, dict) else None
        if not (isinstance(fields, dict) and not pcm.check_args(grants.INTENTS[intent], fields)
                and isinstance(f.get("approval_id"), str) and isinstance(f.get("tool_call_id"), str)):
            return f"grant {d['id']}: its first use is not a held call's"
        used, why = grants.check({"grant": g, "limits": d["limits"], "used": used}, fields, g["ts"])
        if why:
            return f"grant {d['id']} was issued from a held call outside it ({why})"
    if d["used"] != used:
        return f"grant {d['id']} starts with totals {json.dumps(d['used'])[:64]}, not {json.dumps(used)}"
    if "description" in d and not (isinstance(d["description"], str) and len(d["description"]) <= 512):
        return f"grant {d['id']}: its description is not a string of at most 512 characters"
    return None


def _tk_grant(e):
    """Whether `e` is a decision whose rule ids name TK-GRANT: one a grant released, as its ext.grant must say."""
    d = e.get("data")
    return e.get("type") == "policy.decision" and isinstance(d, dict) and isinstance(d.get("rule_ids"), list) \
        and "TK-GRANT" in d["rule_ids"]


def _grants(rep, events):
    """intent.grant, intent.revoked and ext.grant (docs/intent-grants.md): the grants people issued for a run, their
    revocations, and the calls they released. Each grant is checked as _grant_issued says; each released call against
    its grant, as the signer decided it: a policy.decision flagged with TK-GRANT, its grant recorded earlier in the same
    run and not revoked before it, decided before the grant expired, of a tool the grant covers, its fields those of
    the intent (whole numbers where they count) and within every caveat, its totals the previous call's plus its own,
    whole numbers within every limit, and its tier the record's (T2: an executor or gateway decided and ran the call;
    T1: the arguments the harness reported). A release that breaks its grant fails the line, and so does one whose
    grant the bundle doesn't hold earlier in its run, or holds only in a record a signer never writes, a decision
    flagged TK-GRANT without ext.grant, and a tier that isn't the record's: the records are the signer's own word that
    the call was within a person's grant. Any other record in a shape the signer never writes is a warning, as for
    every ext name. `events` also holds the decisions TK-GRANT names (_ext)."""
    live, invalid, bad, broken, issued, selfish, revoked = {}, set(), [], [], 0, 0, 0
    issuers, tiers = set(), collections.Counter()
    for e in sorted(events, key=lambda e: e["seq"] if type(e.get("seq")) is int else -1):
        at, d, run = f"seq {e.get('seq')}", e.get("data"), (e.get("tenant"), e.get("run_id"))
        name = d.get("name") if e.get("type") == "ext" and isinstance(d, dict) else None
        if name == "intent.grant":
            why = _grant_issued(e)
            if why:
                bad.append(f"{at}: {why}")
                if isinstance(d.get("id"), str):   # what it released is released under no valid grant
                    invalid.add((run, d["id"]))
                continue
            live[(run, d["id"])] = {"grant": d["grant"], "tools": d["tools"], "limits": d["limits"], "used": d["used"],
                                    "revoked": False}
            issued, selfish = issued + 1, selfish + d["self_approved"]
            if not d["self_approved"]:
                issuers.add(d["grant"]["issuer"].get("person") or d["grant"]["issuer"]["id"])
        elif name == "intent.revoked":
            g = live.get((run, d.get("id"))) if isinstance(d.get("id"), str) else None
            if e.get("source") != "signer" or g is None or g["revoked"]:
                bad.append(f"{at}: revokes no grant still live in its run")
            else:
                g["revoked"], revoked = True, revoked + 1
        x = e["ext"].get("grant", e) if isinstance(e.get("ext"), dict) else e
        if x is e:
            rules = d.get("rule_ids") if e.get("type") == "policy.decision" and isinstance(d, dict) else None
            if isinstance(rules, list) and "TK-GRANT" in rules:
                broken.append(f"{at}: a decision flagged TK-GRANT carries no ext.grant: it names no grant it was "
                              "released under")
            continue
        g = live.get((run, x["id"])) if isinstance(x, dict) and isinstance(x.get("id"), str) else None
        intent = g and grants.REFS[g["grant"]["intent"]]
        ok = e.get("type") == "policy.decision" and isinstance(d, dict) and d.get("decision") == "flag" \
            and isinstance(d.get("rule_ids"), list) and "TK-GRANT" in d["rule_ids"] and isinstance(x, dict) \
            and set(x) == {"id", "fields", "used", "tier"}
        errs = ok and g and (["not an object"] if not isinstance(x["fields"], dict) else
                      pcm.check_args(grants.INTENTS[intent], x["fields"]))
        if not ok:
            bad.append(f"{at}: ext.grant is not on a decision a grant released, as the signer writes it")
        elif g is None and (run, x["id"] if isinstance(x.get("id"), str) else None) in invalid:
            broken.append(f"{at}: released under grant {x['id'][:24]}, whose record is not as the signer writes one")
        elif g is None:
            broken.append(f"{at}: names grant {str(x['id'])[:24]}, which this bundle doesn't hold earlier in the run "
                          "(export the whole run to check it)")
        elif errs:
            broken.append(f"{at}: the fields it records are not a {intent} call's ({errs[0][:120]})")
        elif d.get("tool") not in g["tools"]:
            broken.append(f"{at}: released a call of {json.dumps(d.get('tool'))[:64]}, a tool grant {x['id']} doesn't "
                          "cover")
        else:
            used, why = grants.check(g, x["fields"], e.get("ts") or "")
            if why:
                broken.append(f"{at}: released a call the grant holds ({why})")
            elif not (isinstance(x["used"], list) and all(type(u) is int for u in x["used"]) and x["used"] == used):
                broken.append(f"{at}: records totals {json.dumps(x['used'])[:64]}, not {json.dumps(used)}")
            elif x["tier"] != ("T2" if e.get("tier") == "T2" else "T1"):
                broken.append(f"{at}: says tier {str(x['tier'])[:8]}, the record {e.get('tier') or 'T1'}")
            else:
                g["used"] = used
                tiers[x["tier"]] += 1
    rep.check("intent grants", not (bad or broken),
              f"{issued} grant(s)" + (f" by {', '.join(sorted(issuers))[:200]}" if issuers else "")
              + (f" ({selfish} self-approved: issued by the run's own user, which the agent can be)" if selfish else "")
              + (f", {revoked} revoked" if revoked else "") + f"; {sum(tiers.values())} call(s) released within them "
              f"({tiers['T2']} at T2, decided and run by an executor or gateway; {tiers['T1']} at T1, on the arguments "
              "the harness reported), each re-checked against its grant and its running totals",
              (broken + bad)[:20], warn=not broken)


def _approval_decision(rep, events):
    """ext.approval.decision (1.8.0): each approval.consumed names a policy.decision of its own run, tool_call_id and
    attempt that comes before it. The signer writes the decision it checked the approval's use against; a verifier
    can check the reference without trusting the name (a used decision that the bundle doesn't hold is a warning)."""
    decisions = {}
    for e in events:
        d = e.get("data") or {}
        if e.get("type") == "policy.decision" and isinstance(d.get("decision_id"), str):
            decisions.setdefault((e.get("run_id"), d["decision_id"]), []).append(e)
    n, bad = 0, []
    for e in events:
        if "approval.decision" not in ext_names(e):
            continue
        n += 1
        if e.get("type") != "approval.consumed":
            bad.append(e.get("seq"))
            continue
        did = (e.get("ext") or {}).get("approval.decision") if isinstance(e.get("ext"), dict) else None
        if not isinstance(did, str):
            bad.append(e.get("seq"))
            continue
        before = [d for d in decisions.get((e.get("run_id"), did), ()) if d.get("run_seq", 0) < e.get("run_seq", 0)]
        if not any((d.get("tool_call_id") or (d.get("data") or {}).get("tool_use_id")) == e.get("tool_call_id")
                   and d.get("attempt", 0) == e.get("attempt", 0) for d in before):
            bad.append(e.get("seq"))
    if n:
        rep.check("approval decision", not bad,
                  f"{n} record(s) name a policy.decision of their run, call id and attempt before them"
                  if not bad else
                  f"the record(s) at seq {', '.join(str(s) for s in bad[:5])} carry ext.approval.decision without "
                  "naming a policy.decision of their run, call id and attempt before it", warn=True)


# the ext names this verifier interprets (bundle_v2.VERSIONS rows' "ext"): name -> check(rep, the events carrying it),
# whose lines are its own: every other line of the report reads the same without them (format-v2.md §9). Names that
# share a check are read together, once: a grant, its revocation and the calls it released
EXT_CHECKS = {"amended": _amended, "openshell.policy": _openshell_policy, "box": _box, "approval.decision":
              _approval_decision, "intent.grant": _grants, "intent.revoked": _grants, "grant": _grants,
              "workspace.effect": _workspace_effect, "approval.harness": _approval_harness,
              "spool.window": _spool_records, "spool.event": _spool_records, "otel": _otel,
              "constraint.lifted": _constraint_lifted}
MAX_UNREAD = 20   # `not interpreted` lines, one per ext name; the rest on one line
RUN_PROBLEMS = 20   # a run's problems past which its later records go unchecked: forged records cost a verifier little


class Unusable(ValueError):
    pass


class Damaged(Unusable):
    """The file isn't a zip, has no manifest, or an entry whose bytes don't inflate or don't match its CRC-32: the report
    says the bundle file is damaged."""


def _layout(f):
    """The entries of the one zip layout §9 accepts, in order: (name bytes, local offset, compressed size, size, CRC,
    method). The end record ends the file; the central directory sits between the last entry and it; the entries are
    contiguous from offset 0, each local header repeating its central entry; no zip64, comment, extra field or
    general-purpose flag."""
    f.seek(0, 2)
    size = f.tell()
    if size < 22:
        raise Damaged("not a zip file")
    f.seek(size - 22)
    sig, disk, cd_disk, here, count, cd_size, cd_off, comment = _EOCD.unpack(f.read(22))
    if sig != 0x06054b50:
        raise Damaged("not a zip file, or bytes after its end record")
    if disk or cd_disk or here != count or comment or cd_off + cd_size != size - 22:
        raise Unusable("not the canonical zip layout: end record")
    if count > MAX_ENTRIES:
        raise Unusable("too many entries")
    f.seek(cd_off)
    cd, entries, at = f.read(cd_size), [], 0
    while at < cd_size:
        if at + 46 > cd_size:
            raise Unusable("truncated zip")
        sig, _, _, flags, method, _, _, crc, csize, usize, n, extra, comment, _, _, _, off = _CEN.unpack_from(cd, at)
        if sig != 0x02014b50 or extra or comment or at + 46 + n > cd_size:
            raise Unusable("bad central directory entry")
        entries.append((cd[at + 46:at + 46 + n], off, csize, usize, crc, method, flags))
        at += 46 + n
    if len(entries) != count:
        raise Unusable("not the canonical zip layout: entry count")
    pos = 0
    for raw, off, csize, usize, crc, method, flags in entries:
        n = raw.decode("cp437")[:80]
        if 0xffffffff in (off, csize, usize):
            raise Unusable("zip64 is not supported")
        if method not in (0, 8) or method == 0 and csize != usize:
            raise Unusable(f"{n!r}: compression method {method} (only stored and deflate)")
        if flags & 1:
            raise Unusable(f"{n!r} is encrypted")
        if flags:
            raise Unusable(f"{n!r}: general-purpose flags {flags:#x}")
        if off != pos:
            raise Unusable(f"not the canonical zip layout: {n!r} does not follow the entry before it")
        f.seek(off)
        h = f.read(30 + len(raw))
        loc = _LOC.unpack_from(h) if len(h) == 30 + len(raw) else ()
        if h[30:] != raw or (*loc[:1], *loc[2:4], *loc[6:]) != (0x04034b50, flags, method, crc, csize, usize, len(raw), 0):
            raise Unusable(f"bad local header for {n!r}")
        pos = off + 30 + len(raw) + csize
    if pos != cd_off:
        raise Unusable("not the canonical zip layout: bytes before the central directory")
    return [e[:6] for e in entries]


def read_zip(path):
    """{name: bytes} of a zip in the layout of §9 (`_layout`), read entry by entry under count and size caps: each entry
    inflated up to one byte past its stated size, so one whose stream holds more doesn't match it. Refuses names that
    could escape a directory, symlinks and duplicate entries. `path`: a path or a binary file."""
    files, total = {}, 0
    with open(path, "rb") if isinstance(path, (str, bytes, os.PathLike)) else contextlib.nullcontext(path) as f:
        entries = _layout(f)
        with zipfile.ZipFile(f) as z:
            infos = z.infolist()
            if [(i.filename.encode("cp437"), i.header_offset, i.compress_size, i.file_size, i.CRC, i.compress_type)
                    for i in infos] != entries:
                raise Unusable("not the canonical zip layout: central directory")
            for i, (raw, off, csize, usize, crc, method) in zip(infos, entries):
                n = i.filename
                if not _NAME.fullmatch(n) or any(set(p) == {"."} for p in n.split("/")):
                    raise Unusable(f"bad entry name {n[:80]!r}")
                if n in files:
                    raise Unusable(f"duplicate entry {n}")
                if (i.external_attr >> 16) & 0o170000 == 0o120000:
                    raise Unusable(f"symlink entry {n}")
                cap = min(MAX_ENTRY, MAX_TOTAL - total)
                limit = min(usize, cap) + 1
                f.seek(off + 30 + len(raw))
                if method == 0:
                    data = f.read(min(csize, limit))
                else:   # read in pieces, as zipfile did: a long stream that inflates to little costs no memory
                    inflate, data, left = zlib.decompressobj(-15), bytearray(), csize
                    while left and len(data) < limit and not inflate.eof:
                        piece = f.read(min(left, 1 << 20))
                        left -= len(piece)
                        data += inflate.decompress(piece, limit - len(data))
                    if len(data) < limit and not inflate.eof:
                        raise Damaged(f"{n} does not inflate")
                    data = bytes(data)
                if len(data) > cap:
                    raise Unusable(f"{n} is larger than the bundle limits")
                if zlib.crc32(data) != crc:   # first, as zipfile reported it
                    raise Damaged(f"Bad CRC-32 for file {n!r}")
                if len(data) != usize:
                    raise Unusable(f"{n}: {len(data)} bytes, not the {usize} its entry says")
                files[n], total = data, total + len(data)
    return files


def load_trust(path):
    with open(path, "rb") as f:
        t = loads_strict(f.read(MAX_LINE))
    r = t.get("rekor", {}) if isinstance(t, dict) else None
    ok = (isinstance(t, dict) and set(t) <= {"logs", "witnesses", "algs", "witnesses_required", "rekor", "monitors",
                                             "issuers", "analyzers", "policies"}
          and isinstance(r, dict) and (not r or set(r) == {"trusted_root", "publishing_key", "class"}
                                       and isinstance(r["trusted_root"], dict) and isinstance(r["publishing_key"], str)
                                       and r["class"] in CLASSES)
          and isinstance(t.get("logs"), list) and t["logs"] and all(isinstance(k, str) for k in t["logs"])
          and isinstance(t.get("witnesses", []), list)
          and all(isinstance(w, dict) and set(w) == {"vkey", "class"} and isinstance(w["vkey"], str)
                  and w["class"] in CLASSES for w in t.get("witnesses", []))
          and isinstance(t.get("algs"), list) and t["algs"] and all(isinstance(a, str) for a in t["algs"])
          and type(t.get("witnesses_required", 0)) is int and t.get("witnesses_required", 0) >= 0
          and isinstance(t.get("monitors", []), list)
          and all(isinstance(m, dict) and set(m) == {"vkey", "class", "max_age_s"} and isinstance(m["vkey"], str)
                  and m["class"] in CLASSES and type(m["max_age_s"]) is int and m["max_age_s"] > 0
                  for m in t.get("monitors", []))
          and isinstance(t.get("issuers", []), list)
          and all(isinstance(i, dict) and set(i) == {"vkey", "issuance_log_vkey"}
                  and all(isinstance(v, str) for v in i.values()) for i in t.get("issuers", []))
          and isinstance(t.get("analyzers", []), list)
          and all(isinstance(a, str) and _IDENTITY.fullmatch(a) for a in t.get("analyzers", []))
          and isinstance(t.get("policies", []), list) and all(isinstance(p, str) for p in t.get("policies", [])))
    if not ok:
        raise ValueError(f"{path}: not a v2 trust config (logs, witnesses, algs, witnesses_required, rekor, monitors, "
                         "issuers, analyzers, policies)")
    known = {}   # policies: the text of each compiled policy the verifier knows, by its policy_hash
    for text in t.get("policies", []):
        data = text.encode("utf-8", "surrogatepass")
        if not isinstance(loads_strict(data), dict):
            raise ValueError(f"{path}: a policies entry is not a compiled policy (a JSON object's text)")
        known["sha256:" + hashlib.sha256(data).hexdigest()] = data
    for k in (t["logs"] + [w["vkey"] for w in t.get("witnesses", [])] + [m["vkey"] for m in t.get("monitors", [])]
              + [v for i in t.get("issuers", []) for v in i.values()]):
        try:
            checkpoint.parse_vkey(k)
        except checkpoint.NoteError as e:
            raise ValueError(f"pinned key {k[:80]!r} is not a vkey: {e}") from None
    for k in t["logs"]:   # a log key named after another key's fingerprint pins nothing a note could be signed under
        name, _, type_, public = checkpoint.parse_vkey(k)
        if type_ == checkpoint.ED25519 and checkpoint.names_other_key(name, public):
            raise ValueError(f"pinned log key {name} is named after another key: a key-derived origin is "
                             "tracekit.local/k + the SHA-256 of the key it names")
    checkpoint.check_witnesses([w["vkey"] for w in t.get("witnesses", [])])
    classes = {}
    for w in t.get("witnesses", []):
        if classes.setdefault(w["vkey"], w["class"]) != w["class"]:
            raise ValueError(f"trust pins witness {w['vkey'].split('+')[0]} with two classes ({classes[w['vkey']]}, "
                             f"{w['class']}); a witness has one class: list it once, with the class you give it")
    return {"witnesses": [], "witnesses_required": 0, "monitors": [], "issuers": [], "analyzers": [], **t,
            "policies": known}


def _jsonl(data, shortest=MIN_RECORD):
    """The JSON texts of a JSON lines file, each line at least `shortest` bytes: checked before any is parsed, so a
    bundle's lines can't outnumber MAX_TOTAL / MIN_RECORD, whatever it unzips to."""
    if data and not data.endswith(b"\n"):
        raise ValueError("a JSON lines file must end in a newline")
    if data.count(b"\n") > MAX_LINES:   # counted before any is parsed: a run of tiny lines costs no memory
        raise ValueError("more lines than the bundle limits")
    lines = data.split(b"\n")[:-1]
    if any(len(line) > MAX_LINE for line in lines):
        raise ValueError("line longer than the bundle limits")
    if any(len(line) < shortest for line in lines):
        raise ValueError("line shorter than a signed record")
    return [loads_strict(line) for line in lines]


def _version(v):
    return tuple(int(x) for x in re.findall(r"[0-9]+", v)[:3])


# the newest bundle format version this verifier reads: its newest VERSIONS row, or its release when that is later (a
# row lands with its checks, before the release that ships it); a bundle needing a later one is UNVERIFIABLE
READS = max(__version__, *VERSIONS, key=_version)


class Memo(set):
    """verify()'s memo for a caller that checks runs as they grow (tracekit view): the record_digests whose signature
    and schema held, and `runs`, of the RUNS_KEPT run files checked last whose records all held and none is a run.final:
    {name: (length, SHA-256 of those bytes, their records' count, SHA-256 of what the records' checks read besides
    them: the key records, trust and revocations)}. A run file that starts with those bytes, under the same keys, has
    only its later records checked (and parsed strictly: the ones before are read with json.loads, which reads bytes
    that loads_strict took the same way), their links to the ones before included; every check of the run as a whole
    runs again."""
    RUNS_KEPT = 64

    def __init__(self):
        super().__init__()
        self.runs = collections.OrderedDict()


def verify(path, trust_path, v1_ledger=None, v1_key=None, monitor_reports=(), revocations=(), memo=None, runs=None):
    """Verify a v2 bundle against the pinned trust config at `trust_path`, with `v1_ledger` (a v1 ledger.jsonl) and
    `v1_key` (its signer.pub) the format bridge into it, with `monitor_reports` (paths) the log's monitoring and with
    `revocations` (paths) the record-key revocations known. `path`: the bundle's path or binary file, or {name: bytes}
    of its files (bundle_v2.bundle: not zipped). `memo`: a set the caller keeps across calls (tracekit view, as a run
    grows): the record_digest of each record whose signature and schema held, so the same record is not checked for them
    again, and as a Memo the runs it checked too; everything else is. `runs`: a dict that gets {run file: its records as
    parsed}. Never raises on a malformed bundle."""
    rep = Report()
    rep.integrity, rep.assurance = "UNUSABLE BUNDLE", "none"
    try:
        trust = load_trust(trust_path)
    except Exception as e:
        rep.integrity = "UNVERIFIABLE (the trust file can't be used)"
        rep.check("trust config", False, f"{e.filename}: {e.strerror}" if isinstance(e, OSError) and e.strerror else
                  f"not valid JSON ({e})" if isinstance(e, StrictJSONError) else str(e))
        return rep, EXIT_BAD
    try:
        files = dict(path) if isinstance(path, dict) else read_zip(path)
        if "manifest.json" not in files:
            raise Damaged("no manifest.json")
        manifest = loads_strict(files.pop("manifest.json"))
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise Unusable(f"format is not {FORMAT}")
        need = manifest.get("verifier_min_version")
        if not (isinstance(need, str) and _VERSION.fullmatch(need)):
            raise Unusable("verifier_min_version is not a version number")
        if _version(need) > _version(READS):
            rep.integrity = f"UNVERIFIABLE (needs tracekit >= {need})"
            rep.check("bundle readable", False, rep.integrity, upgrade(need, path, trust_path))
            return rep, EXIT_BAD
    except Exception as e:
        rep.check("bundle readable", False, "cannot read bundle: " + (
            f"the bundle file is damaged: {e}" if isinstance(e, (zipfile.BadZipFile, zlib.error, Damaged)) else
            f"{e.filename}: {e.strerror}" if isinstance(e, OSError) and e.strerror else
            str(e) if isinstance(e, Unusable) else f"{type(e).__name__}: {e}"))
        return rep, EXIT_BAD
    try:
        _verify(rep, manifest, files, trust, v1_ledger, v1_key, monitor_reports, revocations, memo, runs)
    except Exception as e:
        rep.check("bundle structure", False, "", [f"malformed and could not be fully checked: {type(e).__name__}: {e}"])
    if rep.failures:
        rep.integrity = "FAILED"
    return rep, EXIT_FAIL if rep.failures else EXIT_BAD if rep.integrity.startswith("UNVERIFIABLE") else EXIT_OK


def upgrade(need, bundle, trust):
    """Ways to verify the bundle with a verifier of version `need` or later, as commands with the user's own paths."""
    from tracekit.cli import _quote
    b, t = (_quote(os.fsdecode(p)) if isinstance(p, (str, bytes, os.PathLike)) else n
            for p, n in ((bundle, "BUNDLE"), (trust, "TRUST.json")))
    return [f'uvx --from "tracekit-ai>={need}" tracekit verify {b} --trust {t}',
            f"npx -y @cygnuxlabs/tracekit@latest verify {b} --trust {t}",
            f"or open {PAGE} and choose both files: the page verifies them in your browser and sends nothing"]


def _ext(rep, events, full):
    """A line per ext name the records carry: its EXT_CHECKS check, or a `not interpreted` warning. The records were
    checked like every other (signature, chain, inclusion); `full`: the manifest's advisory verifier_version."""
    carry = {}   # name -> the events carrying it
    for e in events:
        for n in {str(x)[:64] for x in ext_names(e)}:
            carry.setdefault(n, []).append(e)
    later = f"; tracekit >= {full} checks it" if isinstance(full, str) and _VERSION.fullmatch(full) \
        and _version(full) > _version(READS) else ""
    shown, more, done = 0, 0, set()
    also = {_grants: [e for e in events if _tk_grant(e)],   # records a check reads beside its names' own
            _spool_records: [e for e in events if e.get("type") == "capture.gap"] if carry.keys() & {
                "spool.window", "spool.event"} else [],
            _approval_decision: [e for e in events if e.get("type") == "policy.decision"],
            _constraint_lifted: [e for e in events if e.get("type") in ("constraint.added", "input.observed")]
            if "constraint.lifted" in carry else []}

    def run(f):   # once, over the records of every name it reads and what it reads beside them
        done.add(f)
        f(rep, list({id(e): e for e in [*(e for k, v in carry.items() if EXT_CHECKS.get(k) is f for e in v),
                                         *also.get(f, [])]}.values()))
    for n, es in sorted(carry.items()):
        if n in EXT_CHECKS:
            if EXT_CHECKS[n] not in done:
                run(EXT_CHECKS[n])
        elif shown < MAX_UNREAD:
            shown += 1
            rep.check("not interpreted", False, f"{len(es)} record(s) carry ext.{n}: their signatures, chain and "
                      f"inclusion are checked above; what ext.{n} means is not checked{later}", warn=True)
        else:   # a line each would bury the report
            more += 1
    if more:
        rep.check("not interpreted", False, f"{more} more ext name(s), on records whose signatures, chain and inclusion "
                  f"are checked above; what they mean is not checked{later}", warn=True)
    for f, extra in also.items():   # a check whose names no record carries reads what it reads beside them
        if extra and f not in done:
            run(f)


def _revocations(rep, trust, paths):
    """{(issuer vkey, serial): last_seq} of the revocation documents in `paths` that a pinned issuer signed."""
    out = {}
    for path in paths:
        try:
            with open(path, "rb") as f:
                docs = _jsonl(f.read(MAX_ENTRY), 0)   # revocation documents, not records
        except (OSError, ValueError) as e:
            rep.check("revocations", False, f"{path}: {type(e).__name__}: {e}")
            continue
        for doc in docs:
            try:
                r = cert.revocation(doc, trust["issuers"])
            except ValueError as e:
                rep.check("revocations", False, f"{path}: {e} (ignored)", warn=True)
                continue
            if r is not None:
                out[r[:2]] = min(r[2], out.get(r[:2], r[2]))
    return out


def _ts(ts):
    return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc).timestamp()


def _manifest_detail(listed, hashes, bad, other):
    """The manifest check's detail: on a failure, the files that differ from the manifest (the first 5) and how, and
    the files no bundle holds (the first 5)."""
    if not isinstance(listed, dict):
        return "the manifest lists no files"
    if not (bad or other):
        return "every file is listed with its SHA-256 and nothing else is in the bundle"
    more = lambda names: f" and {len(names) - 5} more" if len(names) > 5 else ""
    out = []
    if bad:
        out.append("files differ from the manifest: " + ", ".join(
            f"{n} ({'changed' if n in listed and n in hashes else 'missing' if n in listed else 'not listed'})"
            for n in bad[:5]) + more(bad))
    if other:
        out.append("files no bundle holds: " + ", ".join(other[:5]) + more(other))
    return "; ".join(out)


def _found(problems, passed, scope):
    """A check's detail: what it found when it passed, else how many problems in what (its lines say which), so a
    failed line never reads as a pass."""
    return f"{len(problems)} problem(s) in {scope}" if problems else passed


def _verify(rep, manifest, files, trust, v1_ledger, v1_key, monitor_reports, revocations, memo=None, out=None):
    listed, hashes = manifest.get("files"), {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}
    bad = sorted(n for n in set(listed) | set(hashes) if n not in listed or n not in hashes or listed[n] != hashes[n]) \
        if isinstance(listed, dict) else []
    other = sorted(n for n in hashes if not _FILES.fullmatch(n))
    rep.check("manifest", isinstance(listed, dict) and not (bad or other), _manifest_detail(listed, hashes, bad, other))

    # checkpoint: the only thing the records' trust hangs on
    proofs = loads_strict(files["proofs/records.json"])
    name = proofs["checkpoint"]
    if not (isinstance(name, str) and name.startswith("checkpoints/") and name.endswith(".note")):
        raise ValueError("proofs name no checkpoint note")
    witnesses = {w["vkey"]: w["class"] for w in trust["witnesses"]}
    try:
        origin, size, root, cosigs = checkpoint.open_note(files[name], trust["logs"], list(witnesses))
    except checkpoint.NoteError as e:
        rep.check("checkpoint", False, str(e))
        return
    signed = checkpoint.signers(files[name].decode("utf-8") if isinstance(files[name], bytes) else files[name])
    key = next((k for k in trust["logs"] if checkpoint.parse_vkey(k)[0::2] == (origin, checkpoint.ED25519)
                and (origin, checkpoint.parse_vkey(k)[1]) in signed), None)   # open_note verified its line
    rep.log_fingerprint = key and hashlib.sha256(checkpoint.parse_vkey(key)[3]).hexdigest()   # as `init` prints it
    rep.check("checkpoint", size == proofs["tree_size"], f"{origin} at tree size {size}, signed by its pinned log key"
              + ("" if size == proofs["tree_size"] else ", but the proofs are for another tree size"))
    rep.check("witness quorum", len(cosigs) >= trust["witnesses_required"],
              f"{len(cosigs)} pinned cosignature(s), {trust['witnesses_required']} required")
    anchors = _anchor(rep, files, trust, files[name], origin, size)
    # for verify's ANCHORED line, whatever the run's approvals: the independent cosigners and anchors, how many the
    # trust file asks for (_level's rule) and the size they cosigned
    rep.anchoring = ([k.split("+")[0] for k, _ in cosigs if witnesses[k] != "operator"]
                     + [log for log, cls, _ in anchors if cls != "operator"], max(1, trust["witnesses_required"]), size)
    monitored = _monitor(rep, trust, monitor_reports, origin, size, root)

    def included(record):
        seq = record["event"]["seq"]
        seq = int(seq) if isinstance(seq, float) and seq.is_integer() else seq   # as JSON reads it, and the TS verifier
        path = proofs["inclusion"].get(str(seq))
        return isinstance(path, list) and verify_inclusion(seq, size, leaf_hash(bytes.fromhex(record["hash"][7:])),
                                                           [base64.b64decode(p, validate=True) for p in path], root)

    def check_record(r, keys, problems):
        """Signature, schema and log membership of one record; `keys`: the SPKIs the log allows at its position. A
        record valid only under a key retired before it is named as such."""
        try:
            digest = memo is not None and isinstance(r, dict) and record_digest(r)
            known = bool(digest) and digest in memo
            verify_record(r, keys, trust["algs"], known)
        except RecordError as e:
            seq = r["event"].get("seq") if str(e) == "unknown kid" else None   # a well-formed record by then
            retired = [k["spki"] for k in timeline.values()
                       if type(seq) is int and k["until"] is not None and k["until"] < seq]
            try:
                verify_record(r, retired, trust["algs"])
                problems.append(f"seq {seq}: signed by key {r['kid'][:80]} after its key.retire")
            except RecordError:
                problems.append(f"seq {r.get('event', {}).get('seq')!r}: {e}")
            return
        e = r["event"]
        errs = [] if known else validate(e) if e.get("schema_version") == V2 else ["not a tracekit.event.v2 event"]
        if digest and not errs:
            memo.add(digest)
        problems.extend(f"seq {e.get('seq')!r}: {x}" for x in errs)
        if not errs and e.get("log_id") != log_id:
            problems.append(f"seq {e['seq']}: another log's record")
        c = certs.get(r["kid"])
        if errs or c is None:
            return
        if not c["not_before"] <= _ts(e["ts"]) <= c["not_after"]:
            problems.append(f"seq {e['seq']}: at {e['ts']}, outside the validity of key {r['kid'][:80]}'s certificate")
        elif e["tenant"] not in c["tenants"] and (e["tenant"], e["run_id"]) != SIGNER_RUN:
            problems.append(f"seq {e['seq']}: tenant {e['tenant'][:64]!r} is outside key {r['kid'][:80]}'s certificate")
        elif e["seq"] > revoked.get(r["kid"], e["seq"]):
            revoked_records.append(f"seq {e['seq']}: key {r['kid'][:80]} (serial {c['serial'][:64]}) is revoked after "
                                   f"seq {revoked[r['kid']]}")

    # keys: declared and retired by records the checkpointed tree includes, so the log key vouches for them
    key_records, key_problems, timeline = _jsonl(files["keys/records.jsonl"]), [], {}
    log_id = key_records[0]["event"].get("log_id") if key_records else None
    certs, revoked, revoked_records, issued = {}, {}, [], {}   # kid -> certificate; kid -> last valid seq; issuer names
    revocations = _revocations(rep, trust, revocations)

    key_cache = None

    def keys_at(seq):
        nonlocal key_cache
        if key_cache is not None and type(seq) is int:
            lo, hi, cmap = key_cache
            if (lo is None or lo <= seq) and (hi is None or seq <= hi):
                return cmap
        if type(seq) is not int:
            return {crypto.spki_kid(k["spki"]): k["spki"] for k in timeline.values()
                    if k["from"] <= seq and (k["until"] is None or seq <= k["until"])}
        lo, hi, cmap = None, None, {}
        for k in timeline.values():
            f, u = k["from"], k["until"]
            if f <= seq and (u is None or seq <= u):
                cmap[crypto.spki_kid(k["spki"])] = k["spki"]
                if lo is None or f > lo:
                    lo = f
                if u is not None and (hi is None or u < hi):
                    hi = u
            elif f > seq:
                if hi is None or f - 1 < hi:
                    hi = f - 1
            elif u is not None and u < seq:
                if lo is None or u + 1 > lo:
                    lo = u + 1
        key_cache = (lo, hi, cmap)
        return cmap

    last = -1
    for r in key_records:
        e = r["event"]
        if e["type"] not in KEY_TYPES or e["seq"] <= last or not included(r):
            key_problems.append(f"seq {e['seq']}: not a key record of the checkpointed tree, in order")
            continue
        last = e["seq"]
        declared = {}
        if e["type"] == "signer.epoch":
            for k in e["data"].get("keys", []):
                der = base64.b64decode(k["spki"], validate=True)
                if crypto.spki_kid(der) != k["kid"] or crypto.key_alg(der) != k["alg"]:
                    key_problems.append(f"seq {e['seq']}: key {k['kid']} does not match its SPKI")
                if "cert" not in k and trust["issuers"] and not e["data"].get("bridge"):
                    key_problems.append(f"seq {e['seq']}: key {k['kid'][:80]} has no certificate, and the trust "
                                        "config pins issuers")
                    continue
                if "cert" in k:
                    try:
                        c, pin = cert.check(k["cert"], trust["issuers"], list(witnesses),
                                            max(1, trust["witnesses_required"]))
                        if (c["kid"], c["spki"], c["log_id"]) != (k["kid"], k["spki"], log_id):
                            raise ValueError("the certificate is for another key or log")
                    except ValueError as x:
                        key_problems.append(f"seq {e['seq']}: key {k['kid'][:80]}: {x}")
                        continue
                    certs[k["kid"]], issued[k["kid"]] = c, pin["vkey"].split("+")[0]
                    if (pin["vkey"], c["serial"]) in revocations:
                        revoked[k["kid"]] = revocations[(pin["vkey"], c["serial"])]
                declared[k["kid"]] = {"spki": der, "from": e["seq"], "until": None}
        if e["type"] == "key.retire":   # first: a key.retire is a record too, valid only under a key valid at its seq
            if e["data"]["kid"] not in timeline:
                key_problems.append(f"seq {e['seq']}: retires an unknown key")
            else:
                timeline[e["data"]["kid"]]["until"] = e["data"]["last_seq"]
        check_record(r, {**keys_at(e["seq"]), **{crypto.spki_kid(k["spki"]): k["spki"] for k in declared.values()}},
                     key_problems)
        timeline.update(declared)
        key_cache = None

    # the runs: one, or with a run-set any number; each in one file or in parts
    names = run_files(files)
    run_set = "registry/run-set.json" in files
    runs, problems, chain, outside, layout, seen, unchecked = {}, [], [], [], [], set(), 0
    reads = [files["keys/records.jsonl"].decode("utf-8"), trust, sorted(revocations.items())]   # besides the records
    keyed = isinstance(memo, Memo) and hashlib.sha256(json.dumps(reads, default=str).encode()).digest()
    for name, parts in names.items():
        # with a Memo, the run's bytes: its parts' in order, each a JSON lines file of whole records
        marks, data = (len(problems), len(chain), len(revoked_records)), keyed and b"".join(files[n] for n in parts)
        kept = keyed and memo.runs.get(name)
        start = kept[2] if kept and kept[3] == keyed and len(data) >= kept[0] and \
            hashlib.sha256(memoryview(data)[:kept[0]]).digest() == kept[1] and \
            all(not files[n] or files[n].endswith(b"\n") for n in parts) else 0
        if start:   # the records it kept, read with json.loads (as loads_strict read them), then the rest as ever
            read = [json.loads(line) for line in data[:kept[0]].split(b"\n")[:-1]] + _jsonl(data[kept[0]:])
            pieces, at = [], 0
            for n in parts:   # each part's records, as reading it alone gives them
                pieces.append(read[at:at + files[n].count(b"\n")])
                at += len(pieces[-1])
        else:
            pieces = [_jsonl(files[n]) for n in parts]
        records = runs[name] = [r for p in pieces for r in p]
        layout += _parted(name, parts, pieces)
        if not records:
            raise ValueError("a run has no records")
        head = records[0]["event"]
        key = (head.get("tenant"), head.get("run_id"))
        if all(isinstance(k, str) for k in key):   # a second file of one run would count its records twice
            if key in seen:
                chain.append(f"run {key[1][:200]!r} of tenant {key[0][:64]!r} again in {name}")
            seen.add(key)
            if run_name(*key) != name:   # §9: a run's file is named by its tenant and run_id
                chain.append(f"run {key[1][:200]!r} of tenant {key[0][:64]!r} in {name}: its file is "
                             f"{run_name(*key)}")
        for i in range(start, len(records)):   # those a Memo kept were checked as they are
            if len(problems) - marks[0] + len(chain) - marks[1] >= RUN_PROBLEMS:
                unchecked += len(records) - i
                chain.append(f"run {str(head.get('run_id'))[:200]!r}: {len(records) - i} record(s) from run_seq {i} on "
                             f"not checked, after {RUN_PROBLEMS} problems in the run")
                break
            r = records[i]
            e = r["event"]   # its link to the record before it first: it costs nothing
            if (e.get("run_seq") != i or e.get("run_prev_hash") != (records[i - 1]["hash"] if i else ZERO_HASH)
                    or (e.get("tenant"), e.get("run_id")) != (head.get("tenant"), head.get("run_id"))
                    or (i and (e["seq"] <= records[i - 1]["event"]["seq"]
                               or records[i - 1]["event"].get("type") == "run.final"))):
                chain.append(f"run {str(head.get('run_id'))[:200]!r} run_seq {i} (seq {e.get('seq')!r}) does not "
                             "continue the run")
            first = i == 0 and head.get("run_id") != SIGNER_RUN[1]   # §3: a run's one run.registered is its first
            if (e.get("type") == "run.registered") != first:            # record; a run tracekit/signer holds none
                chain.append(f"run {str(head.get('run_id'))[:200]!r} run_seq {i} (seq {e.get('seq')!r}) is " + (
                    "not its run.registered" if first else "a run.registered after its first record" if i else
                    "a run.registered in a signer run"))
            check_record(r, keys_at(e["seq"]), problems)
        if not (included(records[0]) and included(records[-1])):
            outside.append(f"run {str(head.get('run_id'))[:200]!r}" + (
                f": the last record of {parts[-1]} is not in the checkpointed tree, so a later part may be missing"
                if parts != [name] and included(records[0]) else ""))
        if keyed:   # a run that can grow, all of whose records held: kept for its next check
            memo.runs.pop(name, None)
            if marks == (len(problems), len(chain), len(revoked_records)) \
                    and records[-1]["event"].get("type") != "run.final":
                memo.runs[name] = (len(data), hashlib.sha256(data).digest(), len(records), keyed)
                while len(memo.runs) > memo.RUNS_KEPT:
                    memo.runs.popitem(last=False)
    if out is not None:
        out.update(runs)
    if len(runs) != 1 and not run_set and not _about_one(runs):
        raise ValueError("a v2 bundle holds exactly one run, one run with its findings and replay runs, or a run-set")
    retired, proven_to, reg_cosigs, pointed = [], -1, [], []
    if run_set:
        retired, proven_to, reg_cosigs, pointed = _run_set(
            rep, files, trust, witnesses, origin, size, runs, included,
            lambda r, p: check_record(r, keys_at(r["event"]["seq"]), p))
        listed = {(r["event"]["seq"], r["hash"]) for r in key_records}
        key_problems.extend(f"seq {seq}: key.retire withheld (the registry log has it)"
                            for seq, h in retired if (seq, h) not in listed)
    rep.check("keys", bool(timeline) and not key_problems, _found(
        key_problems, f"{len(timeline)} record key(s) from {len(key_records)} key record(s)" if timeline else
        "no key record declares a record key", f"{len(key_records)} key record(s)"), key_problems)
    # a key.retire left out of keys/records.jsonl shows only against a registry range from its start past every record
    # lean: a key.retire written before the tenant's first registry leaf is in no registry of the tenant; add signer
    # leaves to a tenant's registry when it is created if keys are ever retired while tenants are being added
    relied = max(r["event"]["seq"] for r in key_records + [r for rs in runs.values() for r in rs])
    rotated = len(timeline) > 1 or any(r["event"]["type"] == "key.retire" for r in key_records)
    if proven_to < relied and rotated:   # one key never retired: the assurance line notes it, no warning
        rep.check("keys", False, "retirements not proven complete",
                  [f"no run-set from registry size 0 reaches seq {relied}, so a withheld key.retire would not show"],
                  warn=True)
    _bridge(rep, key_records, v1_ledger, v1_key)
    parted = [ps for n, ps in names.items() if ps != [n]]
    if parted:
        rep.check("run parts", not layout, _found(layout, f"{len(parted)} run(s) in {sum(map(len, parted))} parts, "
                                                          "each part continuing the one before it",
                                                  f"the parts of {len(parted)} run(s)"), layout)
    count = rep.events = sum(map(len, runs.values())) - unchecked
    rep.check("signatures", not problems, _found(problems, f"{count} record(s), keys valid at their position",
                                                 f"{count} record(s)"), problems)
    only = len(runs) == 1 and next(iter(runs.values()))[0]["event"]
    rep.check("run chain", not chain, _found(chain, f"run {str(only.get('run_id'))[:200]!r} of tenant "
                                                    f"{only.get('tenant')!r}, contiguous from run_seq 0" if only else
                                             f"{len(runs)} run(s), each contiguous from run_seq 0",
                                             f"the chain of {len(runs)} run(s)"), chain)
    rep.check("inclusion", not outside, _found(outside, f"first and last records of {len(runs)} run(s) are in the "
                                                        f"checkpointed tree of size {size}",
                                               f"the first and last records of {len(runs)} run(s)"), outside)
    policies = {}   # policy_hash -> the bundled snapshot named by it: the one set _incidents and _approvals read
    for p in sorted(n for n in files if n.startswith("policies/")):
        h = "sha256:" + hashlib.sha256(files[p]).hexdigest()
        rep.check("policy snapshot", p == f"policies/{h[7:]}.json",
                  p if p == f"policies/{h[7:]}.json" else f"{p} is not named by the SHA-256 of its bytes")
        if p == f"policies/{h[7:]}.json":
            policies[h] = files[p]
    policies = {**trust["policies"], **policies}   # and those the trust config knows, by the same hash

    still_open = [rs for rs in runs.values() if rs[-1]["event"].get("type") != "run.final"]
    rep.integrity = ("VERIFIED" if not still_open else
                     f"VERIFIED TO HEAD {still_open[0][-1]['event'].get('run_seq')} (open)" if only else
                     f"VERIFIED ({len(still_open)} run(s) open)")
    if revoked_records:
        rep.check("revocations", False, f"{len(revoked_records)} record(s) under a revoked key", revoked_records[:20],
                  warn=True)
        rep.integrity = "UNVERIFIABLE (key revoked)"
    every = [r for rs in runs.values() for r in rs]
    # a grant the run's own user issued (intent.grant) approves the calls it releases: a self-approval too
    self_approved = any((r["event"].get("type") == "approval" or r["event"].get("type") == "ext"
                         and r["event"]["data"].get("name") == "intent.grant")
                        and r["event"]["data"].get("self_approved") is True for r in every)
    against = [f"seq {r['event']['seq']}: {str(r['event']['data'].get('reason'))[:200]}" for r in every
               if r["event"].get("type") == "capture.gap" and r["event"]["data"].get("kind") == "executed_against_policy"]
    # read as `against` reads them, which raised first on a malformed record; tuples, as a kind may be unhashable; the
    # gaps a run-set's tenant-level leaves hold are counted already (_run_set)
    kinds = [r["event"]["data"].get("kind") for r in every if r["event"].get("type") == "capture.gap"]
    rep.gaps += sum(k not in (*INFO_GAPS, *AGAINST) for k in kinds)
    rep.mismatches += sum(k in AGAINST for k in kinds)
    if against:
        rep.check("policy", False, f"{len(against)} tool call(s) ran against a deny or an unapproved ask", against[:20],
                  warn=True)
    unresolved = [f"seq {r['event']['seq']}: {str(r['event']['data'].get('reason'))[:200]}" for r in every
                  if r["event"].get("type") == "capture.gap" and r["event"]["data"].get("kind") == "held_call_unresolved"]
    if unresolved:   # the signer's word that a call a gateway held ended its run without a result
        rep.check("held calls", False, f"{len(unresolved)} tool call(s) a gateway or executor decided have no result",
                  unresolved[:20], warn=True)
    alarms = [r["event"] for r in every if r["event"].get("type") in ("approval.binding_mismatch", "trace.tamper") or (
        r["event"].get("type") == "capture.gap" and r["event"]["data"].get("kind") not in (*INFO_GAPS, *OWN_LINE))]
    if alarms:
        kind = lambda e: str(e["data"].get("kind"))[:64] if e["type"] == "capture.gap" else e["type"]
        rep.check("gaps", False, f"{len(alarms)} signed gap, tamper or mismatch record(s): "
                  + ", ".join(f"{k} {n}" for k, n in sorted(collections.Counter(map(kind, alarms)).items())),
                  [f"seq {e['seq']}: {kind(e)}: " + (
                      f"approval {str(e['data'].get('approval_id'))[:200]} of call "
                      f"{str(e['data'].get('tool_use_id'))[:200]}: the arguments differ from the approved ones"
                      if e["type"] == "approval.binding_mismatch" else
                      str(e["data"].get("reason", e["data"].get("path")))[:200]) for e in alarms][:20], warn=True)
    external = [r["event"]["data"] for r in every if r["event"].get("type") == "policy.external"]
    mismatched = [f"seq {r['event']['seq']}: {str(r['event']['data'].get('reason'))[:200]}" for r in every
                  if r["event"].get("type") == "capture.gap" and r["event"]["data"].get("kind") == "decision_mismatch"]
    if external or mismatched:
        systems = collections.Counter(str(d["system"])[:64] for d in external)
        verified = sum(d["signature"] == "verified" for d in external)
        rep.check("external decisions", not mismatched,
                  f"{len(external)} imported: " + (", ".join(f"{k} {n}" for k, n in sorted(systems.items())) or "none")
                  + f"; signatures verified {verified}, unverified {len(external) - verified}; "
                  + f"{len(mismatched)} disagree with the signer", mismatched[:20], warn=True)
    finals = [rs[-1]["event"]["data"]["coverage"] for rs in runs.values()
              if rs[-1]["event"].get("type") == "run.final" and "coverage" in rs[-1]["event"]["data"]]
    paired = sum(rs[-1]["event"]["data"].get("paired_by_args", 0) for rs in runs.values()
                 if rs[-1]["event"].get("type") == "run.final")
    unreconciled = {}   # from the signed reconcile.* records themselves, not run.final's summary of them
    for r in every:
        if str(r["event"].get("type")).startswith("reconcile."):
            k = r["event"]["type"][len("reconcile."):]
            unreconciled[k] = unreconciled.get(k, 0) + 1
    if finals or unreconciled:
        layers = sorted({x for c in finals for x in c["layers"]})
        rep.check("coverage", not unreconciled,
                  f"layers {'+'.join(layers) or 'none'}" + ("" if "L3" in layers else " (L3 absent)")
                  + f"; {sum(c['reconciled'] for c in finals)} call(s) reconciled"
                  + (f" ({paired} paired by arguments: no tool-call id)" if paired else "") + "; unreconciled: "
                  + (", ".join(f"{k} {n}" for k, n in sorted(unreconciled.items())) or "none"),
                  [f"seq {r['event']['seq']}: {r['event']['type']}"
                   + (f" {str(r['event']['tool_call_id'])[:200]}" if "tool_call_id" in r["event"] else "")
                   + f": {str(r['event']['data'].get('detail'))[:200]}" for r in every
                   if str(r["event"].get("type")).startswith("reconcile.")][:20], warn=True)
    matrices = [rs[-1]["event"]["data"]["matrix"] for rs in runs.values()
                if rs[-1]["event"].get("type") == "run.final" and "matrix" in rs[-1]["event"]["data"]]
    if matrices:
        rep.check("coverage matrix", True, (f"weakest of {len(matrices)} runs: " if len(matrices) > 1 else "")
                  + ", ".join(_coverage(matrices, k) for k in MATRIX))
    lost = [f"seq {r['event']['seq']}: {str(r['event']['data'].get('reason'))[:200]}" for r in every
            if r["event"].get("type") == "capture.gap" and r["event"]["data"].get("kind") == "observer_lost"]
    if lost:
        rep.check("observers", False, f"{len(lost)} observer gap(s): an observer went silent, restarted or lost events "
                                      "while its run was open", lost[:20], warn=True)
    _findings(rep, runs)
    _reviews(rep, runs, trust["analyzers"])
    _constraints(rep, runs)
    _incidents(rep, runs, policies)
    _labels(rep, runs, policies)
    _policy_binding(rep, runs)
    vault = collections.Counter(r["event"]["type"] for r in every if r["event"].get("type") in ("content.accessed",
                                                                                              "content.erased"))
    if vault:   # signer records of the content vault (docs/privacy.md): who read or erased retained content
        rep.check("content vault", True, f"{vault['content.accessed']} access(es), {vault['content.erased']} erasure(s) "
                                         "of retained content, each signed by the signer")
    # a tool call's tier is the weakest its records claim (untiered < T3, receipt only, < T1 < T2): each tier a record
    # names, and untiered for a decision or result that names none, so a call decided at T2 and completed elsewhere
    # isn't T2;
    # paths: the (source, tier)s of its decisions and results, which differ only when another layer answered for it
    order, tiers, claims, paths = (None, "T3", "T1", "T2"), {}, {}, {}
    for r in every:
        e = r["event"]
        if e.get("tool_call_id") is None or e.get("type") == "ext" and (e.get("data") or {}).get("name") == "spool.event":
            continue   # (a spool line names a call the hook says it saw: the hook's word, no call of the run's records)
        # a JSON key: a schema-invalid record's id may be a list or an object, which the TS verifier counts too
        k, decided = json.dumps([e.get("run_id"), e["tool_call_id"]]), e.get("type") in ("policy.decision", "tool.result")
        tier, tiers[k] = e.get("tier") if e.get("tier") in order else None, None
        if tier is not None or decided:
            claims[k] = min(claims.get(k, tier), tier, key=order.index)
        if decided:
            paths.setdefault(k, set()).add((str(e.get("source"))[:64], tier))
    tiers.update(claims)
    rep.calls = len(tiers)   # the tool calls the records name, by run and tool_call_id
    split = [f"{str(run)[:200]} {str(tcid)[:200]}: " + ", ".join(sorted(f"{s} {t or 'untiered'}" for s, t in p))
             for (run, tcid), p in ((json.loads(k), p) for k, p in paths.items()) if len(p) > 1]
    if tiers:
        n = collections.Counter(tiers.values())
        rep.check("tiers", not split, f"{len(tiers)} tool call(s): "
                  + ", ".join(f"{t} {n[t]}" for t in ("T1", "T2", "T3")) + (f", untiered {n[None]}" if n[None] else "")
                  + (f"; {len(split)} decided and completed by different capture paths" if split else ""),
                  split[:20], warn=True)
    sources = [r["event"]["args_source"] for r in every if "args_source" in r["event"]]   # schema-invalid: any value
    if sources:
        rep.check("args source", True, f"{len(sources)} record(s): "
                  + ", ".join(f"{s} {sources.count(s)}" for s in ("raw", "parsed", "coerced")))
    registered = [rs[0]["event"]["data"] if rs[0]["event"].get("type") == "run.registered" else {} for rs in runs.values()]
    isolation = rep.isolation = collections.Counter(str(d.get("signer_isolation", "unreported"))[:64]
                                                    for d in registered)
    rep.check("isolation", True, "signer-reported: " + ", ".join(f"{k} {n} run(s)" for k, n in sorted(isolation.items())))
    principals = [f"{str(e['principal'])[:256]} ({'attested' if e.get('principal_attested') is True else 'app-asserted'})"
                  for e in (rs[0]["event"] for rs in runs.values())
                  if e.get("type") == "run.registered" and "principal" in e]
    if principals:
        rep.check("principals", True, ", ".join(principals[:20]) + (", ..." if len(principals) > 20 else ""))
    if any("harness" in d for d in registered):
        bound = [f"{str(rs[0]['event'].get('run_id'))[:200]} " + (
            str(d["harness"].get("name"))[:64] if isinstance(d.get("harness"), dict) else "none")
            for rs, d in zip(runs.values(), registered)]
        rep.check("harness", True, "signer-attested: " + ", ".join(bound[:20]) + (", ..." if len(bound) > 20 else ""))
    fail_open = sorted({str(c)[:64] for d in registered for c, m in (d.get("fail_modes") or {}).items() if m == "open"})
    rep.check("fail-open classes", not fail_open, ", ".join(fail_open) or "none",
              ["calls the agent classed as one of these may have run unrecorded while the signer was down"]
              if fail_open else [],
              warn=True)
    rep.check("key assurance", True, f"certified: {len(issued)} of {len(timeline)} record key(s) by pinned issuer(s) "
                                     f"{', '.join(sorted(set(issued.values())))}" if issued else
              "asserted: the log declares its record keys; none is attested")
    # a label the run's own user cleared on a dev signer (self_cleared): who that is can be the agent, as for a
    # self-approval
    self_cleared = any(r["event"].get("type") == "run.label" and isinstance(r["event"].get("data"), dict)
                       and r["event"]["data"].get("self_cleared") is True for r in every)
    rep.assurance = (_assurance(origin, cosigs, witnesses, trust, {r["alg"] for r in every + key_records}, self_approved,
                                anchors, monitored, reg_cosigs, self_cleared)
                     + ("; key retirements not proven complete" if proven_to < relied else ""))
    _approvals(rep, runs, policies)
    _ai_approvals(rep, runs, policies)
    glass = [r["event"] for r in every if r["event"].get("type") == "approval"
             and r["event"]["data"].get("break_glass") is True]
    if glass:
        rep.check("break-glass approvals", False, f"{len(glass)} approval(s) answered under the break-glass role",
                  [f"seq {e['seq']}: {e['data']['decision']} {e['data'].get('approval_id')} by "
                   f"{e['data']['approver'][:256]}: {str(e['data'].get('reason'))[:200]!r}" for e in glass][:20],
                  warn=True)
    # for the box check: the pinned cosignatures, and the seqs of the bundle's own runs' first records
    rep.anchored = [f"{k.split('+')[0]} ({witnesses[k]}) at "
                    f"{datetime.datetime.fromtimestamp(ts, datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
                    for k, ts in sorted(cosigs, key=lambda c: c[1])]
    rep.firsts = {rs[0]["event"]["seq"] for rs in runs.values()}
    events = list({r["event"]["seq"]: r["event"] for r in key_records + pointed + every}.values())
    _ext(rep, events, manifest.get("verifier_version"))
    _minimum(rep, events, files, manifest["verifier_min_version"])


def _minimum(rep, events, files, said):
    """`verifier minimum`, a warning only when the manifest's verifier_min_version (`said`) is below what the records
    and layout need (bundle_v2.needs, as export computes it). The manifest is never signed: edited down, it lets an
    older verifier read records it can't interpret and claim more than they show (a self-issued grant's dev assurance,
    a signed finding's citations). A record it can't read (no type, data or seq: other checks fail it) needs nothing."""
    events = [e for e in events if isinstance(e, dict) and isinstance(e.get("type"), str) and "seq" in e
              and isinstance(e.get("data"), dict) and (e["type"] != "ext" or "name" in e["data"])]
    layout = ["run parts"] if any(PART.fullmatch(n) for n in files) else []
    need = needs(events, layout)[0]
    if need != VERIFIER_MIN_VERSION and _version(need) > _version(said):   # a row raised it (0.x bundles: the base)
        rep.check("verifier minimum", False, f"the records need tracekit >= {need}, the manifest asks for {said}: a "
                  f"verifier older than {need} may have read this bundle and claimed more than its records show",
                  raised_by(events, need, layout)[:20], warn=True)


def _approvals(rep, runs, policies):
    """Approvals by people and by agents, each on a line of its own. An agent's approval fails the line unless its run
    holds the approval.request and policy.decision it answered, the signer called the request agent-eligible
    (agent.eligible) and no approval.escalated or approval.revoked of it comes first, the decision has no provenance and
    a complete provenance_state (or none: the signer leaves it out then), its approval needs no passkey, and the agent
    is neither the requester nor the run's owner; with the policy snapshot of the decision's policy_hash in `policies`
    (the bundle's, each named by its SHA-256), every rule the call was held by is an ask rule that permits agents and
    needs no passkey (else a warning: bounds unchecked). Argument bounds are never checkable offline: the records hold
    the arguments as salted commitments."""
    people, agents, problems, unchecked = 0, 0, [], []
    for rs in runs.values():
        events = [r["event"] for r in rs]
        ident = (events[0]["data"].get("identity") or {}) if events[0].get("type") == "run.registered" else {}
        owner = f"{ident.get('scheme')}:{str(ident.get('subject'))[:256]}"
        asked = {e["data"].get("approval_id"): e["data"] for e in events if e.get("type") == "approval.request"}
        decided = {e["data"].get("decision_id"): e["data"] for e in events
                   if e.get("type") == "policy.decision" and "decision_id" in e["data"]}
        to_people = set()   # approval ids escalated or revoked so far: only people answer them
        for e in events:
            d = e["data"]
            if e.get("type") in ("approval.escalated", "approval.revoked"):
                to_people.add(d.get("approval_id"))
            if e.get("type") != "approval" or d.get("decision") != "approve":
                continue
            if d.get("approver_kind") != "agent":
                people += 1
                continue
            agents += 1
            where = f"seq {e['seq']}: {str(d.get('approval_id'))[:128]}"
            req = asked.get(d.get("approval_id")) or {}
            dec = decided.get(req.get("decision_id"))
            if dec is None:
                problems.append(f"{where}: its approval.request and policy.decision are not in the run")
                continue
            ai = d.get("approver_identity") or {}
            if (req.get("agent") or {}).get("eligible") is not True:
                problems.append(f"{where}: the signer did not route its approval.request to agents (agent.eligible)")
            if d.get("approval_id") in to_people:
                problems.append(f"{where}: it was escalated or revoked before the agent approved it")
            if dec.get("provenance") or dec.get("provenance_state", "complete") != "complete":
                problems.append(f"{where}: the decision's arguments carry provenance or it is incomplete")
            if req.get("passkey") is True:
                problems.append(f"{where}: a rule of the call needs a passkey")
            if d.get("approver") == req.get("requester") or f"{ai.get('scheme')}:{str(ai.get('subject'))[:256]}" == owner:
                problems.append(f"{where}: the agent is the requester or the run's owner")
            snap = policies.get(dec.get("policy_hash"))
            if snap is None:
                unchecked.append(f"{where}: no policy snapshot of {str(dec.get('policy_hash'))[:80]}; export the run "
                                 "with the signer's config, which bundles the policies its records cite")
                continue
            try:
                pol = loads_strict(snap)
                asks = {r["id"]: r for r in pol.get("ask", [])}
                flags = {r["id"] for r in pol.get("flag", [])} | (
                    {"TK-UNKNOWN-TOOL"} if pol.get("unknown_tools") == "flag" else set())
                listed = set((pol.get("approval_agent") or {}).get("rules") or ()) & set(policy_compile.APPROVER_RULES)
            except (ValueError, TypeError, KeyError, AttributeError):
                problems.append(f"{where}: the policy snapshot is not a policy")
                continue
            for rid in dec.get("rule_ids") or []:
                approval = (asks.get(rid) or {}).get("approval") or {}
                # an AI approver's rule: one the policy's approval_agent lists (from the reviewed list), held as an ask
                # there, or TK-SHELL-PARSE where on_parse_error asks
                ai = rid in listed and (rid in asks or rid == "TK-SHELL-PARSE"
                                        and pol.get("on_parse_error", "ask") == "ask") and req.get("ai") is not None
                if rid not in flags and not ai and (not isinstance(approval, dict) or "agent" not in approval
                                                    or approval.get("passkey") == "required"):
                    problems.append(f"{where}: rule {str(rid)[:64]} does not permit agents")
    if agents:   # a bundle without agent approvals keeps the report it always had
        rep.check("approvals by people", True, f"{people} approval(s) answered by people")
        rep.check("approvals by agents", not problems and not unchecked, _found(
            problems, f"{agents} approval(s) answered by agents (model output); argument bounds are not checkable "
                      "offline (salted commitments): audit one with `tracekit signer reveal`"
                      + (f"; agent approval bounds unchecked for {len(unchecked)}" if unchecked else ""),
            f"{agents} approval(s) answered by agents"), (problems or unchecked)[:20], warn=not problems)


def _run_bound(snap):
    """The run bound (approval_agent.run.clean) of policy snapshot `snap` (bytes): () when the policy has no
    approval_agent; None when there is no snapshot or it can't be read, `run` included (not an object, its `clean` not a
    list of strings)."""
    try:
        aa = loads_strict(snap).get("approval_agent") if snap else None
    except (ValueError, TypeError, AttributeError):
        return None
    if snap is None or aa is not None and not isinstance(aa, dict):
        return None
    run = (aa or {}).get("run", {})
    clean = run.get("clean", ()) if isinstance(run, dict) else None
    return tuple(clean) if isinstance(clean, (list, tuple)) and all(isinstance(c, str) for c in clean) else None


def _ai_approvals(rep, runs, policies):
    """The AI approver's records (docs/approvals.md#the-ai-approver), on a line of their own when the bundle has any: the
    `ai` of approval requests, what AI answers relied on (`relied_on`), and its playbook, precedent and circuit-
    breaker records. An AI yes that decided (an agent's `approval` that approves, of a request with `ai`) carries
    `relied_on` with mode enforce, two answers that approve and a person's precedent, the request's policy hash, and
    no person's rejection of a call like it; with the snapshot of the policy it names, none of the labels its run
    carried is one the policy's approval_agent run bound names: those the signer says it read (`relied_on.labels`)
    and those the run's own run.label records add and clear, replayed up to the yes and up to its consume. That is
    checked on a line of its own, `AI run bound`, when any AI yes had a label either way, which also fails when the
    bundle has no readable snapshot of the policy such a yes cites (a bundle can leave a snapshot out, never its
    signed records; a snapshot whose approval_agent.run isn't an object can't be read). A precedent it names, when
    the bundle holds it, and any person's rejection the bundle holds of a call like it, count as the signer counts
    them: a person's own answer (not a self-approval, not break-glass) to a request with the same precedent key (its
    digest), tenant and requester, made in a run clean when asked and when answered (run_clean), before the answer
    and at most PRECEDENT_S before it, not revoked as a precedent (precedent.revoked) before it. A named precedent
    that doesn't count, or a rejection that does, fails the line; a named precedent the bundle doesn't hold (often
    another run's) is counted, not checked."""
    events = sorted((r["event"] for rs in runs.values() for r in rs), key=lambda e: e["seq"])
    asked, answered, gone, broken, bound_broken = {}, {}, {}, [], []
    yes = shadow = checked = outside = changes = labelled = 0
    carried, held, consumed = {}, {}, {}   # the labels each run's records add and clear, as of each record of note
    for e in events:
        d, key = e["data"], (e.get("tenant"), e["data"].get("approval_id"))
        have = carried.setdefault((e.get("tenant"), e.get("run_id")), set())
        if e.get("type") == "run.label" and isinstance(d.get("label"), str):
            (have.add if d.get("action") == "add" else have.discard)(d["label"])
        elif e.get("type") in ("approval", "approval.consumed"):
            (held if e["type"] == "approval" else consumed).setdefault(e["seq"] if e["type"] == "approval" else key,
                                                                         set(have))
        if e.get("type") == "approval.request" and "ai" in d:
            asked[key] = e
        elif e.get("type") == "approval" and d.get("approver_kind") != "agent":
            answered[key] = e
        elif e.get("type") in ("playbook.entry", "precedent.revoked", "approver.enabled", "approver.switched"):
            changes += 1
            if e["type"] == "precedent.revoked":
                gone.setdefault((e.get("tenant"), d["approval_id"]), e["seq"])

    def when(e):
        return datetime.datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()

    def discounted(p, pa, e):
        """Why person's answer `p` (to request `pa`) doesn't count as a precedent at AI answer `e`, or None."""
        return ("was self-approved" if p["data"].get("self_approved") else
                "was a break-glass answer" if p["data"].get("break_glass") else
                "was made in a run that wasn't clean" if not (pa["data"]["ai"]["clean"]
                                                              and p["data"].get("run_clean") is True) else
                "came after the answer" if p["seq"] > e["seq"] else
                f"is more than {PRECEDENT_S // 86400} days older than the answer" if when(e) - when(p) > PRECEDENT_S
                else "was revoked as a precedent before the answer"
                if gone.get((e.get("tenant"), p["data"]["approval_id"]), e["seq"]) < e["seq"] else None)
    for e in events:
        d = e["data"]
        if e.get("type") == "approval.suggested" and "relied_on" in d:
            shadow += 1
        if not (e.get("type") == "approval" and d.get("approver_kind") == "agent" and d.get("decision") == "approve"):
            continue
        mine = asked.get((e.get("tenant"), d.get("approval_id")))
        if mine is None:   # an agent approver bounded by argument fields, or a request outside the bundle
            continue
        yes, at, x = yes + 1, f"seq {e['seq']}", d.get("relied_on")
        if x is None or x["mode"] != "enforce" or [a["decision"] for a in x.get("answers", ())] != ["approve"] * 2:
            broken.append(f"{at}: an AI yes that decided without two answers that approve")
            continue
        if not x["precedents"]["approve"] or x["precedents"]["reject"]:
            broken.append(f"{at}: an AI yes without a person's precedent, or with a person's rejection of a call like it")
        if x["policy_hash"] != mine["data"]["policy_hash"]:
            broken.append(f"{at}: an AI yes that cites policy {x['policy_hash']}, not the one its call was held under")
        # the run bound of the policy it cites decides whether the labels the run carried let it answer: those the
        # signer read, and those the run's own records held at the yes and at its consume
        ways = (("that carried {}", set(x["labels"])), ("whose records held {} at the yes", held[e["seq"]]),
                ("whose records held {} at its consume", consumed.get((e.get("tenant"), d.get("approval_id")), set())))
        if any(ls for _, ls in ways):
            labelled, bound = labelled + 1, _run_bound(policies.get(x["policy_hash"]))
            if bound is None:
                had = ", ".join(sorted(set().union(*(ls for _, ls in ways))))
                bound_broken.append(f"{at}: an AI yes in a run that carried {had}, under policy {x['policy_hash']}, "
                                    "whose snapshot the bundle doesn't hold (or can't be read): export the run with its "
                                    "policy snapshots")
            for how, ls in ways if bound is not None else ():
                if ls & set(bound):
                    bound_broken.append(f"{at}: an AI yes in a run {how.format(sorted(ls & set(bound))[0])}, which "
                                        "the policy's run bound names")
        for pid in x["precedents"]["approve"]:
            p, pa = answered.get((e.get("tenant"), pid)), asked.get((e.get("tenant"), pid))
            if p is None or pa is None:
                outside += 1
                continue
            checked += 1
            why = ("is no person's approval" if p["data"].get("decision") != "approve" else
                   "is of another kind of call" if pa["data"]["ai"]["digest"] != mine["data"]["ai"]["digest"] else
                   "is another requester's" if pa["data"]["requester"] != mine["data"]["requester"] else
                   discounted(p, pa, e))
            if why:
                broken.append(f"{at}: precedent {pid[:64]} {why}")
        for (tenant, pid), p in answered.items():   # a rejection that counted, named or not
            pa = asked.get((tenant, pid))
            if tenant == e.get("tenant") and pa is not None and p["data"].get("decision") == "reject" \
                    and pa["data"]["ai"]["digest"] == mine["data"]["ai"]["digest"] \
                    and pa["data"]["requester"] == mine["data"]["requester"] and discounted(p, pa, e) is None:
                broken.append(f"{at}: a person's rejection of a call like it ({pid[:64]}) counted when the AI said yes")
    if asked or shadow or changes:   # a bundle without the AI approver keeps the report it always had
        rep.check("AI approvals", not broken,
                  f"{yes} AI approval(s) that decided, each with two answers that agree and a person's precedent "
                  f"({checked} precedent(s) checked in this bundle, {outside} in runs it doesn't hold); {shadow} "
                  f"shadow suggestion(s); {changes} switch, playbook, precedent and circuit-breaker record(s)",
                  broken[:20])
    if labelled:
        rep.check("AI run bound", not bound_broken, f"{labelled} AI approval(s) in a run that carried a label, each "
                  "read against the run bound of the policy snapshot it cites", bound_broken[:20])


def _coverage(matrices, k):
    """One class of the coverage matrix line: its weakest status in `matrices`, with the layers behind it."""
    cs = [m[k] for m in matrices]
    status = min((c["status"] for c in cs), key=COVERED.index)
    layers = sorted({x for c in cs for x in c["layers"]}) + (["asserted"] if any(c.get("asserted") for c in cs) else [])
    return f"{k.replace('_', ' ')} " + ("not covered" if status == "none" else status + (
        f" ({', '.join(layers)})" if layers else ""))


CONTAINMENT = ("incident.opened", "incident.updated", "run.held", "run.quarantined", "run.resumed")
FIRES = ("policy.decision", "approval.consumed", "capture.gap", "trace.tamper", "refusal.summary",
         "reconcile.unexplained_effect")
RECOMPUTED = ("sequence", "limit", "denied_calls", "provenance", "executed_against_policy", "class_mismatch")


def _detector(policies, h, unbundled):
    """A detect.Detector of the bundled compiled policy whose policy_hash is `h`, or None: `h` goes to `unbundled`
    when `policies` lacks it (its incidents stay signer-asserted)."""
    from tracekit.signer import detect
    if h not in policies:
        unbundled.add(str(h)[:80])
        return None
    return detect.Detector(detect.Rules(loads_strict(policies[h])))


def _incidents(rep, runs, policies):
    """The `incidents` line: cited records, incidents recomputed from their run, responses honoured (module
    docstring)."""
    from tracekit.signer import detect
    by_run = {rs[0]["event"].get("run_id"): [r["event"] for r in rs] for rs in runs.values()}
    if not any(e.get("type") in CONTAINMENT for es in by_run.values() for e in es):
        return
    problems, checked, pointers, unbundled = [], 0, set(), set()
    opened = {e["data"]["incident_id"]: e for es in by_run.values() for e in es if e["type"] == "incident.opened"}
    for rid, events in by_run.items():
        mine = []
        for e in events:
            d = e["data"]
            if e["type"] not in ("incident.opened", "incident.updated"):
                continue
            for c in d["cites"]:
                cited = by_run.get(c["run_id"])
                if cited is not None and (c["run_seq"] >= len(cited) or cited[c["run_seq"]]["type"] not in FIRES):
                    problems.append(f"seq {e['seq']}: incident {d['incident_id']} cites {c['run_id'][:128]} run_seq "
                                    f"{c['run_seq']}, which is not a record that fires a trigger")
            if e["type"] == "incident.updated":
                continue
            if d["trigger"] == "detector_unavailable":
                c = d["cites"][0] if len(d["cites"]) == 1 else {}
                cited = by_run.get(c.get("run_id"), [])
                ok = c.get("run_seq", len(cited)) < len(cited) and cited[c["run_seq"]]["type"] == "policy.decision" \
                    and cited[c["run_seq"]]["data"].get("detect", {}).get("state") == "unavailable"
                checked += ok
                if not ok:
                    problems.append(f"seq {e['seq']}: incident {d['incident_id']} (detector_unavailable) cites no "
                                    "decision whose detection state was unavailable")
            elif d["scope"]["kind"] == "run" and d["trigger"] in RECOMPUTED and \
                    all(c["run_id"] == rid for c in d["cites"]):
                mine.append(e)
        hashes = {e["data"].get("policy_hash") for e in events if e["type"] == "policy.decision"}
        det = mine and len(hashes) == 1 and _detector(policies, next(iter(hashes)), unbundled)
        if det:
            st, expected = detect.new(det.engine.policy_hash), []
            for e in events:
                if any(e is x for x in mine):
                    d = e["data"]
                    hit = next((x for x in expected if (x["trigger"], x["rule_ids"], x["cites"], x["mode"]) ==
                                (d["trigger"], d["rule_ids"], d["cites"], d.get("mode"))), None)
                    if hit:
                        expected.remove(hit)
                        checked += 1
                        if hit["mode"] == "enforce" and hit["would"] and not d.get("actions") and "reason" not in d:
                            problems.append(f"seq {e['seq']}: incident {d['incident_id']} ({d['trigger']}) is enforced "
                                            f"under policy {det.engine.policy_hash[:80]} but records no response "
                                            f"({', '.join(hit['would'])}) and no reason")
                    else:
                        problems.append(f"seq {e['seq']}: incident {d['incident_id']} ({d['trigger']}) does not follow "
                                        f"from the run's records under policy {det.engine.policy_hash[:80]}")
                expected += [d for t, d in det.observe(detect.Plain, st, e)[1] if t == "incident.opened"]
        problems += _honoured(events, pointers)
    n = len(opened) + len(pointers - opened.keys())
    rep.check("incidents", not problems, _found(problems, f"{n} incident(s): {checked} checked against the bundle, "
                                                          f"{n - checked} signer-asserted (operator, cross-run, under "
                                                          "several policies, or under a policy not in the bundle)",
                                                f"{n} incident(s)"), problems[:20])
    if unbundled:
        rep.check("incident policies", False, f"{len(unbundled)} cited policy(ies) not in the bundle: their incidents "
                  "are signer-asserted, not recomputed (export the run with the signer's config, which bundles the "
                  "policies its records cite)", sorted(unbundled)[:20], warn=True)


def _labels(rep, runs, policies):
    """The `run labels` line (module docstring): each run's labels replayed from its records under the compiled
    policies the bundle (or the trust config) carries for the policy_hashes its decisions name, each record under its
    own (_policies_at); signer-asserted when one is missing, and so is each label a run inherits (the run it names is
    another bundle's). A `label policies` warning names each policy a run was decided under that neither carries: its
    labels, or one a signer left out, can't be replayed. A run condition rule on the labels field is searched as the
    signer compiles it (labels._compiled), within one budget for the bundle (linear.Budget): a pattern the signer
    would have refused, or searches past the budget, fail the check."""
    from tracekit.policy2 import linear
    from tracekit.signer import detect, labels
    problems, checked, asserted, unbundled, inherited, budget = [], 0, 0, set(), [], linear.Budget()
    refused = set()
    for rs in runs.values():
        events = [r["event"] for r in rs if isinstance(r["event"].get("data"), dict)]
        marked = any(e.get("type") == "run.label" or e.get("type") == "policy.decision" and "run_labels" in e["data"]
                     for e in events)
        hashes = {str(e["data"]["policy_hash"]) for e in events if e.get("type") == "policy.decision"
                  and "policy_hash" in e["data"]}
        unbundled |= {h[:80] for h in hashes if h not in policies}
        if not hashes or not hashes <= policies.keys():
            asserted += marked
            continue
        srcs = {h: labels.Sources(detect.Rules(loads_strict(policies[h]))) for h in sorted(hashes)}
        refused |= {(h[:80], str(rid)[:64]) for h, src in srcs.items() for rid in src.refused}
        if marked or any(src.tracked for src in srcs.values()):
            checked += 1
            try:
                problems += _run_labels(events, srcs, inherited, budget)
            except linear.Spent as e:
                problems.append(f"{e}: the rest of the bundle's runs weren't replayed")
                break
    problems = [f"policy {h}: {rid} reads the labels with a pattern the signer would refuse (outside the RE2 subset "
                "check_pattern accepts, or too large): not replayed" for h, rid in sorted(refused)] + problems
    if checked or asserted:
        rep.check("run labels", not problems, _found(problems, f"{checked} run(s) replayed under their policies, "
                                                               f"{asserted} signer-asserted (under a policy not in "
                                                               "the bundle)"
                                                     + (f"; {len(inherited)} label(s) inherited from another run of "
                                                        "the requester, signer-asserted (that run's bundle shows its "
                                                        "add)" if inherited else ""), "run labels"),
                  problems[:20])
    if unbundled:
        rep.check("label policies", False, f"{len(unbundled)} policy(ies) neither in the bundle nor the trust config: "
                  "the labels of the runs decided under them are signer-asserted, not replayed, so one a signer left "
                  "out wouldn't show (export the run with the signer's config, which bundles the policies its records "
                  "cite, or add the policy's text to the trust config's `policies`)", sorted(unbundled)[:20],
                  warn=True)


def _policy_binding(rep, runs):
    """The policy-liveness check (#1367, module docstring): whether each policy.decision names the
    (policy_hash, engine) that was actually bound at that point in its own run's chain, not just a
    policy_hash that happens to exist somewhere. The active binding comes from this run's own ext
    policy.bound records (format 1.9, the signer writes one at a run's first decision and again
    whenever the policy live at a decision differs from the one last bound), in run_seq order;
    nothing outside this one run's chain is needed, so a single-run bundle answers it alone. A
    decision before any binding is unverifiable for this check alone, never silently read as
    matching, and never changes the bundle's integrity verdict or exit code the way a real mismatch
    does: that is its own, separate, failing check, nor is it a warning (an ext name is not
    critical: a bundle from before this field existed, or an older verifier, reads it the same way)."""
    verified, mismatches, unverifiable = 0, [], 0
    for name, rs in runs.items():
        events = [r["event"] for r in rs if isinstance(r["event"].get("data"), dict)]
        active = None
        for e in events:
            d, t = e.get("data", {}), e.get("type")
            if t == "ext" and d.get("name") == "policy.bound" and "policy_hash" in d and "engine" in d:
                active = (d["policy_hash"], d["engine"])
            elif t == "policy.decision" and "policy_hash" in d:
                seen = (d["policy_hash"], d.get("engine"))
                if active is None:
                    unverifiable += 1
                elif seen != active:
                    mismatches.append(f"{name[:80]} seq {e.get('seq')}: decision names "
                                       f"{str(seen[0])[:80]}/{seen[1]}, {str(active[0])[:80]}/{active[1]} was bound")
                else:
                    verified += 1
    if verified or mismatches:
        rep.check("policy binding", not mismatches,
                  _found(mismatches, f"{verified} decision(s) matched the policy bound at that point",
                         "policy binding"), mismatches[:20])
    if unverifiable:
        rep.check("policy binding (unverifiable)", True,
                  f"{unverifiable} decision(s) with no ext policy.bound before them: a bundle from before this ext "
                  "name existed, or a run whose first decision an older signer or verifier made, reads as "
                  "unverifiable for this one check, not as a failure")


def _policies_at(events, srcs):
    """The policies (labels.Sources) each of a run's records is replayed under, `srcs` {policy_hash: Sources} holding
    each one its decisions name: a decision's own; another record's, that of the decision before it (the first one's
    before any) and, between two decisions under different policies, the next one's too (the signer restarted under
    another policy somewhere between them)."""
    if len(srcs) == 1:
        return [list(srcs.values())] * len(events)
    named = [str(e["data"]["policy_hash"]) if e.get("type") == "policy.decision" and "policy_hash" in e["data"]
             else None for e in events]
    after, nxt = None, []
    for h in reversed(named):
        after = h or after
        nxt.append(after)
    before, out = None, []
    for h, n in zip(named, reversed(nxt)):
        before = h or before
        out.append([srcs[x] for x in dict.fromkeys((before or n, n or before))])
    return out


def _run_labels(events, srcs, inherited, budget=None):
    """The problems of one run's labels under labels.Sources `srcs` (policy_hash -> Sources), each record replayed under
    its policy (_policies_at): a label a record sets that no run.label adds before the run's next decision or consume
    (or its end), where a record replayed under two policies owes only what both set and may add what either does; an
    add the record it cites doesn't set, or of a label carried; an inherited add of a label no run condition reads; a
    clear of a label not carried, or by the run's owner; a decision whose run_labels the run didn't carry (nor its own
    rules set) or that don't cover each run condition rule it names. Each inherited add of a label its policy reads goes
    to `inherited`, (where, label, the add it cites). A label pattern's searches spend `budget` (linear.Budget; a fresh
    one without), raising linear.Spent when it runs out."""
    from tracekit.policy2 import linear
    budget = budget or linear.Budget()
    problems, carried, owed, may, asked, decided, owner, seqs, callers, harness_seqs = \
        [], set(), {}, {}, {}, {}, None, {}, set(), set()
    key = lambda x: x if isinstance(x, str) else None   # noqa: E731 (a schema-invalid id names nothing)
    for e, cands in zip(events, _policies_at(events, srcs)):
        t, d, where, src = e.get("type"), e["data"], f"seq {e.get('seq')}", cands[0]
        if not isinstance(e.get("run_seq"), int):   # schema-invalid: its schema check fails it
            continue
        seqs[e["run_seq"]] = e.get("seq")
        if t == "ext" and e.get("source") == "signer" and isinstance(d, dict) and d.get("name") == "approval.harness" \
                and d.get("in_place_of_gap") is True:
            harness_seqs.add(e["run_seq"])
        if t == "run.registered" and isinstance(d.get("identity"), dict):
            owner = f"{d['identity'].get('scheme')}:{d['identity'].get('subject')}"
        if t in ("run.registered", "run.writer"):   # the client a gateway registered it for, a writer: requesters
            callers.add(d.get("caller") if t == "run.registered" else d.get("identity"))
        if t == "run.label" and d.get("action") == "clear" and "run_id" in d:   # an ended run's, in the signer run
            continue
        if t == "run.label":
            x = key(d.get("label"))
            if d.get("action") == "add":
                if x is not None and x in carried:
                    problems.append(f"{where}: adds {x[:32]}, which the run carries already")
                elif "inherited" in d and any(x in c.tracked for c in cands):
                    inherited.append((where, x, d["inherited"]))
                elif "inherited" in d:
                    problems.append(f"{where}: inherits {str(x)[:32]}, which the run's policy doesn't read")
                elif x is None or d.get("source") not in (owed.get(x), may.get(x)) or d.get("source") is None:
                    problems.append(f"{where}: adds {str(x)[:32]} citing run_seq {str(d.get('source'))[:20]}, which "
                                    "doesn't set it under the run's policy")
                elif d.get("source") in harness_seqs and d.get("app_allowed") is not True:
                    problems.append(f"{where}: adds {x[:32]} citing approval.harness at run_seq {d.get('source')} "
                                    "without app_allowed: true")
                elif d.get("app_allowed") is True and d.get("source") not in harness_seqs:
                    problems.append(f"{where}: sets app_allowed, but run_seq {d.get('source')} is not an in-place "
                                    "approval.harness")
                if x is not None:
                    owed.pop(x, None)
                    may.pop(x, None)
                    carried.add(x)
            elif x not in carried:
                problems.append(f"{where}: clears {str(x)[:32]}, which the run doesn't carry")
            elif d.get("identity") == owner and d.get("self_cleared") is not True:
                problems.append(f"{where}: {str(x)[:32]} cleared by the run's own owner")
            elif d.get("identity") in callers and d.get("self_cleared") is not True:
                problems.append(f"{where}: {str(x)[:32]} cleared by a requester of the run (a writer or a gateway's "
                                "caller)")
            else:
                carried.discard(x)
            continue
        if t in ("policy.decision", "approval.consumed"):
            problems += [f"seq {seqs.get(s)}: sets {x}, which no run.label adds before {where}" for x, s in owed.items()]
            carried |= owed.keys()
            owed, may = {}, {}
        ids = [i for i in d.get("rule_ids") if isinstance(i, str)] if isinstance(d.get("rule_ids"), list) else []
        if t == "policy.decision":
            have = carried | {src.label[i] for i in ids if i in src.label}
            used = {x for x in d.get("run_labels") if isinstance(x, str)} if isinstance(d.get("run_labels"), list) \
                else set()
            problems += [f"{where}: run_labels names {x[:32]}, which the run didn't carry" for x in sorted(used - have)]
            problems += [f"{where}: {i} applied without run_labels naming {', '.join(sorted(src.when[i]))}"
                         for i in ids if i in src.when and not src.when[i] <= used]
            # a run condition on the labels field, replayed from the call's rule ids and what the run carried, as
            # Engine.condition matches it (not for a retry the signer answers from its memo, nor a harness call, which
            # meets no run condition, nor a call none of whose rules has a label it reads)
            subject = policy_compile.labels_subject(ids, src.subject_labels)
            tool = d.get("tool") if isinstance(d.get("tool"), str) else None
            if subject and key(e.get("tool_call_id")) not in decided and tool and \
                    src.rules.tool_class(tool) != "harness":
                problems += [f"{where}: {rid} applies (the call's labels {subject}; the run carried "
                             f"{', '.join(sorted(src.when[rid]))}) but the decision doesn't name it"
                             for rid, rx, unless, cls in src.on_labels if rid not in ids and src.when[rid] <= have
                             and cls in (None, src.rules.tool_class(tool)) and rx(subject, budget)
                             and not (unless and unless(subject, budget))]
            if isinstance(d.get("caller"), str):
                callers.add(d["caller"])
            decided[key(e.get("tool_call_id"))] = {"tool": d.get("tool"), "rule_ids": ids}
        elif t == "approval.request" and isinstance(d.get("binding"), dict):
            asked[key(d.get("approval_id"))] = {"tool": d["binding"].get("tool"), "rule_ids": ids}
        call = {**d, "rule_ids": ids} if t == "policy.decision" else d
        sets = [c.sets({**e, "data": call}, lambda a: asked.get(key(a)), lambda c: decided.get(key(c))) for c in cands]
        need = set.intersection(*sets)
        for x in sorted(need - carried - owed.keys()):
            owed[x] = e["run_seq"]
        for x in sorted(set.union(*sets) - need - carried - owed.keys() - may.keys()):
            may[x] = e["run_seq"]
    return problems + [f"seq {seqs.get(s)}: sets {x}, which no run.label adds" for x, s in owed.items()]


def _honoured(events, pointers):
    """The problems of one run's records with the holds and quarantines they record; adds the incident ids of its
    run.held and run.quarantined records to `pointers`."""
    problems, held, quarantined, flight, asked, consumed, due = [], [], None, set(), {}, set(), {}
    for e in events:
        t, d, where = e["type"], e["data"], f"seq {e['seq']}"
        on = quarantined or " and ".join(held)
        if t == "policy.decision" and due and not quarantined:   # an enforced response is written before the next call
            problems += [f"seq {seq}: incident {i} enforces {a} on this run, which no run.held or run.quarantined "
                         "follows" for i, (seq, a) in due.items()]
            due.clear()
        if t == "incident.opened" and d["scope"] == {"kind": "run", "id": e["run_id"][:256]} and \
                {"hold", "quarantine"} & set(d["actions"]):
            due[d["incident_id"]] = (e["seq"], "quarantine" if "quarantine" in d["actions"] else "hold")
        elif t in ("run.held", "run.quarantined"):
            pointers.add(d["incident_id"])
            due.pop(d["incident_id"], None)
            flight |= {x["decision_id"] for x in d.get("in_flight", ())}
            if t == "run.quarantined":
                quarantined, held = d["incident_id"], []
            elif not quarantined and d["incident_id"] not in held:
                held.append(d["incident_id"])
        elif t == "run.resumed":
            held = [i for i in held if i != d["incident_id"]]
            if sorted(d.get("held_by", held)) != sorted(held):
                problems.append(f"{where}: run.resumed says {' and '.join(d['held_by']) or 'no incident'} still "
                                f"holds the run, its records {' and '.join(held) or 'none'}")
        elif t == "policy.decision" and on and (d["decision"] != "deny" if quarantined else d["decision"] != "deny" and (
                d["decision"] != "ask" or d.get("incident_id") not in held)):
            problems.append(f"{where}: {d['decision']} while the run is {'quarantined' if quarantined else 'held'} by "
                            f"incident {on}")
        elif t == "approval.request":
            asked[d["approval_id"]] = d.get("incident_id")
            if quarantined or held and d.get("incident_id") not in held:
                problems.append(f"{where}: an approval asked while the run is {'quarantined' if quarantined else 'held'}"
                                f" by incident {on}, not as its held call")
        elif t == "approval" and asked.get(d.get("approval_id")) and d["decision"] == "approve" and (
                d.get("approver_kind") == "agent" or d.get("self_approved") or "person" not in d and
                "person" not in d.get("approver_identity", {}) or d.get("incident_id") != asked[d["approval_id"]]):
            problems.append(f"{where}: a held call approved by other than a person, or without its incident id")
        elif t == "approval.consumed":
            if quarantined or held and asked.get(d["approval_id"]) not in held:
                problems.append(f"{where}: an approval consumed while the run is "
                                f"{'quarantined' if quarantined else 'held'} by incident {on}")
            elif asked.get(d["approval_id"]):
                consumed.add(e.get("tool_call_id"))
        elif t == "tool.result" and on and d.get("decision_id") not in flight and (
                quarantined or e.get("tool_call_id") not in consumed):
            problems.append(f"{where}: a result while the run is {'quarantined' if quarantined else 'held'} by incident "
                            f"{on}, of a call neither in flight then nor approved by a person for it")
    if not quarantined:
        problems += [f"seq {seq}: incident {i} enforces {a} on this run, which no run.held or run.quarantined follows"
                     for i, (seq, a) in due.items()]
    return problems


def _parted(run, names, pieces):
    """What is wrong with the parts of `run` (bundle_v2.run_files): `names`, its files in order, and `pieces`, their
    records. A run in one file has none; one in parts has part-0001 to part-n and no other file, each holding records,
    each one's first record the successor of the last of the part before it."""
    if names == [run]:
        return []
    stem, digits = run[:-len(".jsonl")], {n: PART.fullmatch(n)[2] for n in names if n != run}
    numbered = {int(d) for d in digits.values() if len(d) == 4 and d != "0000"}
    gaps = [i for i in range(1, max(numbered, default=0)) if i not in numbered]
    held = [(n, p) for n, p in zip(names, pieces) if p]
    return ([f"{run} and {names[1]}: one run in one file and in parts"] if run in names else []) \
        + [f"{n}: not a part's name (part-0001, part-0002, ...)" for n, d in digits.items()
           if len(d) != 4 or d == "0000"] \
        + ([f"{stem}.part-{gaps[0]:04d}.jsonl is missing" + (f", and {len(gaps) - 1} more part(s)" if gaps[1:] else "")]
           if gaps else []) \
        + [f"{n} holds no records" for n, p in zip(names, pieces) if not p] \
        + [f"{b} does not continue {a}" for (a, x), (b, y) in zip(held, held[1:])
           if y[0]["event"].get("run_prev_hash") != x[-1]["hash"]]


def _about(records):
    """(analyzes, replay_of, investigation) of a run's run.registered (Nones when it is not one)."""
    d = records[0]["event"].get("data") if records[0]["event"].get("type") == "run.registered" else None
    return tuple((d or {}).get(k) for k in ("analyzes", "replay_of", "investigation"))


def _about_one(runs):
    """Whether every run but one of the same tenant is a findings or replay run of that one."""
    main = [rs for rs in runs.values() if _about(rs)[:2] == (None, None)]
    if len(main) != 1:
        return False
    head = main[0][0]["event"]
    return all(rs is main[0] or (rs[0]["event"].get("tenant") == head.get("tenant")
                                 and head.get("run_id") in _about(rs)[:2]) for rs in runs.values())


def _exchanges(records):
    """The tool-use names of each response of a replay run's model calls, when every one is a gateway record and they
    pair up (as many requests as responses, at least one); else None."""
    ex = [r["event"] for r in records if r["event"].get("type") == "model.exchange"]
    phases = [e["data"].get("phase") for e in ex]
    if not ex or any(e.get("source") != "gateway" for e in ex) or phases.count("request") != phases.count("response"):
        return None
    return [[str(t.get("name")) for t in e["data"].get("tool_uses", ())] for e in ex if e["data"].get("phase") == "response"]


def _finding(f, where, about, analyzes, runs_by_id):
    """The problems of one why.finding whose replay runs are all in the bundle."""
    from tracekit.why.replay import clauses, holds, newcombe_diff, verdict_for, z_for
    problems, cited = [], [x["run_id"] for x in f["replay_runs"]] + [x["run_id"] for x in f.get("uncounted", ())]
    if len(set(cited)) != len(cited):
        problems.append(f"{where}: cites a replay run more than once")
    try:
        conds = clauses(f["target"])
    except ValueError:
        conds = []
        problems.append(f"{where}: its target is not a tracekit why target")
    tools = [(op, v) for k, op, v in conds if k == "tool"]
    only_tools = bool(conds) and len(tools) == len(conds)
    arms = {"control": [], "ablated": []}
    for x in [*f["replay_runs"], *f.get("uncounted", ())]:
        rid = x["run_id"][:128]
        if about.get(x["run_id"]) != (None, analyzes, f["investigation"]):
            problems.append(f"{where}: replay run {rid} is not in the bundle as a replay run of {str(analyzes)[:128]} "
                            f"in investigation {f['investigation'][:128]}")
            continue
        names = _exchanges(runs_by_id[x["run_id"]])
        one = f["rung"] == 1 or x.get("reason") == "ranking"
        if names is None or one and len(names) != 1:
            problems.append(f"{where}: replay run {rid} does not hold {'one' if one else 'its'} model call as gateway "
                            "model.exchange request and response records")
            continue
        if "reason" in x:
            if x["reason"] == "budget" and f["stopped"] != "budget":
                problems.append(f"{where}: leaves replay run {rid} uncounted for a budget stop it does not report")
            continue
        arms[x["arm"]].append(x["hit"])
        seen = tools and any(all(holds(op, name, v) for op, v in tools) for ns in names for name in ns)
        if tools and x["hit"] and not seen or only_tools and not x["hit"] and seen:
            problems.append(f"{where}: replay run {rid} is scored a {'hit' if x['hit'] else 'miss'}, but its gateway "
                            f"records {'hold no' if x['hit'] else 'hold a'} tool use the target names")
    n, (c, a) = f["n"], arms.values()
    p = [sum(h) / n if n else 0.0 for h in (c, a)]
    if (len(c), len(a)) != (n, n) or [round(x, 4) for x in p] != [f["p_with"], f["p_without"]] \
            or round(p[0] - p[1], 4) != f["effect"]:
        problems.append(f"{where}: its replay runs count {sum(c)}/{len(c)} with and {sum(a)}/{len(a)} without, not the "
                        f"n={n}, {f['p_with']} and {f['p_without']} (effect {f['effect']}) it reports")
        return problems
    lo, hi = newcombe_diff(sum(c), n, sum(a), n, z_for(f["looks"] * f["family"])) if n else (-1.0, 1.0)
    verdict = "inconclusive" if f["stopped"] == "budget" else verdict_for(lo, hi, f["applied"], f["min_effect"])
    if not f["interval"][0] <= f["interval"][1] or f["interval"] != [round(lo, 4), round(hi, 4)] \
            or f["verdict"] != verdict:
        problems.append(f"{where}: its outcomes give the interval [{lo:.4f}, {hi:.4f}] and the verdict {verdict}, not "
                        f"the {f['interval']} and {f['verdict']} it reports")
    return problems


def _findings(rep, runs):
    """The `findings` line: each why.finding's replay runs are bundled, are distinct replay runs of the run its
    findings run analyses in its investigation, each holding its model calls as gateway records (one for rung 1), a
    `tool` target's outcomes agree with the tool uses those records name, and the outcomes count to its n, rates and
    effect and give its interval and verdict; every replay run of an investigation with findings is counted by one,
    or listed as uncounted (the ranking's calls, arms of a budget stop). Outside a findings bundle (one run with its
    findings and replay runs) a finding whose replay runs are absent is a warning: not counted, not failed."""
    by_id = {rs[0]["event"].get("run_id"): rs for rs in runs.values()}
    about = {rid: _about(rs) for rid, rs in by_id.items()}
    complete = _about_one(runs)
    found, problems, uncounted, named, investigations = 0, [], [], set(), set()
    for rs in runs.values():
        analyzes = _about(rs)[0]
        for r in rs:
            if r["event"].get("type") != "why.finding":
                continue
            found, f, where = found + 1, r["event"]["data"], f"seq {r['event']['seq']}"
            ids = {x["run_id"] for x in [*f["replay_runs"], *f.get("uncounted", ())]}
            if not complete and not ids <= about.keys():
                uncounted.append(f"{where}: its replay runs are not in the bundle")
                continue
            named |= ids
            investigations.add(f["investigation"])
            problems += _finding(f, where, about, analyzes, by_id)
    stray = sorted(rid for rid, a in about.items() if a[1] is not None and rid not in named) if complete else []
    problems += [f"replay run {rid[:128]} of investigation {str(about[rid][2])[:128]} is counted by no finding" for rid in stray
                 if about[rid][2] in investigations]
    if found > len(uncounted):
        rep.check("findings", not problems, _found(problems, f"{found - len(uncounted)} tracekit why finding(s), each "
                                                             "counted from its replay runs",
                                                   f"{found - len(uncounted)} tracekit why finding(s)"), problems[:20])
    if uncounted:
        rep.check("findings counted", False, f"{len(uncounted)} finding(s) not counted: export the analysed run with "
                  "`tracekit export --v2 --run <run> --with-findings` to count them", uncounted[:20], warn=True)
    orphans = [rid for rid in stray if about[rid][2] not in investigations]
    if orphans:
        rep.check("replay runs", False, f"{len(orphans)} replay run(s) of investigations with no finding in the bundle",
                  [rid[:128] for rid in orphans[:20]], warn=True)


def _seq_hashes(records):
    """{run_seq: record hash} of a run's records."""
    return {r["event"].get("run_seq"): r["hash"] for r in records}


def _author(records):
    """('scheme:subject', signer_isolation) of a run's run.registered (Nones when it is not one)."""
    e = records[0]["event"]
    d = e.get("data") if e.get("type") == "run.registered" else {}
    i = d.get("identity")
    return (f"{i['scheme']}:{i['subject']}" if i else None), d.get("signer_isolation")


def _label(records, target, pinned):
    """(the author label of findings run `records` about run `target`, why it is self-asserted or None) (module
    docstring: Signed findings). `pinned`: the trust config's `analyzers`."""
    (author, isolation), (theirs, their_isolation) = _author(records), _author(target)
    if author == theirs or "same-user" in (isolation, their_isolation):
        return "self-asserted", (f"its author {str(author)[:256]} is the analysed run's identity" if author == theirs
                                 else "the signer runs as the same user as a client (signer_isolation same-user)")
    return ("independent" if author in pinned else f"unpinned author {str(author)[:256]}"), None


def _verdict(v):
    """What is wrong with a signed finding's verdict `v` (VERDICT; its asserted model, families and window), or None."""
    if not isinstance(v, dict) or not isinstance(v.get("rule"), str) or not _RULE.fullmatch(v["rule"]) or any(
            v.get(k) not in VERDICT[k] for k in ("kind", "severity")):
        return "its verdict has no kind, rule and severity of a signed finding"
    a, f, w = v.get("asserted"), v.get("families"), v.get("window")
    fams = (*rpc_schema.MODEL_FAMILIES, None)
    bad = [k for k, allowed in VERDICT.items() if k in v and v[k] not in allowed] + [k for k, ok in (
        ("asserted", isinstance(a, dict) and all(isinstance(a.get(x), str) and _MODEL.fullmatch(a[x]) for x in (
            "model", "version")) and isinstance(a.get("prompt_hash"), str) and _DIGEST.fullmatch(a["prompt_hash"])),
        ("families", isinstance(f, dict) and f.get("reviewer") in fams and isinstance(f.get("agent"), list)
         and all(x in fams[:-1] for x in f["agent"])),
        ("window", isinstance(w, dict) and all(type(w.get(x)) in (int, float) and w[x] >= 0
                                               for x in ("grace_s", "skew_s")))) if k in v and not ok]
    return f"its verdict's {', '.join(bad)} is not what a signed finding holds" if bad else None


def _reviews(rep, runs, pinned):
    """The `reviews` line, and `reviews counted` for signed findings whose analysed run is not in the bundle (module
    docstring: Signed findings). `pinned`: the trust config's `analyzers`."""
    by_id = {rs[0]["event"].get("run_id"): rs for rs in runs.values()}
    total, labels, problems, selfs, uncounted = 0, collections.Counter(), [], [], []
    hashes_of = {}   # analysed run id -> {run_seq: record hash}, built once however many findings runs cite it
    for rs in runs.values():
        reviews = [r["event"] for r in rs if r["event"].get("type") == "review"]
        signed = [e for e in reviews if "cites" in e["data"]]
        total, labels["imported"] = total + len(reviews), labels["imported"] + len(reviews) - len(signed)
        if not signed:
            continue
        problems += [f"seq {e['seq']}: {why}" for e in signed for why in [_verdict(e["data"]["verdict"])] if why]
        rid, analyzes = str(rs[0]["event"].get("run_id"))[:128], _about(rs)[0]
        if analyzes is None:
            problems += [f"seq {e['seq']}: a signed finding outside a findings run" for e in signed]
            continue
        target = by_id.get(analyzes)
        if target is None:
            labels["author not checked"] += len(signed)
            uncounted.append(f"findings run {rid}: run {str(analyzes)[:128]} is not in the bundle")
            continue
        if analyzes not in hashes_of:
            hashes_of[analyzes] = _seq_hashes(target)
        hashes = hashes_of[analyzes]
        # a run_seq of a schema-invalid cite that is no number names no record (as in JavaScript's Map)
        cited = [(e, c, hashes.get(c["run_seq"]) if type(c["run_seq"]) in (int, float) else None)
                 for e in signed for c in e["data"]["cites"]]
        problems += [f"seq {e['seq']}: cites run_seq {c['run_seq']} of run {str(analyzes)[:128]}, "
                     + ("which it does not have" if h is None else "whose hash differs")
                     for e, c, h in cited if h != c["hash"]]
        label, reason = _label(rs, target, pinned)
        if reason:
            selfs.append(f"findings run {rid}: {reason}")
        labels[label] += len(signed)
    if total:
        said = f"{total} review(s): " + ", ".join(f"{n} {k}" for k, n in sorted(labels.items()) if n)
        rep.check("reviews", not problems and not selfs, _found(problems, said, said), (problems or selfs)[:20],
                  warn=not problems)
        verdicts = [r["event"]["data"].get("verdict") for rs in runs.values() for r in rs   # signed findings only: an
                    if r["event"].get("type") == "review" and "cites" in r["event"]["data"]]   # imported one is a label
        sev = collections.Counter(str(v.get("severity"))[:16] for v in verdicts
                                  if isinstance(v, dict) and v.get("kind") == "finding")
        cov = sum(isinstance(v, dict) and v.get("kind") == "coverage" for v in verdicts)
        rep.findings = (f"{sum(sev.values())} finding(s)" + (" (" + ", ".join(
            f"{sev[s]} {s}" for s in SEVERITIES if sev[s]) + ")" if sev else "")
            + (f" and {cov} coverage review(s)" if cov else "") + "; " + ", ".join(
                f"{n} {k}" for k, n in sorted(labels.items()) if n) + " (an opinion of the run, not its integrity)")
    if uncounted:
        rep.check("reviews counted", False, f"{labels['author not checked']} signed finding(s) not counted: export the "
                  "analysed run with `tracekit export --v2 --run <run> --with-findings` to check their citations",
                  uncounted[:20], warn=True)


def _constraints(rep, runs):
    """The `constraints` line: live constraints added, and the calls they held, each after one in its run (module
    docstring: Live constraints)."""
    added, held, problems = 0, 0, []
    for rs in runs.values():
        seen = False
        for r in rs:
            e = r["event"]
            if e.get("type") == "constraint.added":
                added, seen = added + 1, True
            elif e.get("type") == "policy.decision" and isinstance(e["data"].get("rule_ids"), list) \
                    and "TK-CONSTRAINT" in e["data"]["rule_ids"]:   # a schema-invalid string is no list of ids
                held += 1
                if not seen or e["data"].get("decision") != "ask":
                    problems.append(f"seq {e['seq']}: a {str(e['data'].get('decision'))[:16]} held by TK-CONSTRAINT "
                                    + ("before any constraint.added in its run" if not seen else "is no ask"))
    if added or held:
        rep.check("constraints", not problems, _found(problems, f"{added} live constraint(s) added; {held} call(s) "
                                                                "held by them", "the calls held by live constraints"),
                  problems[:20])


def _run_set(rep, files, trust, witnesses, origin, size, runs, included, check_record):
    """The run-set line (COMPLETE or INCOMPLETE) and the log tail line. Returns the (seq, hash) of every key.retire
    the registry range points to, the highest seq the range points to when it starts at registry size 0 (else -1):
    every key.retire up to there is in the range, the pinned cosignatures of each registry note, and the records of
    registry/records.jsonl it checked, each the one its leaf points to."""
    rs, problems = loads_strict(files["registry/run-set.json"]), []
    tsalt = base64.b64decode(rs["tenant_salt"], validate=True)
    lo, hi, reg_origin = rs["from"], rs["to"], registry.origin(origin, tsalt)
    span = f"registry {lo}..{hi}"
    if type(lo) is not int or type(hi) is not int:
        rep.check("run-set", False, f"INCOMPLETE, {span}", ["the registry range is not two integers"])
        return [], -1, [], []
    # the registry notes are signed by the record log's own pinned key, under the registry origin
    vkeys = [checkpoint.vkey(reg_origin, *checkpoint.parse_vkey(k)[2:]) for k in trust["logs"]
             if checkpoint.parse_vkey(k)[0] == origin]
    roots, reg_cosigs = {}, []
    for n in sorted({lo, hi} - {0}):
        try:
            _, n2, roots[n], c = checkpoint.open_note(files[f"checkpoints/registry-{n}.note"], vkeys, list(witnesses))
            reg_cosigs.append(c)
            if len(c) < trust["witnesses_required"]:
                problems.append(f"registry checkpoint at size {n}: {len(c)} pinned cosignature(s), "
                                f"{trust['witnesses_required']} required")
        except (checkpoint.NoteError, KeyError) as e:
            n2 = f"unusable ({type(e).__name__}: {e})"
        if n2 != n:
            problems.append(f"registry checkpoint at size {n}: {n2}")
    if problems or not 0 <= lo <= hi or hi == 0:
        rep.check("run-set", False, f"INCOMPLETE, {span}", problems or [f"bad registry range {lo}..{hi}"])
        return [], -1, reg_cosigs, []
    if 0 < lo < hi and not verify_consistency(lo, hi, roots[lo], roots[hi], [
            base64.b64decode(p, validate=True) for p in rs["consistency"]]):
        problems.append(f"registry checkpoint {lo} is not a prefix of {hi}")
    elif not 0 < lo < hi and rs["consistency"] != []:   # a range from 0, or empty, has no consistency proof
        problems.append(f"a consistency proof for registry {lo}..{hi}, which has none")
    leaves, lines, pointed = rs["leaves"], _jsonl(files["registry/records.jsonl"]), []
    if len(leaves) != hi - lo:
        problems.append(f"{hi - lo} leaves in {lo}..{hi}, {len(leaves)} in the bundle: a leaf is missing")
    if len(lines) != len(leaves):   # §9: the record each leaf points to, in leaf order, and nothing else
        problems.append(f"{len(lines)} record(s) in registry/records.jsonl for {len(leaves)} leaves: one per leaf, "
                        "in leaf order")
    registered, finals, retired, closed, tenant, targets, top, gaps = {}, {}, [], None, None, set(), -1, {}
    for i, x in enumerate(leaves[:hi - lo], lo):
        leaf = base64.b64decode(x["leaf"], validate=True)
        if not verify_inclusion(i, hi, leaf_hash(leaf), [base64.b64decode(p, validate=True) for p in x["inclusion"]],
                                roots.get(hi)):
            problems.append(f"leaf {i} is not in the registry tree of size {hi}")
            continue
        typ, run_hash, log_id, seq, h = registry.parse(leaf)
        top = max(top, seq)   # the registry note proves the leaf, whatever record the bundle has for it
        r = lines[i - lo] if i - lo < len(lines) else None
        e = r and r["event"]
        if (r is None or e["seq"] != seq or r["hash"] != h or e["type"] != typ or e["log_id"] != log_id
                or not included(r) or registry.run_hash(tsalt, e["run_id"]) != run_hash
                or typ not in registry.SIGNER_LEAVES and tenant not in (None, e["tenant"])):
            problems.append(f"leaf {i} points to a missing or different record (seq {seq})")
            continue
        check_record(r, problems)
        pointed.append(r)
        if typ in ("run.registered", "run.final"):
            targets.add(run_name(e["tenant"], e["run_id"]))
        if typ == "run.registered":   # one per run: a second is a second run under its name, which counting by name hides
            if e["run_id"] in registered:
                problems.append(f"a second run.registered for run {e['run_id'][:200]!r} (seq {seq})")
            tenant, registered[e["run_id"]] = e["tenant"], r
        elif typ == "run.final":
            tenant = e["tenant"]
            if e["run_id"] in finals:
                problems.append(f"a second run.final for run {e['run_id'][:200]!r} (seq {seq})")
            finals[e["run_id"]] = r
        elif typ == "key.retire":
            retired.append((seq, h))
        elif typ == "log.closed":
            closed = e
        else:
            gaps[e["data"]["kind"]] = gaps.get(e["data"]["kind"], 0) + 1
    for run_id, final in finals.items():
        recs = runs.get(run_name(tenant, run_id))
        if (not recs or recs[-1]["hash"] != final["hash"]
                or run_id in registered and recs[0]["hash"] != registered[run_id]["hash"]):
            problems.append(f"run {run_id[:200]!r} is final in the range but its records are not in the bundle")
    for run_id, reg in registered.items():   # an open run in the bundle starts with its run.registered in the range
        recs = runs.get(run_name(tenant, run_id))
        if run_id not in finals and recs and recs[0]["hash"] != reg["hash"]:
            problems.append(f"run {run_id[:200]!r} is registered in the range by a record that is not its first")
    if any(rs[0]["event"].get("tenant") != tenant for rs in runs.values()):
        problems.append("a run in the bundle is not of the run-set's tenant")
    if len(set(runs) - targets) > 1:
        problems.append(f"{len(set(runs) - targets)} runs in the bundle, but only the selected run may be in no leaf "
                        "of the range")
    if closed and size > closed["data"]["final_seq"] + 1:
        problems.append(f"records after log.closed at seq {closed['seq']}")
    counted = ", ".join(f"{k} {n}" for k, n in sorted(gaps.items()))
    named = "" if tenant is None else f" of tenant {tenant[:64]!r}"
    # what the range holds, for a reader that needs every run of the tenant (tracekit analyze --v2's TK-X212)
    rep.run_set = {"from": lo, "registered": set(registered), "open": set(registered) - set(finals)} if not problems \
        else None
    rep.check("run-set", not problems, f"COMPLETE, {span}{named} ({len(registered)} runs registered, {len(finals)} "
                                       f"final, {len(set(registered) - set(finals))} open"
                                       + (f"; tenant-level gaps: {counted}" if gaps else "") + ")" if not problems else
              f"INCOMPLETE, {span}", problems)
    if lo > 0:   # a run registered before the range has its run.registered leaf there, which no line here checks
        rep.check("run-set", False, "registrations before the range aren't checked",
                  ["check a run-set from 0 or run `tracekit monitor`"], warn=True)
    if gaps:
        rep.check("tenant-level gaps", False, f"{sum(gaps.values())} in the range: {counted}", warn=True)
        # as _verify counts run records' (and adds them to these): what the signer missed, what ran against it, and the
        # informational kinds (no witness for a while, a late or skewed cosignature), which are neither
        rep.gaps = sum(n for k, n in gaps.items() if k not in (*INFO_GAPS, *AGAINST))
        rep.mismatches = sum(n for k, n in gaps.items() if k in AGAINST)
        rep.info = {k: n for k, n in gaps.items() if k in INFO_GAPS}
    rep.check("log tail", bool(closed), f"none: log.closed at seq {closed['seq']} is the last record" if closed else
              f"records after tree size {size} are unproven (no log.closed in the range)", warn=True)
    return retired, top if lo == 0 else -1, reg_cosigs, pointed


def _bridge(rep, key_records, v1_ledger, v1_key):
    bridges = [r["event"] for r in key_records if r["event"]["type"] == "signer.epoch" and "bridge" in r["event"]["data"]]
    b = bridges[0]["data"]["bridge"] if bridges else None
    if v1_ledger is None:
        if b:
            rep.notes.append(f"this log continues the v1 ledger of key {b['v1_kid']}; pass the v1 ledger and its "
                             "signer.pub to check the format bridge")
        return
    if b is None or bridges[0]["seq"] != 0 or len(bridges) > 1:
        rep.check("format bridge", False, "", ["the log does not start with one signer.epoch that bridges a v1 ledger"])
        return
    pub, kid = _load_trusted_key(v1_key)
    problems = [] if kid == b["v1_kid"] else [f"the v1 key is {kid}, the bridge retires {b['v1_kid']}"]
    prev, expect, last = GENESIS, 0, None   # last: (seq, hash, data) of the last v1 record up to the bridge
    for _, r, _ in read_records(v1_ledger):
        if not isinstance(r, dict):
            continue   # a torn line the v1 ledger set aside
        e = r.get("event") or {}
        seq = r.get("seq") if r.get("elided") else e.get("seq")
        if not isinstance(seq, int) or seq > b["v1_last_seq"]:
            problems.append(f"seq {seq!r}: v1 record after format bridge")
            continue
        if not r.get("elided"):
            if v1_event_hash(e) != r.get("hash"):
                problems.append(f"v1 seq {seq}: hash mismatch")
            problems.extend(f"v1 seq {seq}: {x}" for x in validate(e))
        if seq != expect or (r.get("prev_hash") if r.get("elided") else e.get("prev_hash")) != prev:
            problems.append(f"v1 seq {seq}: does not continue the chain")
        if r.get("kid") != b["v1_kid"] or not verify_record_sig(r, pub):
            problems.append(f"v1 seq {seq}: signature invalid")
        prev, expect, last = r.get("hash"), seq + 1, (seq, r.get("hash"), e.get("data"))
    if last != (b["v1_last_seq"], b["v1_head"], retire_data(b["v1_kid"], b["v1_last_seq"])):
        problems.append(f"the v1 ledger does not end at seq {b['v1_last_seq']} in the bridge's key retirement")
    rep.check("format bridge", not problems, _found(problems, f"v1 ledger of {b['v1_kid']} verifies to seq "
                                                              f"{b['v1_last_seq']} and ends in its key retirement",
                                                    f"the v1 ledger of {b['v1_kid']}"), problems[:20])


def _anchor(rep, files, trust, note, origin, size):
    """[(Rekor log, class, time)] of the checkpoint's anchor, checked when the trust config pins Rekor."""
    pinned, tle = trust.get("rekor"), files.get(f"rekor/{size}.json")
    if not pinned or tle is None:
        return []
    from tracekit.anchor import rekor2
    from tracekit.tlog_witness import log_signed
    try:
        signed = []
        for k in trust["logs"]:
            if checkpoint.parse_vkey(k)[0::2] == (origin, checkpoint.ED25519):
                try:
                    signed.append(log_signed(note.decode("utf-8"), k).encode("utf-8"))
                except ValueError:   # another pinned key of the origin
                    pass
        at, log = rekor2.verify({"rekor": loads_strict(tle), "tsa": base64.b64encode(files.get(f"tsa/{size}.tsr", b""))
                                 .decode("ascii")}, signed[0], base64.b64decode(pinned["publishing_key"]),
                                pinned["trusted_root"])
    except (ValueError, IndexError) as e:
        rep.check("rekor anchor", False, f"{type(e).__name__}: {e}")
        return []
    rep.check("rekor anchor", True, f"checkpoint in {log}, timestamped {at:%Y-%m-%dT%H:%M:%SZ} by a pinned TSA")
    return [(log, pinned["class"], at)]


def _monitor(rep, trust, paths, origin, size, root):
    """[(monitor name, class, report time)] of the reports in `paths` by pinned monitors that make the checkpoint
    monitored: fresh, of its origin, checked to its size, without conflicts."""
    from tracekit.monitor import open_report
    pinned, out, now = {m["vkey"]: m for m in trust["monitors"]}, [], datetime.datetime.now(datetime.timezone.utc)
    for path in paths:
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_ENTRY)
        except OSError as e:
            rep.check("monitor", False, f"{type(e).__name__}: {e}", warn=True)
            continue
        found = None
        for k in pinned:
            try:
                found = k, open_report(data, k)
                break
            except ValueError:
                pass
        if found is None:
            rep.check("monitor", False, f"{path}: not a report of a pinned monitor (ignored)", warn=True)
            continue
        (k, r), name = found, found[0].split("+")[0]
        if r["origin"] != origin:
            rep.check("monitor", False, f"{name}: a report for {r['origin'][:200]!r}, not {origin} (ignored)", warn=True)
        elif r["conflicts"] or (r["checked_size"] == size and r["checked_root"] != base64.b64encode(root).decode()):
            rep.check("monitor", False, f"{name} ({pinned[k]['class']}) reports conflicts for {origin}",
                      [f"{str(c.get('rule'))[:100]}: {c['detail'][:300]}" for c in r["conflicts"]][:20]
                      or [f"another root at tree size {size}"])
        else:
            try:
                at = datetime.datetime.strptime(r["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
            except ValueError:
                at = None
            if at is None or abs((now - at).total_seconds()) > pinned[k]["max_age_s"]:
                rep.check("monitor", False, f"{name}: the report of {r['time'][:40]!r} is not fresh (ignored)", warn=True)
            # lean: a report past the checkpoint's size is taken without a consistency proof between the two roots (only
            # equal sizes are compared); carry one in the report if a monitored split view must show at any size
            elif r["checked_size"] < size:
                rep.check("monitor", False, f"{name}: checked to size {r['checked_size']}, the checkpoint is of size "
                                            f"{size} (ignored)", warn=True)
            else:
                rep.check("monitor", True, f"{name} ({pinned[k]['class']}) checked {origin} to size {r['checked_size']}"
                                           f" at {r['time']}: no conflicts")
                out.append((name, pinned[k]["class"], r["time"]))
    return out


def _level(cosigs, witnesses, trust, anchors=()):
    independent = [k for k, _ in cosigs if witnesses[k] != "operator"] + [a for a in anchors if a[1] != "operator"]
    return ("witnessed" if len(independent) >= max(1, trust["witnesses_required"])
            else "local" if cosigs or anchors else "dev")


def _assurance(origin, cosigs, witnesses, trust, algs, self_approved=False, anchors=(), monitored=(),
               registry_notes=(), self_cleared=False):
    """dev: no pinned witness cosigned or anchor verified, or a self-approval or self-cleared label in the run; local:
    only operator-run
    ones; witnessed: enough independent ones (a pinned Rekor anchor counts as one, unless classed operator);
    witnessed+monitored: witnessed, and a pinned monitor's (not classed operator) fresh report covers the checkpoint.
    A run-set's registry notes (`registry_notes`: the cosignatures of each) cap the level by the same rule."""
    hybrid = any(checkpoint.parse_vkey(k)[0::2] == (origin, checkpoint.HYBRID) for k in trust["logs"])
    times = [datetime.datetime.fromtimestamp(ts, datetime.timezone.utc) for k, ts in cosigs if witnesses[k] != "operator"]
    times += [at for _, cls, at in anchors if cls != "operator"]
    order = ("dev", "local", "witnessed")
    level = "dev" if self_approved or self_cleared else _level(cosigs, witnesses, trust, anchors)
    capped = min((_level(c, witnesses, trust) for c in registry_notes), key=order.index, default="witnessed")
    if order.index(capped) < order.index(level):
        level = capped
    else:
        capped = None
    if level == "witnessed" and any(cls != "operator" for _, cls, _ in monitored):
        level = "witnessed+monitored"
    cosigned = ", ".join(f"{k.split('+')[0]} ({witnesses[k]}) at "
                        f"{datetime.datetime.fromtimestamp(ts, datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
                        for k, ts in sorted(cosigs, key=lambda c: c[1]))
    return (f"{level}; records {'+'.join(sorted(algs))}; checkpoint "
            f"{'Ed25519 + SLH-DSA-SHA2-128s' if hybrid else 'Ed25519 only'} ({origin})"
            + (f"; cosigned ed25519 by {cosigned}" if cosigned else "; no witness cosignature")
            + "".join(f"; anchored in Rekor {log} ({cls}) at {at:%Y-%m-%dT%H:%M:%SZ} (ECDSA P-256 entry, RFC 3161 time)"
                      for log, cls, at in anchors)
            + (f"; earliest independent anchor {min(times):%Y-%m-%dT%H:%M:%SZ}" if times else "")
            + "".join(f"; monitored by {name} ({cls}) at {at}" for name, cls, at in monitored)
            + (f"; capped by the run-set's registry notes ({capped})" if capped else "")
            + ("; approvals: self" if self_approved else "") + ("; labels: self-cleared" if self_cleared else ""))


# the checkpoint check's refusal of a cosignature names the pinned witness by its key name, which docs/public-witness.md
# makes `witness.<domain>/w1`: "pinned witness witness.example.org/w1" prints "pinned witness.example.org/w1" (--json
# keeps the detail as checked)
_WITNESS_TWICE = re.compile(r"(cosignature from pinned) witness (?=witness\.)")


def print_report(rep, code, stream=None):
    """The report as text; control and bidirectional format characters in bundle-derived strings are dropped, so they
    reach no terminal and can't reorder the signer's words around them."""
    s, clean = stream or sys.stdout, lambda x: _CONTROL.sub("", str(x))
    for c in rep.checks:
        detail = _WITNESS_TWICE.sub(r"\1 ", str(c["detail"])) if c["check"] == "checkpoint" else c["detail"]
        s.write(f"[{c['status'].upper()}] {c['check']}" + (f" — {clean(detail)}" if detail else "") + "\n")
        for p in c["problems"]:
            s.write(f"        {clean(p)}\n")
    s.write(f"\nIntegrity: {clean(rep.integrity)}.\n"
            f"Assurance: {NOT_RATED if code == EXIT_FAIL else clean(rep.assurance)}.\n"
            + (f"Findings: {clean(rep.findings)}.\n" if getattr(rep, "findings", None) else ""))
