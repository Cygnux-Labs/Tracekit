"""Bundle v2 (`tracekit.bundle.v2`): one run's evidence, or a tenant's run-set, from file storage, checked by
`tracekit.verify.v2`.

    manifest.json               untrusted index: format, verifier_min_version, verifier_version (advisory), sha256 of
                                every other file
    runs/<id>.jsonl             a run's v2 records in run_seq order, no stubs (id: sha256 of "<tenant>/<run_id>",
                                32 hex, so names never carry caller text)
    runs/<id>.part-0001.jsonl   from format 1.4, a run whose records don't fit one file: its records in parts, each
    runs/<id>.part-0002.jsonl   split at a record and at most the format's per-file limit (run_files reads them as one)
    keys/records.jsonl          the signer.epoch and key.retire records the checkpoint covers
    proofs/records.json         {"checkpoint", "tree_size", "inclusion": {seq: [base64 hash, ...]}}: RFC 6962
                                inclusion of each run's first and last records, every key record and every record a
                                registry leaf points to
    checkpoints/<size>.note     the C2SP checkpoint note the proofs are against
    rekor/<size>.json           its Rekor v2 TransparencyLogEntry, when the signer anchored that note
    tsa/<size>.tsr              and the RFC 3161 timestamp response of the anchor
    policies/<sha256>.json      the compiled policies (canonical JSON, so each is named by its policy_hash) the records'
                                decisions name (cited_policies), from the signer's policy_dir

A run-set bundle (export(..., run_set=(a, b))) proves which runs of one tenant were registered and finalised between
two checkpoints of the tenant's registry log (tracekit.format.registry). It adds:

    registry/run-set.json       {"tenant_salt": base64, "from", "to", "consistency": [base64 hash, ...],
                                 "leaves": [{"leaf": base64, "inclusion": [base64 hash, ...]}, ...]}: every leaf
                                a..b-1 with its inclusion in the registry tree at b, and the consistency proof a -> b
    registry/records.jsonl      the record each leaf points to, in leaf order
    checkpoints/registry-<n>.note   the registry notes at a (none when a = 0) and b
    runs/                       every run a run.final leaf in the range ends (and the selected run, if any)

The tenant salt goes into the bundle so its verifier can recompute H(tenant_salt ‖ run_id) for each leaf. Trade-off:
whoever holds the bundle can test guessed run ids against this tenant's leaves (and link this tenant's registry
origin); other tenants' leaves stay opaque, as each tenant has its own salt.

With findings (export(..., with_runs=about(...))), the run's findings runs (run.registered `analyzes` the run: `tracekit
analyze --v2` and `tracekit why` findings) and replay runs (`replay_of` the run) are bundled with it, so the verifier
can check each finding's citations and count each `tracekit why` finding's replay runs.

No views, no code, no trust configuration: the verifier pins its own. Never content from the signer's content vault:
records hold commitments only."""
import base64
import hashlib
import io
import json
import os
import re
import zipfile

from tracekit.format import checkpoint, registry
from tracekit.storage.base import registry_tree

FORMAT = "tracekit.bundle.v2"
VERIFIER_MIN_VERSION = "1.0.0"
# what each verifier version added to format 1.0, oldest first: record types, data fields per type and enum values per
# (type, field) (gap kinds: capture.gap and trace.tamper `kind`), and from 1.4.0 the ext names it interprets and the
# bundle layouts it reads (`layout`: "run parts", a run's records in several files); a bundle needs the newest version
# whose entries its records and layout use (`needs`)
VERSIONS = {
    "1.1.0": {"types": ["input.observed", "content.accessed", "content.erased", "why.finding"],
              "fields": {"policy.decision": ["provenance", "provenance_state"], "run.registered": ["replay_of"]},
              "values": {}},
    "1.2.0": {"types": ["run.child", "approval.escalated", "approval.revoked", "approval.suggested", "approval.agents",
                        "incident.opened", "incident.updated", "incident.capped", "run.held", "run.resumed",
                        "run.quarantined", "incident.resolved", "incident.response", "identity.suspension",
                        "effect.observed"],
              "fields": {"run.registered": ["parent_run", "session", "posture"], "capture.gap": ["run_id"],
                         "run.final": ["provider_executed", "paired_by_args", "matrix"],
                         "policy.decision": ["via", "caller", "detect", "incident_id"],
                         "approval.request": ["agent", "via", "incident_id", "passkey"], "tool.result": ["via"],
                         "input.observed": ["via"],
                         "approval": ["approver_kind", "asserted", "spent", "not_before", "consume_by", "incident_id"],
                         "approval.expired": ["reason"],
                         "reconcile.unexplained_effect": ["observer", "kind", "host", "port"]},
              "values": {"capture.gap": {"kind": ["decided_not_completed", "late_activity", "concurrent_run",
                                                  "tailer_redelegated", "reask_after_reject", "held_call_unresolved",
                                                  "observer_lost", "effect_outside_run"]},
                         "run.closing": {"reason": ["quarantine"]}}},
    "1.3.0": {"types": ["reconcile.result_mismatch"], "fields": {},
              "values": {"capture.gap": {"kind": ["result_unchecked"]}}},
    "1.4.0": {"types": ["constraint.added"], "fields": {"effect.observed": ["sensor", "denied"], "review": ["cites"],
                                                        "model.exchange": ["said_only"], "capture.gap": ["sensor"]},
              "values": {"capture.gap": {"kind": ["constraint_refused"]}}, "ext": ["amended", "openshell.policy"],
              "layout": ["run parts"]},
    # an ext record's self_approved true: an intent.grant the run's own user issued, a self-approval that makes the
    # assurance dev, which a verifier before 1.6.0 can't see
    "1.6.0": {"types": [], "fields": {}, "values": {"ext": {"self_approved": [True]}},
              "ext": ["box", "grant", "intent.grant", "intent.revoked"]},
    # 1.8: approval.consumed names the decision the signer used the approval for in the non-critical slot (ext), so a
    # 1.6 verifier still verifies the bundle and says it did not interpret the name; run labels (docs/policy-v2.md#run-conditions): a run.label record, the labels a decision's run conditions
    # applied under, and a run's requesters: a run.writer record and run.registered's caller; and the AI approver
    # (docs/approvals.md#the-ai-approver): what an approval request held by approval_agent's rules was to it (`ai`), what
    # an AI answer relied on (`relied_on`), and its playbook, precedent and circuit-breaker records
    "1.8.0": {"types": ["run.label", "run.writer", "playbook.entry", "precedent.revoked", "approver.enabled",
                        "approver.switched"],
              "fields": {"policy.decision": ["run_labels"], "run.registered": ["caller"], "approval.request": ["ai"],
                         "approval.revoked": ["person"],
                         "approval": ["relied_on", "run_clean"], "approval.suggested": ["relied_on"],
                         "approval.escalated": ["relied_on"]}, "values": {},
              "ext": ["approval.decision"]},
    # 1.9: what the agent changed on disk around a call, in the non-critical slot: workspace.effect, the hook's report
    # (the signer writes it from the hook's observe_workspace); an older verifier verifies it and says it did not
    # interpret the name; approval.harness, the app's word that its own prompt allowed a call the policy held, and
    # run.label.app_allowed, when a run.label cites it in place of an executed_against_policy gap (older verifiers do
    # not read ext.approval.harness as a label source; a signer that is not same-user still writes the gap);
    # spool.window and spool.event: the hook's account of the calls it kept while the signer was down (the signer writes
    # them from the hook's spool call, after the gap the skipped client_seq values make); otel, what an OTLP import
    # records of its span tree (ext.otel on calls, ext otel agent and link records), the application's report beside the
    # signed records; constraint.lifted: a later prompt of the person ended a live constraint (the signer writes it from
    # the hook's constraint_lift)
    # policy.loaded and run.registered's policy_hash/engine (#1367): the policy the signer had bound at registration
    # and at each start while a run stayed open, so a verifier can tell a policy.decision's policy_hash/engine was
    # the one actually live at that point, not just a value that exists somewhere
    "1.9.0": {"types": ["policy.loaded"], "fields": {"run.label": ["app_allowed"],
              "run.registered": ["policy_hash", "engine"]}, "values": {},
              "ext": ["workspace.effect", "approval.harness", "spool.window", "spool.event",
              "otel", "constraint.lifted"]},
}
# the version that added the non-critical slot: an `ext` field on any record, and the `ext` record type. A record that
# uses it needs that version (an older one fails its schema); a verifier from it on checks the record's signature, chain
# and inclusion whatever the ext holds, and interprets the names its rows list (format-v2.md §9)
EXT = "1.4.0"
EXT_NAME = "ext name "   # how _entries marks an ext name (non-critical): a record type has no space
KEY_TYPES = ("signer.epoch", "key.retire")
PART = re.compile(r"(runs/.+)\.part-([0-9]+)\.jsonl")   # a run's part: the run's file name, the part's number


def _jsonl(records):
    return b"".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n" for r in records)


def _b64(hashes):
    return [base64.b64encode(h).decode("ascii") for h in hashes]


def run_name(tenant, run_id):
    return f"runs/{hashlib.sha256(f'{tenant}/{run_id}'.encode('utf-8')).hexdigest()[:32]}.jsonl"


def run_files(names):
    """{run file: its entries in order} of a bundle's `names`: the run's file, runs/<id>.jsonl, or its parts,
    runs/<id>.part-0001.jsonl, ..., whose records read in that order are the run's (format-v2.md §9)."""
    out = {}
    for n in sorted(x for x in names if x.startswith("runs/")):
        m = PART.fullmatch(n)
        out.setdefault(f"{m[1]}.jsonl" if m else n, []).append(n)
    return out


def _parts(name, data, cap):
    """{name: data} of a run's file, or, past `cap` bytes, its parts: whole lines in order, each part at most `cap`."""
    if len(data) <= cap:
        return {name: data}
    out, at = {}, 0
    while at < len(data):   # a line longer than `cap` goes in a part of its own, which export then refuses
        end = data.rfind(b"\n", at, at + cap) + 1 or data.index(b"\n", at) + 1
        out[f"{name[:-len('.jsonl')]}.part-{len(out) + 1:04d}.jsonl"], at = data[at:end], end
    return out


def ext_names(event):
    """The ext names an event carries: its `ext` field's keys, and an `ext` record's name."""
    ext = event.get("ext")
    return [*(ext if isinstance(ext, dict) else ()), *([event["data"]["name"]] if event.get("type") == "ext" else [])]


def _entries(event, added):
    """The entries of a VERSIONS row that `event` uses: `type`, `type.field`, `type.field=value` and `ext name <name>`
    (EXT_NAME: an ext name, never an entry of the `ext` record type, such as `ext.self_approved=True`). A value matches
    by type too (1 is no True), as the TypeScript verifier's copy compares."""
    typ, data = event["type"], event["data"]
    return ([typ] if typ in added["types"] else []) \
        + [f"{typ}.{f}" for f in added["fields"].get(typ, ()) if f in data] \
        + [f"{typ}.{f}={data[f]}" for f, vs in added["values"].get(typ, {}).items()
           if f in data and any(type(v) is type(data[f]) and v == data[f] for v in vs)] \
        + [EXT_NAME + n for n in ext_names(event) if n in added.get("ext", ())]


def needs(events, layout=()):
    """(critical, full) verifier versions of a bundle of `events` in `layout` (VERSIONS rows' "layout" names). critical,
    its verifier_min_version: the newest whose VERSIONS entries other than ext names one of them or the layout uses, EXT
    at least when one uses the ext slot. full, its verifier_version: the newest whose entries, ext names among them,
    they use. A verifier between the two verifies the bundle and says which ext names it did not interpret."""
    order = [VERIFIER_MIN_VERSION, *VERSIONS]
    critical = full = VERIFIER_MIN_VERSION
    for version, added in VERSIONS.items():
        used = [x for e in events for x in _entries(e, added)] + [x for x in layout if x in added.get("layout", ())]
        if any(not x.startswith(EXT_NAME) for x in used):
            critical = version
        if used:
            full = version
    if any("ext" in e or e["type"] == "ext" for e in events):
        critical = max(critical, EXT, key=order.index)
    return critical, max(critical, full, key=order.index)


def raised_by(events, version, layout=()):
    """What makes a bundle of `events` in `layout` need `version`: each entry of its VERSIONS row they use other than
    ext names, and `ext` (the slot) for EXT, with the seqs of the records that use it (the first five); and the layout
    names of the row the bundle uses."""
    seqs = {}
    for e in events:
        used = _entries(e, VERSIONS[version]) if version in VERSIONS else []
        for x in [x for x in used if not x.startswith(EXT_NAME)] + (
                ["ext"] if version == EXT and ("ext" in e or e["type"] == "ext") else []):
            seqs.setdefault(x, []).append(e["seq"])
    return [f"{x}: seq {', '.join(map(str, s[:5]))}" + (f" and {len(s) - 5} more" if len(s) > 5 else "")
            for x, s in sorted(seqs.items())] + [x for x in layout if x in VERSIONS.get(version, {}).get("layout", ())]


def _run_set(storage, tenant, tsalt, origin, size, lo, hi):
    """(files, records the leaves point to) of the run-set a..b of `tenant`'s registry."""
    tree, name, reg_origin = storage.registry_merkle(tenant), registry_tree(tenant), registry.origin(origin, tsalt)
    files = {}
    if not 0 <= lo <= hi or tree is None:
        raise ValueError(f"no registry range {lo}..{hi} for tenant {tenant!r}")
    for n in sorted({lo, hi} - {0}):
        note = storage.checkpoint_at(name, n)
        if note is None or n > tree.size or not note.startswith(checkpoint.body(reg_origin, n, tree.root_at(n)) + "\n"):
            raise ValueError(f"no registry checkpoint of tenant {tenant!r} at size {n}")
        files[f"checkpoints/registry-{n}.note"] = note.encode("utf-8")
    leaves = list(storage.registry_iter(tenant))[lo:hi]
    pointed = []
    for leaf in leaves:
        seq = registry.parse(leaf)[3]
        if seq >= size:
            raise ValueError("the checkpoint does not cover the run-set's records yet; export after the next checkpoint")
        pointed.extend(storage.iter_range(seq, seq + 1))
    files["registry/records.jsonl"] = _jsonl(pointed)
    files["registry/run-set.json"] = json.dumps({
        "tenant_salt": base64.b64encode(tsalt).decode("ascii"), "from": lo, "to": hi,
        "consistency": _b64(tree.consistency_proof(lo, hi)) if 0 < lo < hi else [],
        "leaves": [{"leaf": base64.b64encode(leaf).decode("ascii"), "inclusion": _b64(tree.inclusion_proof(lo + i, hi))}
                   for i, leaf in enumerate(leaves)]}).encode("utf-8")
    return files, pointed


def about(storage, tenant, run_id):
    """The runs of `tenant` whose run.registered analyzes or replays run `run_id`: its findings and replay runs."""
    # lean: reads the first record of every run of the store; index runs by what they analyse if stores grow large
    out = []
    for t, rid in list(storage.runs):
        first = next(iter(storage.iter_run(t, rid)), None) if t == tenant else None
        if first and run_id in (first["event"]["data"].get("analyzes"), first["event"]["data"].get("replay_of")):
            out.append(rid)
    return out


def cited_policies(events):
    """The policy_hashes whose snapshot a verifier checks the records against: each one a policy.decision names (its
    run's labels are replayed under it, so one a record should have set and no run.label adds shows; its incidents are
    recomputed under it; an agent's approval is checked against its rules)."""
    return {e["data"].get("policy_hash") for e in events if e["type"] == "policy.decision"} - {None}


def key_records(storage, size):
    """The key records before seq `size`; a reader that indexes them, FileReader, reads only those, else the whole log
    is read for them."""
    return storage.key_records(size) if hasattr(storage, "key_records") else [
        r for r in storage.iter_range(0, size) if r["event"]["type"] in KEY_TYPES]


def export(storage, tenant, run_id, note, out_path, run_set=None, tenant_salt=None, with_runs=(), policy_dir=None):
    """Write the bundle of run (tenant, run_id) from a store or its reader (FileReader, PostgresReader). `note` is a
    checkpoint of the store's record tree: a run's records after it are left out (a run still being written verifies to
    its head). `run_set`: (a, b), two checkpointed sizes of the tenant's registry tree (a may be 0), with `tenant_salt`
    (format.registry.tenant_salt) adds the run-set a..b; `run_id` may then be None. `with_runs`: also these runs of the
    tenant (`about`: the run's findings and replay runs). `policy_dir`: where the signer keeps its compiled policies
    (<data_dir>/policies), to bundle those cited_policies names."""
    files, info = bundle(storage, tenant, run_id, note, run_set, tenant_salt, with_runs, policy_dir)
    write_atomic(out_path, zipped(files))
    return {"bundle": out_path, **info}


def write_atomic(path, data):
    """Write `data` to `path` through a synced temporary file: a reader sees the old file or the whole new one."""
    tmp = path + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def zipped(files):
    """The .tkb bytes of a bundle's `files` ({name: bytes}, as bundle() returns them), the same for the same files."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(zip_entry(n), b)
    return buf.getvalue()


def covering(storage, last):
    """(size, note) of the checkpoint a run's export reads to, `last` the seq of the run's last record: the newest
    note covering it, or the latest anchored note when it covers it too, is older than the newest and carries every
    cosigner the newest does; None while no note covers it yet."""
    def signers(n):
        return {line.split(" ")[1] for line in n.split("\n\n", 1)[1].splitlines()}
    note = storage.checkpoint_latest()
    for x in storage.anchors()[-1:]:
        if x["size"] > last and note and x["size"] < note[0] and signers(x["note"]) >= signers(note[1]):
            return x["size"], x["note"]
    return note if note and note[0] > last else None


def zip_entry(name):
    """A deflated zip entry dated 1980-01-01 00:00, the zip epoch: the default date, the exporter's local clock, would
    show its time zone against the records' UTC times. A fixed date also makes an export of the same files the same
    bytes."""
    e = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    e.compress_type, e.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16   # as writestr(name, ...) sets them
    return e


def bundle(storage, tenant, run_id, note, run_set=None, tenant_salt=None, with_runs=(), policy_dir=None, kept=None,
           keys=None):
    """({name: bytes}, summary) of the bundle export() writes, manifest.json first, unzipped: what a verifier reads of
    it. `kept`, for one run with no run-set, other runs or policy_dir (tracekit view, as a run grows): the summary's
    `kept` of an earlier call ({count, first, last, data, need, policies}), from a reader that still holds those
    records, so only the run's records after them are read; a `kept` of records the note does not cover is not used.
    `policy_dir` defaults to the one beside a file store (<data_dir>/policies, where the signer keeps them). `keys`:
    the key records before the note's size, as key_records() returns them, read once by a caller bundling several runs
    at one checkpoint; None reads them."""
    if policy_dir is None and isinstance(getattr(storage, "root", None), str):
        policy_dir = os.path.join(os.path.dirname(os.path.abspath(storage.root)), "policies")
    origin, size = note.split("\n", 2)[:2]
    size = int(size)
    if not 0 < size <= storage.tree.size or not note.startswith(
            checkpoint.body(origin, size, storage.tree.root_at(size)) + "\n"):
        raise ValueError("the checkpoint is not of this store's record tree")
    files, run_ids, pointed = {}, [] if run_id is None else [run_id], []
    if run_set is not None:
        files, pointed = _run_set(storage, tenant, tenant_salt, origin, size, *run_set)
        run_ids += [r["event"]["run_id"] for r in pointed if r["event"]["type"] == "run.final"
                    and r["event"]["run_id"] not in run_ids]
    elif run_id is None:
        raise ValueError("export needs a run or a run-set")
    else:
        run_ids += with_runs
    prior = kept if kept and run_ids == [run_id] and not run_set and kept["last"] < size else None
    runs, ends, data = {}, {}, {}   # run file -> its records read now; (first, last) of its seqs; its bytes
    for rid in run_ids:
        count = prior["count"] if prior else 0
        records = storage.run_records(tenant, rid, range(count, (storage.get_run(tenant, rid) or {}).get("count", 0))) \
            if prior else list(storage.iter_run(tenant, rid))
        if not (records or count):
            raise ValueError(f"no run {rid!r} for tenant {tenant!r}")
        # a run still being written: its records up to the checkpoint
        records = runs[run_name(tenant, rid)] = [r for r in records if r["event"]["seq"] < size]
        if not (records or count):
            raise ValueError("the checkpoint does not cover the run yet; export after the next checkpoint")
        ends[run_name(tenant, rid)] = (prior["first"] if prior else records[0]["event"]["seq"],
                                       records[-1]["event"]["seq"] if records else prior["last"])
        data[run_name(tenant, rid)] = (prior["data"] if prior else b"") + _jsonl(records)
    if keys is None:
        keys = key_records(storage, size)
    seqs = {s for e in ends.values() for s in e} | {r["event"]["seq"] for r in keys + pointed}
    from tracekit.verify.v2 import MAX_ENTRIES, MAX_ENTRY, MAX_TOTAL   # here: that module imports this one
    files.update({
        **{p: b for n, d in data.items() for p, b in _parts(n, d, MAX_ENTRY).items()},
        "keys/records.jsonl": _jsonl(keys),
        f"checkpoints/{size}.note": note.encode("utf-8"),
        "proofs/records.json": json.dumps({
            "checkpoint": f"checkpoints/{size}.note", "tree_size": size,
            "inclusion": {str(s): _b64(storage.tree.inclusion_proof(s, size)) for s in sorted(seqs)}}).encode("utf-8"),
    })
    anchor = next((x for x in storage.anchors() if x["size"] == size), None)
    if anchor:
        files[f"rekor/{size}.json"] = json.dumps(anchor["rekor"]).encode("utf-8")
        files[f"tsa/{size}.tsr"] = base64.b64decode(anchor["tsa"])
    # every record the verifier reads (its schema, ext names), the key records too (with `kept`, those read now)
    events = [r["event"] for r in [*keys, *pointed, *(r for rs in runs.values() for r in rs)]]

    def snapshot(h):
        with open(os.path.join(policy_dir, str(h).removeprefix("sha256:") + ".json"), "rb") as f:
            return f.read()

    cited = cited_policies(events) | set(prior.get("policies", ()) if prior else ())   # the records read before too
    for h in sorted(cited if policy_dir else ()):
        try:
            text = snapshot(h)
        except (FileNotFoundError, ValueError):   # a policy this signer never ran: the verifier says so
            continue
        if "sha256:" + hashlib.sha256(text).hexdigest() == h:   # a file changed since the signer kept it: not that one
            files[f"policies/{h.removeprefix('sha256:')}.json"] = text
    layout = ["run parts"] if any(PART.fullmatch(n) for n in files) else []
    need, full = needs(events, layout)
    if prior:   # each version is the newest any record needs: the records read before need theirs
        order = [VERIFIER_MIN_VERSION, *VERSIONS]
        need, full = (max(a, b, key=order.index) for a, b in zip((need, full), prior["need"]))
    manifest = json.dumps({"format": FORMAT, "verifier_min_version": need, "verifier_version": full,
                           "files": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}, indent=1)
    sizes = {"manifest.json": len(manifest), **{n: len(b) for n, b in files.items()}}
    big = max(sizes, key=sizes.get)
    over = (f"{big} would be {sizes[big] / 2**20:.0f} MiB" if sizes[big] > MAX_ENTRY else
            f"{len(sizes):,} files" if len(sizes) > MAX_ENTRIES else
            f"{sum(sizes.values()) / 2**20:.0f} MiB in all" if sum(sizes.values()) > MAX_TOTAL else None)
    if over:   # a bundle no verifier would read: UNUSABLE BUNDLE
        raise ValueError(f"the bundle is over the format's limits ({MAX_ENTRY >> 20} MiB a file, a run's records split "
                         f"into parts that fit; {MAX_ENTRIES:,} files; {MAX_TOTAL >> 20} MiB in all; "
                         f"docs/format-v2.md#9-bundle-layout): {over}, so no verifier could read it. Start a new run for "
                         "each task or session so each stays under the limits")
    count = (prior["count"] if prior else 0) + sum(map(len, runs.values()))
    info = {"records": count, "tree_size": size,
            **({"runs": len(runs), "registry_leaves": run_set[1] - run_set[0]} if run_set else {}),
            "verifier_min_version": need, "raised_by": [] if prior else raised_by(events, need, layout),
            "verifier_min_version_full": full}
    if run_id and not run_set and len(runs) == 1 and runs.get(run_name(tenant, run_id)):   # the verifier's `only`
        info["head_run_seq"] = runs[run_name(tenant, run_id)][-1]["event"]["run_seq"]   # the `n` of VERIFIED TO HEAD n (open)
    if kept is not None and run_ids == [run_id] and not run_set:
        first, last = ends[run_name(tenant, run_id)]
        info["kept"] = {"count": count, "first": first, "last": last, "data": data[run_name(tenant, run_id)],
                        "need": (need, full), "policies": sorted(cited)}
    return {"manifest.json": manifest.encode("utf-8"), **files}, info
