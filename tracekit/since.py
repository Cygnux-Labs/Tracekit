"""`tracekit since [RUN]`: what changed in a repository since a verified run last looked at it (#1425).

The run's side is read from its verified, signed records: the HEAD its last workspace look saw, and the files it wrote
(each `workspace.effect` holds commitments, not paths, so the paths come from the content vault, each read a signed
content.accessed; `--content` also opens the calls' arguments for the files it read). The repository's side is git's
word about this checkout now, not evidence: the files that differ from that HEAD, committed since or not. A file the run
wrote is compared by content with the run's last signed change of it, so the run's own uncommitted write isn't taken
for a later change, and a person's uncommitted edit of it is found."""
import argparse
import bisect
import json
import os
import shlex
import subprocess
import sys
import tempfile

from . import proof, report, view
from .constraints import READ_TOOLS
from .format import checkpoint
from .sdk.client import Incompatible, SignerUnavailable
from .signer.service import signer_config
from .storage.base import StorageCorrupt, StorageUnavailable

PURPOSE = "tracekit since"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"   # git's empty tree: what a look saw before the first commit
NOW = "git's word: this checkout now, not evidence"


def _git(args, cwd):
    """git's stdout (bytes), or None when it fails or isn't there."""
    try:
        p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def _changed(top, base):
    """{repository-relative path: M|A|D|?} of what differs between commit `base` and the working tree, untracked files
    included: what git says changed since a run's last look."""
    out = _git(["diff", "--name-status", "--no-renames", "-z", base, "--"], top)
    if out is None:
        return None
    parts, files = out.decode("utf-8", "surrogateescape").split("\0"), {}
    for status, path in zip(parts[::2], parts[1::2]):
        files[path] = status[:1] if status[:1] in "ADM" else "M"
    for path in (_git(["ls-files", "-o", "--exclude-standard", "-z"], top) or b"").decode(
            "utf-8", "surrogateescape").split("\0"):
        if path:
            files[path] = "?"
    return files


def _now_digests(top, rel):
    """The digests the file's bytes now may have been committed with (as stored, LF, CRLF), None when it is gone, "?"
    when it can't be read: as `proof._head_digest` gives them for a commit."""
    try:
        with open(os.path.join(top, rel), "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return None
    except OSError:
        return "?"
    return proof._digests(data)


def rows(written, reads, git, opened):
    """One row per file: {path, git, run, since}. `written`: {rel: the run's last signed change of it, with `matches`
    (True: the file now has the content the run left, False: it doesn't, None: can't tell)}; `reads`: the paths the run
    read, None when they weren't asked for; `git`: `_changed`'s, None when the run's HEAD isn't in this repository;
    `opened`: whether the vault opened the run's paths (if not, what the run did to a file is unknown). Files the run
    wrote that changed since come first."""
    out = []
    for rel, c in written.items():
        g = (git or {}).get(rel)
        since = {False: "changed", True: "unchanged", None: "unknown"}[c["matches"]]
        if since == "changed" or g:   # the run's write as it left it, or not told, is listed only where git lists it
            out.append({"path": rel, "git": g, "run": "wrote", "since": since})
    for rel, g in (git or {}).items():
        if rel not in written:
            run = "unknown" if not opened else "read" if reads and rel in reads else "none"
            out.append({"path": rel, "git": g, "run": run, "since": "changed"})
    return sorted(out, key=lambda x: (not (x["run"] == "wrote" and x["since"] == "changed"), x["path"]))


LABELS = {("wrote", "changed"): "written by the run, differs from its last signed change of it",
          ("wrote", "unchanged"): "written by the run, as it left it",
          ("wrote", "unknown"): "written by the run, can't tell (no content digest was committed)",
          ("read", "changed"): "read by the run, changed since",
          ("none", "changed"): "not touched by the run",
          ("unknown", "changed"): "unknown: the run's paths weren't opened"}


def build(cfg, run_id=None, repo=None, tenant=None, include_open=False, content=False, connect=None, log_vkey=None,
          store_flags="", say=None):
    """The answer for one run as a dict (`text` prints it). Raises ValueError for a usage or read error."""
    top = _git(["rev-parse", "--show-toplevel"], repo or os.getcwd())
    if top is None:
        raise ValueError(f"{repo or os.getcwd()} is not in a git repository (pass --repo)")
    top = os.path.realpath(top.decode().strip())
    tenant_key, rid = proof._select_runs(cfg, [run_id] if run_id else (), tenant=tenant, include_open=include_open,
                                         say=say)[0]
    doc = {"run_id": rid, "tenant": tenant_key, "repository": top, "content": content}
    vkeys, _ = view.store_trust(cfg, log_vkey)
    with tempfile.TemporaryDirectory(prefix="tk-since-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys, cfg.get("witnesses") or ())
        r = view.reader(cfg)
        try:
            cp = r.checkpoint_latest()
            size = checkpoint.open_note(cp[1], vkeys)[1] if cp else 0
            if not cp or bisect.bisect_left(r.runs[(tenant_key, rid)]["seqs"], size) == 0:
                rep, code, records = None, None, []
            else:
                rep, code, _, records = view.check(r, tenant_key, rid, cp[1], trust)
        except checkpoint.NoteError as e:
            raise ValueError(f"the store's newest checkpoint does not verify against the pinned log key ({e})") from None
        finally:
            r.close()
    if code != 0:
        t = f" --tenant {shlex.quote(tenant_key)}" if tenant else ""
        return {**doc, "verified": False,
                "failure": "no checkpoint covers this run yet" if rep is None else proof._failure_summary(rep, code),
                "next": [f"tracekit export --v2{store_flags}{t} --run {shlex.quote(rid)} -o run.tkb",
                         f"tracekit signer trust{store_flags} -o trust.json",
                         "tracekit verify run.tkb --trust trust.json --detail"]}
    looks = [x for x in records if x["event"]["type"] == "ext" and (x["event"].get("data") or {}).get("name") ==
             "workspace.effect"]
    head = next((x["event"]["data"]["head"] for x in reversed(looks) if x["event"]["data"].get("head")), None)
    doc.update(verified=True, head={"run": head, "now": None, "present": None, "dirty": None})
    if head is None:
        return doc
    reading = [x for x in records if x["event"]["type"] == "policy.decision" and
               (x["event"].get("data") or {}).get("tool") in READ_TOOLS] if content else []
    salts = {}
    opened, _, vault, vault_msg = proof._read_vault(looks + reading, connect, salts, PURPOSE)
    reads = {proof._rel(p, top) for x in reading if (p := proof._call_path(opened.get(x["event"]["run_seq"])))} \
        if content else None
    present = head == "(initial)" or _git(["cat-file", "-e", f"{head}^{{commit}}"], top) is not None
    now = _git(["rev-parse", "HEAD"], top)
    git = _changed(top, EMPTY_TREE if head == "(initial)" else head) if present else None
    seen = {x["event"]["run_seq"]: x["event"]["data"].get("head") for x in looks}
    changes = proof._written({"records": records, "opened": opened, "salts": salts}, top)[0]
    written = {c["rel"]: c for c in changes if c["rel"]}   # each file's last signed change
    for rel, c in written.items():
        m = proof._content_matches(c, _now_digests(top, rel))
        # a change seen at an earlier HEAD: the run committed or checked out after it, and a look reports only what
        # differs from HEAD, so a file that is as the run's last HEAD has it is as the run left it
        if m is not True and git is not None and rel not in git and seen.get(c["seq"]) not in (None, head):
            m = True
        c["matches"] = m
    doc["head"].update(now=now.decode().strip() if now else None, present=present,
                       dirty=bool(_git(["status", "--porcelain"], top)))
    doc.update(vault=vault, vault_msg=vault_msg, opened=len(salts), files=rows(written, reads, git, vault == "ok"))
    return doc


def text(doc):
    """What a person reads of `build`'s answer."""
    rid = doc["run_id"]
    if not doc["verified"]:
        return "\n".join([f"Run {rid} failed verification: {doc['failure'].rstrip('.')}. Nothing from it is shown.",
                          "To see why, export it and verify it:", *(f"  {c}" for c in doc["next"])])
    h = doc["head"]
    if h["run"] is None:
        return (f"Run {rid} (verified): unknown. It recorded no repository HEAD (an older hook, a look that fell back to "
                "a walk, or an app whose hook doesn't record one), so there is nothing to compare this checkout with.")
    now = (h["now"] or "no commit")[:12] + (", with uncommitted changes" if h["dirty"] else "")
    lines = [f"Run {rid} (verified). Its last look saw HEAD {h['run'][:12]}; this checkout is at {now} ({NOW})."]
    if not h["present"]:
        lines.append(f"HEAD {h['run'][:12]} isn't in this repository (history rewritten, another repository, or a "
                     "shallow clone: git fetch --unshallow), so only the files the run wrote are compared.")
    if doc["vault"] != "ok":
        lines.append(f"The run's paths are committed, not stored, and the content vault didn't open them "
                     f"({doc['vault']}{': ' + doc['vault_msg'] if doc['vault_msg'] else ''}).")
    width = max((len(f["path"]) for f in doc["files"]), default=0)
    for f in doc["files"]:
        label = "not written by the run (reads not opened: --content)" if f["run"] == "none" and not doc["content"] \
            else LABELS[f["run"], f["since"]]
        lines.append(f"  {f['git'] or ' '}  {f['path'].ljust(width)}  {label}")
    if not doc["files"]:
        lines.append("Nothing the run wrote has changed since, and git lists nothing else." if doc["vault"] == "ok" else
                     "git lists nothing that differs from that HEAD.")
    lines.append(f"Run side: the verified run's signed records, {doc['opened']} record(s) opened from the content vault "
                 "(each read a signed content.accessed). Git side: this checkout, unsigned.")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit since", description=(
        "What changed in this repository since a verified run last looked at it: the files that differ from the HEAD "
        "its last signed workspace look saw, and for each whether the run wrote it (compared by content with its last "
        "signed change) or not. The run's side is its verified records; git's side is this checkout now, unsigned."))
    ap.add_argument("run", nargs="?", metavar="RUN", help="the run (default: the store's newest finished run)")
    ap.add_argument("--repo", help="the repository (default: the one the current directory is in)")
    ap.add_argument("--content", action="store_true", help="also open the calls' arguments, to say which files the "
                    "run read (more signed content.accessed records)")
    ap.add_argument("--open", action="store_true", help="the newest run even if it is still open")
    ap.add_argument("--tenant", help="this tenant's runs only")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store (reads no content vault)")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey; reads no content vault)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the store's")
    ap.add_argument("--json", action="store_true", help="print the answer as one JSON object")
    a = ap.parse_args(argv)
    dev = not (a.config or a.data_dir)
    try:
        doc = build(signer_config(a.config, a.data_dir), a.run, repo=a.repo, tenant=a.tenant, include_open=a.open,
                    content=a.content, connect=report.running if dev else None, log_vkey=a.log_vkey,
                    store_flags=report.store_flags(a.config, a.data_dir),
                    say=lambda s: print(f"tracekit since: {s}", file=sys.stderr))
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable, SignerUnavailable, Incompatible) as e:
        print(f"tracekit since: {e}", file=sys.stderr)
        return 2
    print(json.dumps(doc, indent=2) if a.json else text(doc))
    return 0 if doc["verified"] else 1
