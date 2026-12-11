# Proof on a pull request

You are about to merge a pull request an agent wrote. The diff shows what changed. It does not show whether the agent
ran the tests after its last edit, which of the PR's files it actually wrote, who answered the call it was held on, or
whether any of that is what the agent says it did.

`tracekit proof` (experimental) answers from the agent's signed session. It grades seven findings, each from signed records
or from content checked against its signed commitment (plus structured PR/commit declarations for Declaration), and it can
hand the reviewer's CI everything it needs to check the card without trusting the author: the card the CI posts says what CI
verified, not what the author wrote.

The command's flags are in [viewer](viewer.md#proof-on-a-pull-request); this page is the pull-request workflow.

## The card

Every finding has a status (`present`, `partial`, `missing` or `inconclusive`), a confidence (`high`, `medium` or `low`)
and the record seqs it rests on. The text card, `--json` and `--junit` carry the same findings.

| Finding | `present` | `partial` | `missing` | `inconclusive` |
|---|---|---|---|---|
| **Ask** | a person's prompt (a trusted `<agent>:UserPromptSubmit` record) or one a program sent through an SDK (`<agent>:sdk:UserPromptSubmit`) was captured | | | no prompt record at all (an SDK or framework run may not report one) |
| **Scope** | every file the PR changed holds what a linked run last wrote | some PR files do | no PR file does, or the packet opens no file a run wrote | no PR file list, or a file's content could not be compared |
| **Tests** | a test, lint or build ran and its last run passed, with no PR file written after it, and Scope has no file that differs, is unchecked or was not written by a run | the last run failed, its outcome is unknown, a PR file was written after it, or the last passing check ran on content the PR's head does not hold | shell calls were captured and no check ran, or a command left out of the packet has no shown check after it | no shell command ran or was opened |
| **People** | no held calls, or every one was answered by a person, by the run's own user (self-approved: the agent runs as that user) or in the app's own prompt (the app's word) | a hold was answered by an agent approver (model output), or not at all | | |
| **Record** | verified, no gaps | gaps (by kind) or records no checkpoint covers | | |
| **Policy** | no call denied or held, or each hold ended as the signer recorded | a denied or held call ran anyway | | |
| **Declaration** | AI assistance declared (PR body checkbox and/or commit trailer) and verified run(s) linked | no AI assistance declared (or PR body declares no AI) while verified run(s) are linked, or conflicting declarations | AI assistance declared, but no verified run is linked (`--no-runs` / `allow-missing-packet`) | no AI assistance declared and no verified run linked (low confidence: unrecorded agent help cannot be ruled out), or neither PR body nor commit range was given |

- **Scope** compares `git diff --name-only` of the PR with the files the linked runs wrote. This is the only place
  content is graded: a PR file counts as written by a run only when the run's last signed workspace change of it has the
  content digest the PR's head has (LF and CRLF line endings count as one content). One that differs reads "changed after
  the agent's last write, by someone or something else (check that change)"; when later records the packet does not
  open exist it says instead that a later call of the agent's own (a formatter, say) may have changed it, with their
  count; a file a run's record names with no digest is unchecked; a file no run wrote is listed as that, except where a
  look the packet does not open (it also named paths outside the PR) may hold the write: then it reads "may be written
  by a run, not opened". It also lists a file a run wrote outside the PR
  (git-ignored paths and the packet's own directory are left out). A test's cache write is not a reason to call a PR
  file unchecked. When the prompt is opened it also lists a file the ask names that the PR does not change, as
  information (a version such as `2.32.3` or a name such as `calc.add` is not read as a file).
  Example: `2 of 2 PR files hold what a run last wrote; 2 files written outside the PR: notes.txt, tmp/x.log (records 15, 20)`.
- **Tests** takes a check's outcome from the signed result's status, never from output text. A write counts at the call
  that made it, so a test run's own cache is not "written after". A check whose status is not the check's has an
  unknown outcome: piped on, followed by `||` or `;`, run in the background, negated with a leading `!`, or told to run
  nothing: the listed flags `--collect-only` (and the shorter forms pytest accepts, `--co`, `--collect-o`...; also
  through `PYTEST_ADDOPTS`), `--version`, `--help`/`-h`, `--setup-plan`, `--fixtures`, `make -n`/`--dry-run`/
  `--just-print`, `make -i`, `--setup-only`, `--markers`, `--fixtures-per-test`, `--listTests`, `--list-tests`, `cargo test --no-run`
  and `cargo test -- --list`,
  `go test -list`, `tox --notest`, `ruff check --exit-zero` and `--ignore ALL`, `jest --passWithNoTests`. The card
  names the flag the check ran with, and only the flags of the check's own command count (`python --version &&
  pytest` and `-k 'not --help'` are not runs-nothing). `npm test --if-present` runs the script when it exists, so it
  reads as the check's own status. `sh -c '<check>'` is read as the check. A `go test -run` pattern that
  matches nothing is out of reach. When Scope has a PR file that differs, is unchecked or was not written by a run,
  Tests is at most partial at medium confidence, "the last passing check ran on content the PR's head doesn't hold".
- **People** counts, it never ranks: prompts after the first, held calls, and who answered them (a person, the run's own
  user, an agent approver, or nobody), grouped as [`tracekit report`](viewer.md) groups them.
- **Policy** is Tracekit's own: the denied and held calls by rule and how each hold ended.
- **Declaration** compares what the pull request declares about AI help (a small documented list of PR body checkboxes and
  commit trailers, below) against whether verified runs are linked to the PR. It never fails the default gate (a finding,
  not a stop), participates in explicit `--fail-on missing|partial` like the other findings, and is left out of the check
  of what `proof.json` claims beyond CI's card because an author normally exports a packet before opening the PR.
  The PR body and commit trailers feed **only** `Declaration`: raw PR body text and raw trailer values are never echoed
  into the card, `--json` or `--junit`, and nothing written in the PR body can make the card claim a person reviewed
  anything (`People` reads signed run records only).

### Declarations read

`tracekit proof` makes no network requests. It reads only two structured sources:

1. **Commit trailers** (read locally with `git show -s --format=%(trailers:unfold,only)` over the commits from `--commits`):
   - Dedicated AI-assistance trailer keys (case-insensitive key, any non-empty value): `Assisted-by:`, `AI-Assisted-By:`,
     `Generated-by:`.
   - `Co-authored-by:` (values over 512 characters are skipped): counted **only** when the trailing `<mailbox>` matches an
     exact documented agent address — never a whole company domain or a substring:
     `<noreply@anthropic.com>` (Claude), `<codex@openai.com>` (OpenAI Codex), `<copilot@github.com>` (GitHub Copilot),
     `<cursoragent@cursor.com>` (Cursor), `<gemini@google.com>` / `<gemini-code-assist@google.com>` (Gemini),
     `<aider@aider.chat>` (Aider), `<devin@cognition.ai>` (Devin), `<windsurf@codeium.com>` (Windsurf),
     `<noreply@opencode.ai>` (OpenCode), `<kilocode@kilocode.ai>` / `<noreply@kilocode.ai>` (Kilo Code),
     `<cline@cline.bot>` (Cline), `<roo@roocode.com>` (Roo Code), `<q@amazon.com>` (Amazon Q), or an exact
     `users.noreply.github.com` bot address (`<login>@users.noreply.github.com` or `<digits>+<login>@users.noreply.github.com`
     for `copilot`, `copilot-swe-agent[bot]`, `github-copilot[bot]`, `devin-ai-integration[bot]`,
     `gemini-code-assist[bot]`, `claude[bot]`, `codex[bot]`, `cursor[bot]`, `aider[bot]`, `cline[bot]`, `opencode[bot]`,
     `kilo-code[bot]`, `amazon-q-developer[bot]`). Human co-authors (including employees at those domains), look-alike
     domains, unlisted bots, and other trailers (`Signed-off-by:`, `Reviewed-by:`, `Acked-by:`, `Tested-by:`) are ignored.
   - `Made-with:` (values over 512 characters are skipped): counted **only** for an exact listed agent name (`Claude`,
     `Claude Code`, `Codex`, `OpenAI Codex`, `Copilot`, `GitHub Copilot`, `Cursor`, `Gemini`, `Gemini CLI`, `Aider`,
     `Devin`, `Windsurf`, `Cline`, `Roo Code`, `OpenCode`, `Kilo Code`, `Amazon Q`) or one of the exact `<mailbox>`
     addresses above.
2. **PR body task-list checkboxes** (passed offline via `--pr-body-file FILE`, bounded at 256 KiB; checked boxes `- [x]`,
   `* [x]` or `+ [x]` at 0–3 leading spaces, case-insensitive `x`, parsed **only after stripping fenced code blocks and
   HTML `<!-- ... -->` comments**; unchecked `[ ]` items and free-text prose are ignored):
   - Positive AI-assistance checkboxes: checked items matching `AI/LLM/agent/coding-agent` + `assisted/generated/authored/written/aided/co-authored`, `assisted/generated/authored/written/created/developed by/with` an AI/LLM/agent or listed coding agent, `used/using` AI/LLM/coding-agent/AI tools, `with AI/LLM/agent assistance/help/tools`, or `AI/LLM/coding-agent assistance/help` (guarded against negation directly before the phrase).
   - Explicit no-AI checkboxes: checked items matching `No AI [assistance/help/tools/used/involvement]`, `Not AI-assisted/generated/authored/written`, `Did not use AI/LLM/agent`, `Written/authored/created/made/developed/built/coded without AI/LLM/agent`, `Without AI/LLM/agent assistance/help/tools`, or `Human-only`. These count as **not declared** (raising confidence to `high` when verified runs are linked, and flagging a contradiction if both a positive and a no-AI box are checked).
   - Review/approval boxes (such as `- [x] Reviewed by a human`) are ignored completely.

The card prints fixed labels only (`PR body AI-assisted checkbox`, `commit trailer Assisted-by`,
`commit trailer Co-authored-by (known agent)`, etc.) across the four cases:

| Declared? | Verified runs linked? | Status · confidence | Card line |
|---|---|---|---|
| **Declared** | **Runs linked** | `present` · `high` | `AI assistance declared (<sources>); <N> verified run(s) linked` (with PR-file count when available) |
| **Not declared** | **Runs linked** | `partial` · `high` (explicit no-AI box) or `medium` (absent/unchecked) | `PR body declares no AI assistance, but <N> verified run(s) linked (...)` or `no AI assistance declared (...), but <N> verified run(s) linked (...)` |
| **Declared** | **No runs linked** | `missing` · `high` | `AI assistance declared (<sources>), but no verified run is linked to this PR` |
| **Not declared** | **No runs linked** | `inconclusive` · `low` | `no AI assistance declared (...) and no verified run is linked (unrecorded agent help cannot be ruled out)` |

To emit a 0-run card intentionally when a pull request carries no packet, opt in with `--no-runs` on the CLI (or
`allow-missing-packet: "true"` in the Action): all seven findings are still emitted so `--json` and `--junit` keep one
shape, with the six run-backed findings marked `inconclusive · low: no packet given`. Without `--no-runs` /
`allow-missing-packet`, a missing packet remains an error so a typo or a forgotten packet cannot silently pass as a 0-run
card.

**What fails the job.** By default the reviewer side fails the job only on what the proof says is wrong: a bundle that
does not verify, an opening that does not open its commitment (the card's first line says FAILED), a check whose last run
failed or whose outcome is unknown (see Tests above), a shell command left out of the packet with no shown check after it
(evidence held back where it could be the check that failed, or a write the checks never saw; a call a secret rule fired
on is left out on purpose and does not count), a run still open when exported (how it ended is not in the evidence), and a
packet none of whose runs worked on this PR. Everything else (no tests ran, a PR file changed after the agent's last write,
a self-approval, a command left out before a shown check) is shown on the card with what to check and does not fail the
job.

**What a green default gate proves.** The packet is intact, every run in the card was at this PR's base or commits and
wrote its files (the hook's word; graded out and named otherwise), no test is hidden after the last one shown, and the
linked runs' last checks passed. It does not prove the PR's head was tested, and a lint or build before the last test
that the packet leaves out does not fail it (the card says so at medium confidence): Scope says which files the agent's last writes do and do not match, and Tests says so when
they differ. `--fail-on missing|partial|inconclusive` makes it stricter (a finding of that status or worse at
medium confidence or higher also fails), and `never` fails only an unverified packet. The author's own card, without
`--packet`, fails only an unverified run unless `--fail-on` is given, so `tracekit proof > proof.md && gh pr comment` keeps
working. The exit code is `0` for a pass, `1` for a failure, and `2` for a usage or read error.

## Since the run

You come back to a checkout an agent worked in, and it has moved on: your edits, a pull, a teammate's commit.
`tracekit since [RUN]` (experimental) says what differs from where the run left it, file by file, and which of those
files the run wrote:

```
$ tracekit since
Run 7eb2017ae5481bd174fd1fe3f3bb5207 (verified). Its last look saw HEAD 6aa92dd9a7fd; this checkout is at 6aa92dd9a7fd, with uncommitted changes (git's word: this checkout now, not evidence).
  M  app.py   written by the run, differs from its last signed change of it
  ?  new.txt  not written by the run (reads not opened: --content)
Run side: the verified run's signed records, 3 record(s) opened from the content vault (each read a signed content.accessed). Git side: this checkout, unsigned.
```

- **The run's side** is its verified records: the HEAD its last workspace look saw, and its last signed change of each
  file it wrote. A `workspace.effect` record holds commitments, not paths, so the paths come from the content vault
  (`--dev`, the default; `--config` and `--data-dir` read no vault, and then what the run did to a file is "unknown").
  Each read is a signed `content.accessed`. `--content` also opens the calls' arguments to say which files it read.
- **Git's side** is this checkout now, not evidence: the files that differ from the run's HEAD, committed since or not,
  untracked ones included (`git diff --name-status <head>`, `git ls-files -o --exclude-standard`).
- **A file the run wrote** is compared by content with the run's last signed change of it, as Scope compares a PR file
  (LF and CRLF count as one content): its own uncommitted write isn't taken for a later change, and your uncommitted
  edit of it is found. A file that is as the run left it is listed only where git lists it.
- **A run with no HEAD** (an older hook, a look that fell back to a walk) is "unknown": nothing is guessed. A HEAD that
  isn't in this repository (history rewritten, a shallow clone) is said, and only the files the run wrote are compared.
- **An unverified run** shows nothing from it, names the failure, prints the commands to export and verify it, and
  exits 1. `--json` prints the same answer as one object.

A look reports only the files that differ from HEAD before or after a call. So a commit or checkout by the run after
its last change of a file is seen only through a later look at another HEAD (then a file as that HEAD has it is as the
run left it). Without one, a file the run's checkout put back to HEAD reads as differing from its last signed change.

## Author: write the packet

```sh
tracekit proof --commits origin/main..HEAD --packet-out .tracekit/packet
tracekit signer trust -o .tracekit/trust.json        # once: commit it on the base branch
git add .tracekit/packet && git commit -m "Add the agent's proof packet"
```

`--commits` links the run to the PR by where it worked. The hook's look at the folder after a call records the
repository's HEAD it saw (`head`, the hook's word, signed), so a run is the PR's work when one of its looks saw the PR's
base commit (a parent of the range's first commit) or a commit of the range; a range that holds the repository's first
commit is also seen by a look before any commit. Being at the PR's commits is not enough: a run is included
automatically only when it also wrote a PR file (a signed change to it, or a write call that names its path). Every other
run placed at the PR's commits is listed on stderr, never added silently; pass `--run ID` to include it.
Per PR file, the strongest evidence links: a run whose look saw a commit of the range, or whose last write of the file
is content a commit of the range holds, is linked as it is. A run placed only at the base, with no such content, is a
fallback for the files no such run wrote: when another run's evidence covers every file it wrote, it is listed as not
included ("what it wrote isn't in the PR and another run's is"). When no run's content is in the PR (a person edited
before the first commit), every run at the base that wrote the file is linked. Content is
required for the placement only in two cases, where the look's commit is not the PR's own: a look that saw an ancestor of
the base, and a look before any commit (`(initial)`). There the run's last write of a PR file must match the head's
content, so a rebase or a first commit links honestly. For a look at the base or inside the range, content is not
required, so a person's touch-ups after the agent stay honest. What a run wrote is the same in every repository (an
empty file, a deleted file, `3.12`), so content alone never links a run: it grades Scope.

Only the hooks of Claude Code, Codex, Cursor, Gemini CLI, OpenCode, Kilo Code and Copilot CLI record the repository
position (`head`) today. A run from another app has no `head` on its looks, so it is never placed: when exactly one such
run names a commit of the range in its own `git commit` output it is linked weakly by that commit (a SHA in tool output
is not re-checked by CI, and a packet can't carry it); otherwise the author's packet refuses it (the refusal says the
app doesn't record the repository position yet and names the apps whose hooks do), as it refuses a run still open (the
refusal names it: if it is another session, pass `--run` with the closed runs and the same `--commits`; if it is the
session you are in, finish it first; or pass `--open`, which a reviewer's gate fails).
To name the runs yourself, use `--run ID --commits RANGE`: they must be placed the same way. When several runs name a
commit of the range, the command refuses and lists them.
The card says how strongly: **strong** when the runs are placed; **weak** for a run named without a range, or the newest
one.

The packet is three files:

| File | What it holds |
|---|---|
| `runs.tkb` | the linked run, as the v2 bundle `tracekit export --v2` writes: signed records and salted commitments only. With several runs, one bundle each in `runs/001.tkb`, `runs/002.tkb` ...: a run-set bundle would hold every run of your signer's tenant |
| `openings.json` | for each record whose content a finding uses: the run id, the record's `run_seq`, the field (`args`, `paths` or `prompt`), the content, and that record's salt |
| `proof.json` | the author's card, computed from those alone |

After it writes the packet, the command computes the card CI will compute and says on stderr why CI will fail it, if
it will (a test command that carries a secret cannot be opened: move the secret to an environment variable the shell
reads, or CI marks Tests missing).

What is opened by default:

| Opened | Why |
|---|---|
| the command of every shell tool's call (not an MCP tool's), except one a secret rule fired on | to tell a test run from a `git push`, and a check from any other command |
| the paths of a workspace effect, only when every path it names is a PR file or in a tool's cache directory (`__pycache__`, `.pytest_cache`, ...) | one salt opens every content digest in the record, and a small file's content can be guessed from its digest |
| the arguments of a file-writing call, only for a file the PR changed (its path inside the repository equals a PR file) | its arguments are the content written, which the PR shows |
| the person's prompts, only with `--open-prompts` | a prompt may hold anything the person typed: you choose |

**Tool output is never opened.** A check's outcome is the status of its signed result, so the packet carries no test
output, no file a `Read` returned and nothing a command printed. The cost: a test command that exits `0` after printing a
failure (a pipe into `tail`, say) reads as passed. The signer already redacted what it kept; content it changed has no
salt and cannot be opened.

## Reviewer: verify it in CI

```sh
tracekit proof --packet .tracekit/packet --trust .tracekit/trust.json --commits origin/main..HEAD
```

CI does not trust the packet:

1. It verifies `runs.tkb` offline against the pinned trust.
2. It checks each opening against its record's signed commitment: `HMAC-SHA256(salt, digest of the content)` must equal
   the commitment in the signed record ([format-v2.md](format-v2.md), section 2; a call's digest covers its tool name and
   arguments). A salt opens its own record only. An opening that fails is dropped and named in the card.
3. It recomputes the card from verified records and verified openings alone. `--commits` is the PR's range, for the files it
   changed and for the places a run's looks must have seen: a run none of whose looks did is graded out, named, and its
   commands are not shown; when none is left the card is FAILED.
4. If the author's `proof.json` says more than CI's card, the card says so as a difference, finding by finding.

A packet whose bundle fails verification prints a FAILED card and exits `1`.

CI's checkout must hold the PR's base: in a shallow clone the range fails with "the base isn't in this clone's history;
fetch it" (in Actions, `fetch-depth: 0`). A repository that uses SHA-256 object ids is not supported yet: the command
says so and exits `2`.

```markdown
**Tracekit run proof** — Verified by CI against the pinned trust (`dev, same-user signer, no witness`): 4 tool calls (4 allowed, 0 blocked, 0 held, 0 gaps), 1 file changed, tests passed.

**Findings**
- **Ask** — present · high: 1 signed prompt record; text not opened (records 1)
- **Scope** — present · high: 1 of 1 PR files hold what a run last wrote (records 5)
- **Tests** — present · high: test passed (outcome is the signed result status) (records 2, 8)
- **People** — present · high: 0 prompts after the first; no held calls
- **Record** — present · high: verified 1 run; no gaps; same-user signer; linked by position
- **Policy** — present · high: no call was denied or held
- **Declaration** — present · high: AI assistance declared (PR body AI-assisted checkbox); 1 verified run linked (wrote 1 of 1 PR files)
```

The Record line is short on purpose: what the record was captured from and what it cannot see (the agent's hooks and
the observed workspace are all it has) are in the collapsed block under each run. A weak link says so on the line.

One opening of a shell call changed after export:

```markdown
**1 opening dropped** (nothing was graded from it):
- run `f466b7aa290e`, record 2: the content does not open the record's signed commitment
```

### The GitHub Action

```yaml
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  proof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0                      # the PR's range needs history
      - uses: Cygnux-Labs/Tracekit@<release-tag-or-sha>   # a release that has proof-packet, not main
        with:
          proof-packet: .tracekit/packet
          trust: .tracekit/trust.json         # a file in the PR's checkout is read from its base commit
          # fail-on: partial                  # stricter than the default; empty fails only on what the proof says is wrong
          # allow-missing-packet: "true"      # opt in to a 0-run Declaration card on PRs without a packet
          comment: "true"
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

In proof mode the Action reads `trust` from the base commit (the same rule as for `bundle`: a trust file in the pull
request's checkout is read as it was at the base, and one the pull request adds is refused), extracts `pull_request.body`
from `$GITHUB_EVENT_PATH` via `python -I` into `$RUNNER_TEMP/tracekit-pr-body.txt` and passes `--pr-body-file` (zero
network calls and no shell interpolation of the PR body), runs the reviewer side above, writes the card to the step
summary, posts or updates the one `github-actions[bot]` comment it already keeps (a read-only fork token degrades to a
notice), uploads the JUnit file as the `tracekit-proof-junit` artifact, and fails the job per `fail-on`. `proof-commits`
overrides the range, which defaults to the pull request's base and head commits. Setting `allow-missing-packet: "true"`
opts into running `tracekit proof --no-runs` when `proof-packet` does not exist on disk (a present corrupt, tampered or
foreign-only packet still fails closed; omitting `allow-missing-packet` keeps a missing packet an error). To refresh the
card when only the pull request description changes, add `types: [opened, synchronize, reopened, edited]` under
`on.pull_request`. Proof mode ignores `strict`, `require-anchor`, `key` and `witness` (those are for `bundle`), and the
action says so with an error when it is given neither `bundle` nor `proof-packet`.

### Other forges

`--junit FILE` writes one testcase per finding: a failure where `--fail-on` counts the finding, skipped where it is
inconclusive. Point GitLab (`artifacts:reports:junit`), Azure Pipelines (`PublishTestResults`), Bitbucket or Jenkins at it,
and let the exit code fail the job:

```sh
tracekit proof --packet .tracekit/packet --trust .tracekit/trust.json --commits origin/main..HEAD --junit proof.xml
```

## Git note: attach the packet without files in the tree

Instead of committing `.tracekit/packet` into the branch, you can attach the same packet to the pull request's head
commit as a git note under `refs/notes/tracekit` (overrideable with `--notes-ref`, which must stay under `refs/notes/`).
The note holds a self-contained UTF-8 JSON envelope (`tracekit.proof.note.v1`) carrying a deterministic deflated zip of
the exact packet layout (`runs.tkb` or `runs/*.tkb`, `openings.json`, `proof.json`), capped at 1 MiB on write (2 MiB on
read, with bounded deflated-only extraction), so verification stays offline with no external artifact store.

### Author: attach and push the note

```sh
tracekit proof --commits origin/main..HEAD --note-out
git push origin refs/notes/tracekit
```

`--note-out` attaches the note to the head commit of `--commits` (the same range or single commit SHA you pass for a
packet in the tree, and `--open-prompts` works the same way) and prints a confirmation line on stderr with the note
size, target commit, ref, and push command. It refuses to silently overwrite an existing note on that commit; remove
the old note first and rerun:

```sh
git notes --ref=tracekit remove <commit>
tracekit proof --commits origin/main..HEAD --note-out
```

Because `refs/notes/tracekit` is a single ref across commits, if another author pushed notes to the same remote in the
meantime, fetch into `FETCH_HEAD` and merge before pushing (notes on distinct commits merge cleanly):

```sh
git fetch origin refs/notes/tracekit
git notes --ref=tracekit merge FETCH_HEAD
git push origin refs/notes/tracekit
```

### Reviewer: fetch and verify the note in CI

```sh
git fetch origin +refs/notes/tracekit:refs/notes/tracekit
tracekit proof --note --trust .tracekit/trust.json --commits origin/main..HEAD
```

On a pull request from a fork, the author pushes `refs/notes/tracekit` to their fork and CI fetches that ref from the
fork's URL instead of `origin`.

The note itself is written by the author and proves nothing on its own. `--note` checks `packet_sha256` against the
decoded zip and `runs` against every verified run held in the packet's bundles (including any graded out as not this
PR's work), extracts only allowed deflated packet files into a temporary directory under strict size and path checks,
and runs the exact same offline verification and position re-linking as `--packet`. On a verified note it produces the
same card as the same packet in the tree. When the notes ref is not fetched, the head commit has no note, the note is
malformed, mismatched, or over the limit, the bundle fails verification against `--trust`, or no run in the note is
placed at the PR's commits, CI prints a FAILED card reading `note not backed by a verified run`, grades nothing, and
exits `1` (even under `--fail-on never`).

### Rebase and amend

By default, `git rebase` and `git commit --amend` leave notes behind on the old commit SHA. When CI checks the new head
commit, `--note` fails with `note not backed by a verified run` (no note on commit) and reminds the author to re-attach
it with `--note-out` or configure git to carry notes across rewrites:

```sh
git config notes.rewriteRef refs/notes/tracekit
```

When a note is carried across a rebase onto a newer base, CI still verifies the bundle and re-checks placement: a run
whose signed look saw an ancestor of the new base links only when its last write of a PR file matches the new head's
content (`Scope` checks every PR file). A clean rebase verifies; a rebase that changed files away from the run's writes
or a note copied onto a branch from a different base fails as `note not backed by a verified run`. Copied onto another
branch that shares the same base commit, the run is still placed at that base (just as with a packet copied in the
tree), so the card verifies with `Scope` missing, `Tests` partial, and the author's card listed as saying more (exiting
`0` unless `--fail-on missing`).

### Packet in the tree vs. git note

| Need | Packet in the tree (`--packet-out` / `--packet`) | Git note (`--note-out` / `--note`) |
|---|---|---|
| Clean diffs, tree and clones | Adds `.tracekit/packet/*` to PR diffs and checkouts (deleting before merge discards the proof) | Keeps diffs, working tree and default `git clone` clean while keeping proof attached to the commit |
| Already-pushed or merged commits | Requires a new commit (changes SHA, breaks commit signatures, impossible after merge) | Can be attached post-hoc to any immutable pushed, tagged or merged commit |
| Concurrent PRs | Fixed path (`.tracekit/packet`) conflicts across parallel PRs | Keyed per commit SHA; no tree merge conflicts (concurrent pushes only merge `refs/notes/tracekit`) |
| CI and fork setup | Zero extra fetch config; `actions/checkout` brings the packet automatically | CI must explicitly fetch `refs/notes/tracekit` (from the fork on fork PRs) |
| Rebase / amend ergonomics | Travels with the commit automatically | Stays on old SHA unless `notes.rewriteRef` is set or re-attached |
| Oversized multi-run sessions | No 1 MiB note cap | Capped at 1 MiB encoded note; use `--packet-out` for larger sessions |

## Outside git records

When `--commits` is given on `tracekit proof` (author mode, `--packet`, `--note` or `--no-runs`), or when `--repo DIR`
is passed to the default `tracekit report` (refused with `--share`, `--security`, or `--data`), Tracekit also reads
documented outside git records locally with no network fetches (`GIT_NO_LAZY_FETCH=1`, `-c safe.bareRepository=explicit`)
and places them in a separate `outside_evidence` list (`**Outside git records**` on the card, `Outside git records` in
`tracekit report`).

Every imported record is labelled **`imported, not signer-observed`** (`"verified": false` in `--json`):

- It is never counted as verified, never links a run, and never changes any finding's status or confidence, `--junit`,
  or the CI exit code.
- On the proof card, signed runs and commands are trimmed first under GitHub's 65,536-character limit; the outside
  records block is appended only in the remaining space (truncating outside entries first so imported records never push
  signed commands off the card).
- Reads are bounded to the newest 200 commits (`MAX_COMMITS`) and 1 MiB per note blob (checked before reading). When a
  range or window holds more than 200 commits and `refs/notes/ai` exists, the number of unchecked earlier commits is
  shown on the card, in `report`, and in `--json` as `outside_evidence_omitted_commits`.
- In reviewer mode (`--packet` / `--note`), outside git records are read directly from the checked-out commits and never
  trusted from `proof.json`. In a blob-less partial clone where note objects are not locally present, git is prevented
  from lazy-fetching them (`GIT_NO_LAZY_FETCH=1`) and the entry is shown as `(unreadable) (note object is not in this clone)`.
- Every string in an imported record (tool, model, session id) is treated as untrusted: cards and reports show fixed
  labels and counts, and print strings only after a strict ASCII allowlist and length check — otherwise `(unreadable)`.
  Common model identifiers with `/`, `:`, or `@` (such as `anthropic/claude-sonnet-4`, Bedrock IDs, and Vertex IDs) are
  accepted, while URL schemes (`://`, `http:`, etc.), leading `@mentions`, Markdown, HTML, newlines, and strings over
  64 characters are rejected.
- Only formats with public specifications are read (undocumented commit trailers such as `Claude-Session` are left out
  unless publicly specified).

| Format | Public specification | Where it lives in git | What is shown |
|---|---|---|---|
| **Git AI (`git-ai`)** | [Git AI Standard v3.0.0](https://github.com/git-ai-project/git-ai/blob/main/specs/git_ai_standard_v3.0.0.md) | `refs/notes/ai` git notes on commits (v3 `s_`/`h_` keys plus 16-hex and 7-hex legacy keys; capped at 1 MiB per note and newest 200 commits) | Attested file count, AI-attributed and known-human line counts, and allowlisted session/tool/model summaries |

## What it cannot see

The rows are in [limits](limits.md): the card is graded from what the agent's hooks and the observed workspace recorded,
a tool output is never opened, and a link by position is the hook's word about where the run worked, not proof the run
produced the PR.
