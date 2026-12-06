# Proof on a pull request

You are about to merge a pull request an agent wrote. The diff shows what changed. It does not show whether the agent
ran the tests after its last edit, which of the PR's files it actually wrote, who answered the call it was held on, or
whether any of that is what the agent says it did.

`tracekit proof` (experimental) answers from the agent's signed session. It grades six findings, each from signed records
or from content checked against its signed commitment, and it can hand the reviewer's CI everything it needs to check
the card without trusting the author: the card the CI posts says what CI verified, not what the author wrote.

The command's flags are in [viewer](viewer.md#proof-on-a-pull-request); this page is the pull-request workflow.

## The card

Every finding has a status (`present`, `partial`, `missing` or `inconclusive`), a confidence (`high`, `medium` or `low`)
and the record seqs it rests on. The text card, `--json` and `--junit` carry the same findings.

| Finding | `present` | `partial` | `missing` | `inconclusive` |
|---|---|---|---|---|
| **Ask** | a person's prompt was captured (a trusted `<agent>:UserPromptSubmit` record) | | no prompt record | |
| **Scope** | every file the PR changed was written by a linked run | some PR files no run wrote (listed) | no run wrote any file the PR changed | no PR file list, or no workspace effect or file-writing path opened |
| **Tests** | a test, lint or build ran and its last run passed, with no write after it | the last run failed, or a file was written after the last passing run | shell calls were captured and no check ran | no shell command was opened |
| **People** | no held calls, or every one was answered by a person, by the run's own user (self-approved: the agent runs as that user) or in the app's own prompt (the app's word) | a hold was answered by an agent approver (model output), or not at all | | |
| **Record** | verified, no gaps | gaps (by kind) or records no checkpoint covers | | |
| **Policy** | no call denied or held, or each hold ended as the signer recorded | a denied or held call ran anyway | | |

- **Scope** compares `git diff --name-only` of the PR with the files the linked runs wrote: signed workspace effects
  (observed on disk, high confidence) and the paths of file-writing calls when opened (medium). It lists a PR file no run
  wrote and a file a run wrote outside the PR (a cache directory shows here). When the prompt is opened it also lists a
  file the ask names that the PR does not change, as information: an ask may name a file only to read it.
- **Tests** takes a check's outcome from the signed result's status, never from output text. A write counts at the call
  that made it, so a test run's own cache is not "written after".
- **People** counts, it never ranks: prompts after the first, held calls, and who answered them (a person, the run's own
  user, an agent approver, or nobody), grouped as [`tracekit report`](viewer.md) groups them.
- **Policy** is Tracekit's own: the denied and held calls by rule and how each hold ended.

`--fail-on LEVEL` sets the gate: `missing`, `partial`, `inconclusive` or `never`, at medium confidence or higher; a check
whose last run failed, or whose outcome is unknown (piped on, or run in the background), also fails it unless the level is
`never`. The default is `missing` on the reviewer side
(`--packet`) and `never` on the author's own card, so `tracekit proof > proof.md && gh pr comment` keeps working. The exit
code is `0` for a pass, `1` when a finding fails the gate, a run did not verify, or an opening in the packet did not open
its commitment (which fail whatever `--fail-on` says), and `2` for a usage or read error. If anything fails to verify, the
card's first line says FAILED and nothing is graded from the part that failed.

## Author: write the packet

```sh
tracekit proof --commits origin/main..HEAD --packet-out .tracekit/packet
tracekit signer trust -o .tracekit/trust.json        # once: commit it on the base branch
git add .tracekit/packet && git commit -m "Add the agent's proof packet"
```

`--commits` links the run to the PR: the run that names a commit in its own `git commit` output, or, when none does (a
squash, a rebase, a commit made by hand), every run whose signed workspace effects touched the PR's changed files while
the commits were being made. The card says which and how strongly: **strong** when the files match and the run's span fits
the commits' (within an hour), **weak** for a run you name with `--run` or the newest one.

The packet is three files:

| File | What it holds |
|---|---|
| `runs.tkb` | the linked run, as the v2 bundle `tracekit export --v2` writes: signed records and salted commitments only. With several runs, one bundle each in `runs/001.tkb`, `runs/002.tkb` ...: a run-set bundle would hold every run of your signer's tenant |
| `openings.json` | for each record whose content a finding uses: the run id, the record's `run_seq`, the field (`args`, `paths` or `prompt`), the content, and that record's salt |
| `proof.json` | the author's card, computed from those alone |

What is opened by default:

| Opened | Why |
|---|---|
| the command of every shell call | to tell a test run from a `git push`, and a check from any other command |
| the paths of every workspace effect | to compare the files written with the files the PR changed |
| the arguments of a file-writing call, only for a file the PR changed | its arguments are the content written, which the PR shows |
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
   changed.
4. If `proof.json` claimed more than the records support, the card says so, finding by finding.

A packet whose bundle fails verification prints a FAILED card and exits `1`.

```markdown
**Tracekit run proof** — Verified by CI against the pinned trust (`dev, same-user signer, no witness`): 4 tool calls (4 allowed, 0 blocked, 0 held, 0 gaps), 4 files changed, tests passed.

**Findings**
- **Ask** — present · high: 1 signed prompt record; text not opened (records 1)
- **Scope** — present · high: 1 of 1 PR files written by a run; 2 files written outside the PR: `.pytest_cache/`, `__pycache__/` (records 5, 7)
- **Tests** — present · high: test passed (outcome is the signed result status) (records 2, 8)
- **People** — present · high: 0 prompts after the first; no held calls
- **Record** — present · high: verified 1 run; no gaps; linked to the PR by files (strong); captured from claude-code:UserPromptSubmit, hook workspace scan; it cannot see what happened outside the agent's hooks and the observed workspace
- **Policy** — present · high: no call was denied or held
```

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
          fail-on: missing                    # the default
          comment: "true"
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

In proof mode the Action reads `trust` from the base commit (the same rule as for `bundle`: a trust file in the pull
request's checkout is read as it was at the base, and one the pull request adds is refused), runs the reviewer side above, writes the card to the step summary, posts or updates the one
`github-actions[bot]` comment it already keeps (a read-only fork token degrades to a notice), uploads the JUnit file as the
`tracekit-proof-junit` artifact, and fails the job per `fail-on`. `proof-commits` overrides the range, which defaults to
the pull request's base and head commits. Proof mode ignores `strict`, `require-anchor`, `key` and `witness` (those are for
`bundle`), and the action says so with an error when it is given neither `bundle` nor `proof-packet`.

### Other forges

`--junit FILE` writes one testcase per finding: a failure where `--fail-on` counts the finding, skipped where it is
inconclusive. Point GitLab (`artifacts:reports:junit`), Azure Pipelines (`PublishTestResults`), Bitbucket or Jenkins at it,
and let the exit code fail the job:

```sh
tracekit proof --packet .tracekit/packet --trust .tracekit/trust.json --commits origin/main..HEAD --junit proof.xml
```

## What it cannot see

The rows are in [limits](limits.md): the card is graded from what the agent's hooks and the observed workspace recorded,
a tool output is never opened, and a link by files and time is a strong hint, not proof the run produced the PR.
