# Notices: what Tracekit tells you

Tracekit tells you when your agent does something that matters, in one plain sentence, with a link that opens that call in
[`tracekit view`](viewer.md). The signer writes the sentences, from the records it signs, so they read the same whatever
agent or app made the call. Claude Code adds its own lines in its own window ([below](#claude-codes-own-lines)).

## What it says

Each sentence is one of six kinds. Most calls are none of them: an ordinary allowed call says nothing.

| Kind | When | Sentence |
|---|---|---|
| `ask` | a call is held and waits for you; or an agent approver handed a hold back to you | `Your agent is trying this and waits for you: <why> (<tool>). Are you sure? tracekit approvals show apr-…. Rules: <rule ids>.` A hold an agent approver may answer adds `If you don't answer within <N> s, an agent approver may decide; you will be told.` (`If you don't answer within <N> s, the AI approver may decide, relying on your approval of apr-…; you will be told.` when a precedent of yours covers it; N is `approvals.person_wait_s`); a rule in shadow mode says `An agent approver will only suggest what to do; you decide.` instead, and its suggestion comes as `An agent approver suggests you approve this: <why> (<tool>). It said: "<reason>" (model output). You decide: tracekit approvals show apr-….` ("The AI approver" names only the AI approver, `approval_agent`; any other agent approver is "An agent approver"). After it went back to you: `The AI approver handed this to you, saying "<reason>" (model output): <why> (<tool>). Are you sure? …` or `This is yours to decide (<the signer's reason>): <why> (<tool>). Are you sure? …`, the reason being the budget used up, the answers disagreeing, the earlier approval no longer counting, no agent answering within `agent_timeout_s`, and so on |
| `deny` | the policy stopped a call; a hold expired with nobody's answer; or the AI approver said no | `Your agent tried this and Tracekit stopped it: <why> (<tool>). Rules: <rule ids>.` / `The AI approver rejected this and it did not run: <why> (<tool>). It said: "<reason>" (model output). …`. A hold that expired says one of four things, from the expiry's `reason` and who allowed it: `Nobody answered in time, so this call did not run: <why> (<tool>). …`; `A person (<id>) allowed this, but the agent didn't run it in time, so it did not run: …` (or `A break-glass approver (<id>)`, `The AI approver`, `An agent approver`); `The run ended before anyone answered, so this call did not run: …` (`<who> allowed this, but the run ended before the agent ran it, so it did not run: …` once someone had allowed it); `An incident hold ended this approval, so this call did not run: …` |
| `doing` | a call that reads a secret, or that a run-condition rule names, is allowed to run; the AI approver allowed a held call; or a grant of yours released a call | `Your agent is reading a secret (<tool>). Rules: <rule ids>.` or `Your agent is doing something risky: <why> (<tool>). Rules: <rule ids>.` / `The AI approver allowed this: <why> (<tool>). It relied on your earlier approval apr-…. It said: "<reason>" (model output). Undo it before it runs: tracekit approvals revoke apr-….` (`An agent approver allowed this: …` for a rule's agent approver) / `Your agent is doing this without a stop: your grant <id> covers it (<tool>). Rules: <rule ids>.` |
| `did` | that call, or a held call you approved, came back ok (or a held call you allowed in the app came back, ok or with an error) | `Your agent just did this: <what> (<tool>).` (or `Your agent ran this after you allowed it in <app>, and it returned an error: <what> (<tool>).`) |
| `gap` | the record has a gap | `The record has a gap: <reason>.` A call that ran against a hold or a deny says so. |
| `incident` | an incident opened, a run held or quarantined, or an identity suspended ([incidents](incidents.md)) | `Tracekit incident opened: <trigger>. Rules: <rule ids>.` |

If the agent sends the same call again while it waits, a retry with the same approval requirements joins the
hold you were already told about. You can answer it once. A change in arguments or who may answer, or a retry
after the approval expires, gets its own notice. Each attempt has a signed decision, and each join has a signed
`approval.joined` record that connects the retry to the notice's hold in the run review.
[How retries work](approvals.md#approve-then-retry).

Agent-chosen text (a tool name, a command, a path) is shown on one line with its control characters removed: a newline, a tab or a terminal escape sequence in it can't start a line that looks like Tracekit's own, and a `[see it:` in it is shown as `(see it:`, so the `[see it: …]` link a line ends with is always the signer's. This holds in every channel and in the app's own lines (Claude Code's window, the block messages); the record keeps the text as the agent sent it.

Every sentence ends with `[see it: <link>]` (on the desktop, which can't open a link, with `Open it: tracekit view --dev` instead). A sentence holds only what the signed record holds in the clear: the tool's
name, the rule ids (last in the sentence, after what happened), and the rule's own reason. It never holds a call's arguments
(the record keeps those only as a sealed fingerprint, [privacy](privacy.md)), a command, a path or a secret's value. The
engine's and the signer's own rule ids (`TK-SHELL-PARSE`, `TK-OVERSIZE`, …) each have a plain reason too. A rule an operator
wrote themselves is read as "a rule in your own policy", because the wording comes from the shipped packs.

A session as the feed shows it (taken from a real dev signer in a scratch home, a short Claude Code session through its
hooks: a read of `~/.npmrc`, a push to `main`, a read of `~/.aws/credentials`; the token is shortened):

```text
15:47:50 Your agent is reading a secret (Bash). Rules: TK-F034. [see it: http://127.0.0.1:7778/?token=<token>#call=e97b…:1]
15:47:50 Your agent just did this: reading a secret (Bash). [see it: http://127.0.0.1:7778/?token=<token>#call=e97b…:3]
15:47:50 Your agent is trying this and waits for you: a push to the default branch or of tags, or a publish or deploy (Bash). Are you sure? `tracekit approvals show apr-2e2f…`. Rules: TK-A056, TK-F004, TK-F037, TK-Q001. [see it: http://127.0.0.1:7778/?token=<token>#approval=apr-2e2f…]
15:47:50 Your agent just did this after you allowed it in Claude Code: a push to the default branch or of tags, or a publish or deploy (Bash). [see it: …#call=e97b…:…]
15:47:51 Your agent tried this and Tracekit stopped it: reading or touching a credentials file (Read). Rules: TK-S004, TK-F005, TK-F033. [see it: …#call=e97b…:10]
```

The same wording is tested in `tests/test_notice.py` (one record to one sentence) and `tests/test_tell_user.py` (a
session through the real hook and signer).

One thing in that session is worth knowing. The push was held and then allowed in Claude Code's own prompt, so the signer
did not see a Tracekit approval. The hook tells the signer the prompt allowed it, and the signer records that as the app's
word (`approval.harness`, [format](format-v2.md#3-events)), not as an approval: the sentence says the call ran after you
allowed it in Claude Code, and the viewer says "allowed by you in Claude Code (the app's word)". No gap and no incident
are written for it, and the hold's approval request is closed, so nothing is left to answer. That holds for a same-user signer (the dev signer): there nothing is proof against the agent anyway, and only when no one answered the hold in Tracekit and no incident holds the call; a rejected hold or an incident's keeps its gap and incident.
A signer that is not same-user (system mode, a server) still writes the call's `executed_against_policy` gap and
incident, and the record keeps the claim beside them.

## Where it goes

By default the dev signer tells you in two places, both with the link: **the agent's own window** (Claude Code's chat lines, its own permission prompt, the stop line and the session summary, [below](#claude-codes-own-lines); every other app shows what its hook API lets a hook show, [per app](#what-each-app-shows), and for most of them that is a block's reason alone) and **`tracekit watch`** in any terminal. A terminal or Claude Code opens a link on Cmd-click (Ctrl-click on Linux and Windows terminals). The desktop is there as an opt-in.

| Channel | What you get | Turn it on | Turn it off |
|---|---|---|---|
| Feed | each sentence as a JSON line (`ts`, `text`) in `<data_dir>/notices.jsonl` (0600), which `tracekit watch` prints, with the whole link; on a terminal each link is a hyperlink that opens whole even where it wraps | the dev signer has it on; `feed: true` | `feed: false` (the dev signer's feed stays on) |
| Desktop | text only, no link: a notification on the machine the signer runs on, `osascript` on macOS, `notify-send` on Linux where it is installed; none on Windows. A click on it opens nothing (macOS gives it to Script Editor), so it ends `Open it: tracekit view --dev` (an ask names its own command) and is cut at a word, 200 characters | `TRACEKIT_NOTIFY=1` (also `on`, `true`, `yes`) for the dev signer; `desktop: true` in `signer.yaml` | the dev signer: leave it off, as it is by default; `TRACEKIT_NOTIFY=0` (also `off`, `false`, `no`) in the signer's environment turns it off whatever `signer.yaml` says |
| Slack | the sentences as a Slack message, escaped, through an incoming-webhook URL | `slack: {secret_file: slack.url}` | leave `slack` out |
| Discord | the sentences as a Discord webhook message, without the viewer token, Markdown/mention-escaped (`allowed_mentions` disabled, `flags: 4` suppressing embeds, split at 2,000 characters), through an `https://` webhook URL | `discord: {secret_file: discord.url}` | leave `discord` out |
| Teams | the sentences as an Adaptive Card in a Teams channel or chat, without the viewer token, through a Workflows webhook URL (a flow that starts with "When a Teams webhook request is received"; the Office 365 connector webhooks are retired). Each sentence is a `TextRun`, which Microsoft documents as plain text; Tracekit breaks link and tag syntax anyway (a word joiner, U+2060, after every `]` and `<`), so a tool name like `[Approve](https://…)` reads the same but never becomes a link or a mention ([setup](#teams)). A batch over 20 KB goes out as several messages (Teams refuses one over 28 KB), and a sentence over 2,000 characters is cut in the middle | `teams: {secret_file: teams.url}` | leave `teams` out |
| Email | the selected sentences as plain-text lines in an email, without the viewer token | `email: {server: smtp.example.org, from: tracekit@example.org, to: ops@example.org}` | leave `email` out |

In `signer.yaml`:

```yaml
notices:
  events: [ask, deny, doing, did, gap, incident]   # default: all six
  desktop: true
  feed: true
  view_url: https://view.example.org/   # optional: base URL for Slack, Discord, Teams and email links (no token)
  slack:
    secret_file: slack.url     # relative to signer.yaml; holds the Slack incoming-webhook URL (https)
  discord:
    secret_file: discord.url   # relative to signer.yaml; holds the Discord webhook URL (https), chmod 600 on Unix
    events: [ask]              # default: [ask]; any non-empty subset of the six kinds above
  teams:
    secret_file: teams.url     # relative to signer.yaml; holds the Teams Workflows webhook URL (https), chmod 600 on Unix
    events: [ask]              # default: [ask]; any non-empty subset of the six kinds above
  email:
    server: smtp.example.org
    port: 587                    # default: 587 for starttls, 465 for tls, 25 for none
    from: tracekit@example.org
    to: ops@example.org
    events: [ask]                # default: ask; any of the six kinds above
    security: starttls           # starttls (default), tls, or none (loopback only)
    secret_file: smtp.secret     # optional AUTH; chmod 600; username then password, one per line
```

Paths are relative to `signer.yaml`. SMTP credentials are accepted only from `secret_file`, never inline; on Unix the
file must not be readable by group or other users (`chmod 600 smtp.secret`). A `secret_file` cannot be used with
`security: none`: a loopback relay needs no AUTH, and AUTH is allowed only over TLS. Email uses verified TLS by default;
`security: none` is accepted only for `localhost`, `127.0.0.1` or `::1`. The signer greets the SMTP server in `EHLO`
with the domain of `from` without looking up this machine's name in DNS, so a server that rejects a `HELO`/`EHLO` name
that isn't the sender's host needs `from` on a domain it accepts. Email, Discord and Teams each take their own
non-empty `events` list, defaulting to `[ask]`; the top-level `notices.events` list does not apply to them, so a top-level
`events: [deny]` still sends asks to email, Discord and Teams. After every email batch, the sender waits 30 seconds before taking the next batch,
so up to 100 waiting notices can share it; a newly queued ask ends that wait, and asks come first in each email. SMTP
5xx refusal is permanent; 4xx, connection and TLS failures are retried. The signer warns once when delivery starts
failing and again only after a successful delivery has cleared the failure.

### Teams

1. In Teams, open the channel's **⋯** menu and choose **Workflows**.
2. Pick the template **Send webhook alerts to a channel** (for a chat, **Send webhook alerts to a chat**), choose where
   it posts, and **Save**.
3. Copy the URL the workflow shows into the file `teams.url` names, next to `signer.yaml`, and on Unix
   `chmod 600 teams.url`. The URL is the secret: anyone holding it can post to the channel.

Don't use the templates that take a request only from specific people or from people in your organization. They expect
a signed-in caller, and the signer's posts carry no sign-in, so Workflows refuses every one (401 or 403) and every notice
is dropped, with no line in the signer's log. To check delivery, open the flow's run history in the Workflows app (each
batch of notices is one run), and watch `tracekit_signer_webhook_dropped_total` ([observability](observability.md)): a
refused post is counted there as `failed`. A `202` from Workflows means it took the post, not that the card reached the
channel ([limits](limits.md#signer-and-capture)).

With no `notices` section a signer tells no one. With one, each channel is off unless named (`desktop` and `feed` default to
false). The signer refuses to start on an unknown key or kind, on a `view_url` that isn't an `https://` URL or holds user
credentials, a query, a fragment or non-ASCII/whitespace/control characters, when `discord:` or `teams:` has no value or
empty `events`, when the Slack, Discord or Teams file holds non-ASCII/whitespace/control characters or doesn't hold an
https URL (for Discord, `/api/webhooks/<id>/<token>`; any https host for Teams, since Microsoft moves the Workflows
hosts), when on Unix the Discord, Teams or SMTP secret file is readable by group or other users (`chmod 600`),
`security: none` is off loopback, or a server or address is not one host or one mailbox. The dev signer (`tracekit up`, or the first hook) has no `signer.yaml`: it tells with the feed, all six kinds, and with the desktop only under `TRACEKIT_NOTIFY=1`.

`tracekit watch` follows the feed of the dev signer (`--data-dir DIR` another signer's) and prints each sentence as it comes,
as `HH:MM:SS sentence`, from the end of the file. `tracekit watch --all` prints what was told before, then follows too; stop
either with Ctrl-C. It first says on stderr which file it follows and whether anything has been told yet, so an empty feed isn't silence. Nothing in Tracekit trims the feed file.

Delivery is the [webhook](webhooks.md) sender's: a queue off the signer's writer, so a slow channel never holds up a call;
Slack, Discord and Teams are retried as a webhook is (a large Discord or Teams batch goes out as several messages, of at
most 2,000 characters for Discord and 20 KB for Teams, cutting overlong lines in the middle so the sentence tail and
`[see it: …]` link stay intact, retrying from the failed chunk rather than resending earlier ones, and waiting the
server's `Retry-After` capped at 30 s on HTTP `429`; Teams answers `429` past four requests a second), and email is
retried too except for a permanent SMTP 5xx, counted as `refused`; only undelivered notices are counted in
`tracekit_signer_webhook_dropped_total` ([observability](observability.md)). Delivery is best effort: the signed log is
the evidence, the notice is a pointer to it.

## The links

A link opens from the agent's window and from `tracekit watch`, not from a desktop notification. It is `http://127.0.0.1:<port>/?token=<token>#call=<run id>:<n>` for a call (`<n>` is the call's place in its run, the
`run_seq` of its record; the page opens the call at or just before it), `#run=<run id>` for a run, or
`#approval=<id>` for a held call. No link has an `&`, which Slack and some apps show as `&amp;` and so break the link. Notices before this form used `#run=<run id>&seq=<n>`; the page still opens that, and its `&amp;` form too. It opens `tracekit view --dev` on that call.

The dev signer starts that viewer for you, in the background, when it starts:

- It listens on `127.0.0.1` only, on port 7778 (`TRACEKIT_VIEW_PORT` changes it). A viewer already answering on the port is
  reused; if something else holds the port there is no viewer and no link.
- Every request needs a token. The signer makes it once, in `<data_dir>/view.token` (0600), and writes the address with it to
  `<data_dir>/view.url`. The feed's and the agent's window's links always keep this local URL with its token, so a link opens straight away on a click. Slack, Discord, Teams and email links never carry a token, because shared or remote channels aren't where a token belongs: when `notices.view_url` is set (for example `https://view.example.org/`, pointing at a [central viewer](viewer.md#central-viewer) or a TLS-fronted `tracekit view`), those remote channels link to `<view_url><fragment>` instead of `http://127.0.0.1:<port>/` and the person signs in to that viewer; without `notices.view_url`, they link to `http://127.0.0.1:<port>/<fragment>` (which only opens on your own machine).
- The viewer's own output goes to `<data_dir>/view.log`: read it when no link appears. Starting can take up to 60 s on a slow
  machine; until the address file exists, sentences say ``[see it: run `tracekit view --dev`]``, the command that opens the
  same view.
- It stops with the signer. `TRACEKIT_VIEW_LINKS=0` starts none.
- It is read-only: it shows runs and approvals and answers nothing. Answering a held call is the approvals page with a
  signed-in approver, or `tracekit approvals approve` ([approvals](approvals.md)).

A signer that isn't the dev signer starts no viewer, so without `notices.view_url` its sentences carry the `run tracekit view --dev` pointer, not a link; with `notices.view_url`, Slack, Discord, Teams and email still link directly to that viewer.

## Claude Code's own lines

Besides the signer's notices, Claude Code's hook tells you in Claude Code's window:

- **A held call is asked in Claude Code's own permission prompt**, in dev mode, in the default, plan, accept-edits and auto
  permission modes: `Your agent wants to run <command>: <why>. Allow?` and a note that allowing records it as allowed by you
  in Claude Code, with a link to the hold. It is the harness's answer, which the signer takes as the harness's word: the
  call's result carries it (`app_allowed`), and a same-user signer records the call as allowed by you in Claude Code, never
  as a Tracekit approval. `TRACEKIT_ASK=0` keeps the block with the approval's
  commands instead; so do system mode and the modes that answer for themselves (`bypassPermissions`, `dontAsk`).
- **A stopped call is one line**: `[tracekit] Stopped your agent: <what>. Why: <reason>. [see it: …]`. The model reads the long
  text; you don't.
- **A line for a risky call that ran**: a read of a secret, or a held call after you allowed it. These name the command,
  because Claude Code shows it to you anyway; the signer's notices never do.
- **The session summary at Stop** (this example is from `tests/test_tell_user.py`): `[tracekit] This session: 5 calls · edited 1 file · ran tests once · 1 stopped · 2 risky
  actions (…) · recording complete, no gaps [see it: …]`. It counts what did not go well too: test runs and other calls that failed (`ran tests 2 times, 1 failed`), calls Claude Code's own prompt asked about that were refused or never answered and so did not run, and calls blocked or allowed while the signer was down. It says nothing when nothing happened since the last one.

More in [coding agents](coding-agents.md#held-calls-approve-then-retry).

## What each app shows

The four things you should see where you already work: **(a)** a hold, **(b)** a block, **(c)** a notable call that runs
(a read of a secret, a held call you allowed) and **(d)** the session summary, each with its `[see it: …]` link. The
hook of each app writes them in the field that app's hook API names; `claude_code.SHOWS` is the one table. Every row
but Claude Code's is **from the app's docs, to be confirmed with a screenshot**: none of these apps was run to write it
([#1223](https://github.com/Cygnux-Labs/Tracekit/issues/1223) asks contributors to confirm one app each).

| App | (a) a held call | (b) a block | (c) a call that runs | (d) the summary |
|---|---|---|---|---|
| Claude Code | its own prompt: `ask` | one line to you, the reason to the model | `systemMessage` | `systemMessage` at Stop |
| Codex CLI | a block with the approval's commands | the reason to the model (stderr at exit 2 on macOS and Linux; `permissionDecisionReason`, "Blocked", on Windows); the link in `systemMessage` on Windows only, since at exit 2 Codex reads only stderr (on macOS and Linux the link is in `tracekit watch`) | `systemMessage` | `systemMessage` at SessionEnd, if Codex shows it: its docs list SessionEnd, but document `systemMessage` for Stop, not SessionEnd |
| Gemini CLI | a block, as Codex | the `reason`, and stderr, to the model; the link in `systemMessage` | `systemMessage` ("shown immediately") | `systemMessage` at SessionEnd, best effort: Gemini CLI doesn't wait for SessionEnd |
| Qwen Code | a block, as Codex | the stderr reason, to the model; no link | `systemMessage` | `systemMessage` at SessionEnd |
| Factory Droid | a block | to the model, which is told to pass it on; no link | `systemMessage` ("a hook warning") | `systemMessage` at SessionEnd |
| CodeBuddy Code | a block, as Codex | to the model; no link | `systemMessage` | `systemMessage` at SessionEnd |
| Cursor | a block | `user_message` with the link; `agent_message` to the model without it | nothing | nothing |
| Copilot CLI | a block | `permissionDecisionReason`, with the `tracekit view --dev` pointer | nothing | nothing |
| Cline | a block (it cancels the whole task) | `errorMessage`, with the `tracekit view --dev` pointer | nothing | nothing |
| Antigravity CLI, OpenCode, Kilo Code, goose, Crush, Devin, gptme, OpenHands, jcode, Kiro CLI, Open Interpreter, Hermes Agent | a block | to the model, or not documented; no link | nothing | nothing |

What a hold looks like where it stays a block: `HELD, nothing ran: apr-…`, why, and the commands that answer it
(`tracekit approvals approve apr-…`). Run them in a terminal of yours, or answer in the viewer's approvals page; a `!`
prefix is Claude Code's, Gemini CLI's and Codex's own shell escape and is added only there.

Why an app's hold is still a block: Qwen Code and CodeBuddy Code have a prompt of their own, but the record can't tell a
refusal from a run in these apps yet (a refused call sends no result, and their headless mode and subagents answer an
`ask` without you), so a hold there is a block, and the record never says a call ran that did not;
Copilot CLI and Antigravity CLI send no permission mode, so Tracekit can't tell whether their prompt is yours; Cursor's
`ask` works in its shell hook, which Tracekit doesn't install; Hermes Agent's `approve` waits inside its own plugin.
Only a hold you answered in Claude Code's prompt is recorded as the app's word.

A block's link carries the viewer's token, which opens everything the viewer shows. It goes only in a field the person
sees and the model doesn't (`systemMessage` for Gemini CLI and for Codex on Windows, `user_message` for Cursor); where
an app has no such field (Copilot CLI, Cline), or doesn't read it for a block (Codex on macOS and Linux, which reads only
stderr at exit 2), the person finds the link in `tracekit watch`, and a model-visible reason carries at most the
`tracekit view --dev` pointer.

Where the table says nothing, the app has no field for it: **`tracekit watch`** in any terminal prints each sentence with
its link, and the viewer has the record ([limits](limits.md#signer-and-capture)).
