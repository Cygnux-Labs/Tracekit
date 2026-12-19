# Changelog

All notable changes to Tracekit. Versions follow [PEP 440](https://peps.python.org/pep-0440/).

## 1.8.2 (2026-12-03) — more shell wrappers and Windows and PowerShell spellings read as what they do, git-host tools' branch arguments, links exempt only as sent, and a run set's second registration of a run fails verification

A fix release on 1.8.1. Policy now reads more of what a call does: a command run through a wrapper reads as the command
it runs, a delete of a home folder or a stop of the signer written in a Windows or PowerShell spelling reads as the
delete or the stop, and a git host's MCP tools are read by the branch and release they name. The shipped packs change
(`coding` is `2026.11-v2-115`, `dev` is `2026.11-dev-16`, `strict` is `2026.11-strict-20`), so a run's policy hash
changes and some calls that were allowed are now held. The signer protocol (29) and the bundle format (no new `VERSIONS`
row) are unchanged.

### Changed
- **More wrappers read as the command they run.** `screen` (and the command of `screen -X`, wherever its options sit),
  `dtach` and `abduco`, `cgexec`, `daemonize`, `proot`, `numactl`, `prlimit`, `setpriv`, `toybox`, `xcrun` and `reflex`
  run their arguments as a command, and a command built from another's words keeps each word's unread mark. `xargs -I`
  puts each input word where the replace string is, a container's mount deleted by `find` or a shell script is read,
  and so is `docker compose run` after compose's own options. Python's `-m` word that an expansion builds is held as an
  unread program word is, and `py`, `pythonw` and `pypy` read as `python`.
- **A home or system-folder delete reads through Windows and PowerShell spellings.** A word that starts `~\` or
  `C:\` is read with the `\` as a separator wherever it sits; `$env:HOMEDRIVE`, `$HOME`, `%USERPROFILE%` and
  `${env:USERPROFILE}` read as the home, `rm` and `rmdir` in PowerShell read as `Remove-Item` with its `.` and `..`
  parts resolved, and `$(printf '%s' ~)`, `/bin/echo` and here-string substitutions read as the home where a delete
  names one.
- **Stops of the signer read through Windows and PowerShell** (`TK-D007`): `taskkill /FI`, `tskill`, `pskill`, `wmic`,
  `Where-Object` on a process name, `ForEach-Object` with `Kill` and `Start-Process` of these read as stops of the
  signer on the Bash, PowerShell and Kiro CLI `execute_pwsh` tools, and the same through an MCP process tool
  (`TK-D025`).
- **A git host's MCP tools are read by their branch and release arguments** (`TK-A102`, `TK-A103`). A push's branch is
  read from every argument that names one (`branch`, `ref`, `branch_name`, `target_branch`, `base`, `head`), a missing
  branch is the default branch on a git host's server, every release a git host creates is held, and tool names are
  read in any spelling (`kebab-case`, camelCase) by the rules that mean them.
- **More short-list actions are read in more spellings:** a flush named in a `redis-cli EVAL` or a `cqlsh -e`
  (`TK-A039`), Amazon SES's bulk sends from the shell (`TK-M006`), and the secret-environment rule (`TK-D015`) now
  reads `printenv` only where it goes into a body or an upload from stdin.
- **A link is exempt only as it was sent.** A link the page gave is exempt from the untrusted-link rules only when the
  call carries it exactly as it appeared; one that differs in characters the request keeps (zero-width, fullwidth) is
  decided as a new link.
- **A credential given on the command line inside a wrapper that is now read** (`pwsh -c`, `screen`, `dtach` and the
  others above) is hidden from the record as it already is inside `sudo` and `env`, and a held call whose text would be
  hidden is denied (`TK-HIDDEN-CODE`) rather than asked.
- **Cost bounds.** Reading a Windows path, a home or drive variable, a `screen` chain, a container's mount words and a
  `Where-Object -match` pattern takes time linear in the line, so a long line stays inside the engine's time budget.

### Fixed
- **A run set whose bundle registers a run twice fails verification** (`run-set`, and `run chain` for a run whose first
  record is not its one `run.registered`), in the Python, TypeScript and Go verifiers. A run set that starts after
  registry size 0 says it can't check the registrations before its range.
- A signer run's gap in a run set is counted by kind as `late_activity`, and the Go verifier accepts it.

## 1.8.1 (2026-11-28) — package runners read as the command they run, MCP deletes chosen by an argument, more hosting-CLI deletes, Codex Code Mode in `tracekit audit`, and a FLEET view

A fix release on 1.8.0, with one new view. Policy now reads more of what a call does: a command run through a package runner or manager is
decided as the command itself, and an MCP tool's delete can be chosen by an argument. The shipped packs change (`coding`
is `2026.11-v2-114`, `dev` is `2026.11-dev-15`, `server` is `2026.11-server-22`, `strict` is `2026.11-strict-19`,
`server-cloud` is `2026.11-server-cloud-19`), so a run's policy hash changes and some calls that were allowed are now
held. The signer protocol (29) and the bundle format (no new `VERSIONS` row) are unchanged.

### Added
- **FLEET (experimental), a tab in `tracekit view`** that adds up what your agents did over the last 24 hours, 7 days
  or 30 days, from the runs that verified: calls by day, issues by rule, agents, tokens and cost (cost needs
  `tracekit view --prices FILE`; without it the page shows tokens only), tool latency, and how often the AI approver
  and people agreed. Runs that didn't verify, aren't covered by a checkpoint yet, or aren't agent activity are listed
  under **Not counted** and never counted ([viewer](docs/viewer.md#fleet), #1186).

### Changed
- **A delete chosen by an MCP tool's `method`, `action` or `operation` argument is held where a delete in the tool's
  name is** (`TK-C012`, on the dev, server and strict packs; `coding` flags the call as it did). The value is read in
  any case (`delete`, `delete_project_item`, `bulkDelete`, `DELETE_ITEM`), and only up to 64 characters of it, so a
  word further in isn't read and a long argument keeps the fallback regex engine inside its time budget.
- **A command run through a package runner or manager is decided as the command itself, for every rule.** This covers
  `npx`, `bunx`, `pnpx`, `npm exec`, `pnpm dlx` and `pnpm exec`, `yarn dlx` and `yarn exec`, `bun x` and `bun exec`,
  `uvx` and `pipx run`. The spec is read as the bin it runs (a version, a scope, uv's forms, an npm alias spec), a bare
  `pnpm <cmd>`, `yarn <cmd>` or `bun <cmd>` as the command, `bun run` and `bun exec 'text'` as the commands in
  them, a `.sh` file bun runs as a shell script, and a manager run by a manager as the inner one.
  Tracekit's own CLI is read the same way, so the rule that stops an agent answering its own approvals holds through
  them too.
- **`TK-A042` holds more hosting-CLI deletes and Cloudflare API deletes.** It reads a hosting CLI run through `npx`
  with a version, `yarn` or `pnpm`; `vc`; `wrangler`'s data stores (`kv namespace delete` among them); and more of
  Cloudflare's API paths.
- **`tracekit audit` reads Codex Code Mode's nested calls** from a rollout's `item_completed` events, decides each, and
  says how many it couldn't read (an `Extension` item, a kind a later Codex adds, a shape that differs). The shapes
  come from Codex's source at 0.171.0; [limits](docs/limits.md) says what that means.
- The signer image installs every Debian package update when it is built, with a version floor for the two packages
  whose fixes were missing, so a mirror without a fix fails the build instead of shipping the image.
- The Claude Code plugin's marketplace listing in this repository describes the plugin as its published copy does
  (Claude Code, Codex, Cursor and Copilot CLI); a test keeps the two the same.
- `tracekit doctor` warns when a replaced approver still keeps `break_glass` or `agents` rights
  (`D-BREAK-GLASS-STALE`); `tracekit init` records the replaced approvers in `client.json`.
- **`TK-A021` holds `aws configure export-credentials`** (it prints the resolved access key, secret and session token
  in every format), with global options before `configure` read; `gcloud auth print-access-token --help` (and
  `print-identity-token`, and `-h`) prints help and is let through (#1140, carries #1108, by @dcmotocorp).
- Open Interpreter's model text and reasoning are recorded from its rollout, read as Codex's are. They are recorded
  as said only and are not linked to calls, because in Code Mode its hooks decide each call under an id no message
  names (#1182, by @costajohnt).
- Haystack 3.5 is the tested floor: `haystack-ai>=3.5,<4` is the install line, and a 3.4 install gets the untested
  notice (#1180, by @costajohnt).
- Browser Use 1.0.9: `rotate_proxy` is read as the harness's own name.
- The plugin's setup skill matches the published skills repository's copy, with its note on Open Interpreter hook
  trust and on the Python package (tracekit-skills#4, by @khushi-git-7).

### Fixed
- A Claude Code session that goes on after `SessionEnd` without a `SessionStart` keeps its transcript capture: the
  first hook after it used to start the tailer at the transcript's end, so the prompt and tool use written in between
  were never recorded and the call showed as fabricated in reconciliation. `SessionEnd` now saves the read offsets in
  the ENDED marker, and a continuation with the same transcript path reuses them (#1175, by @ningsiyuan1024).
- `tracekit doctor`'s CodeBuddy explanation, and its limits row, say why `allowManagedHooksOnly` can't be seen from a
  file: CodeBuddy takes it only from a managed object no shipped bundle builds from a path, so there is nothing for
  doctor to read (measured in 2.187.0's bundles, #1172, by @pm25coder).
- `tracekit down` waits for a signer that is still starting as long as `ensure()` does, and a start that names a pid no
  signal may go to gets the timeout.
- The AI approver's circuit breaker pins a hosted model by its name and the `system_fingerprint` the provider returns;
  [limits](docs/limits.md) now says what that doesn't see (#1177).
- Tests and CI: the shapes `privacy.py` handles that code scanning flags read in linear time and are tested so; tests
  that timed work against a fixed budget are sized to the machine; corpus cases cover the rule that denies an agent
  answering its own approvals (`TK-D012`, #1170, by @Seyamalam); E17 and E21 are re-recorded (by @Seyamalam).

### Contributors
@ningsiyuan1024, @Seyamalam, @khushi-git-7, @costajohnt, @pm25coder and @dcmotocorp. Thank you.

## 1.8.0 (2026-11-27) — an AI approver for routine holds, run conditions, argument-aware rules for ten CLIs, the plugin for Codex, Copilot CLI and Cursor, a network-panel timeline, and a faster hook

A feature release. A new, optional AI approver can answer some of your coding agent's routine holds in seconds, but only
for kinds of call a person already approved; it is off until you turn it on, and in system mode only. Policy rules can
now depend on what a run has already done (a send that is routine in a clean run waits for a person in a run that read
a secret), and ten CLIs are read by their own grammar, so `unless` exemptions follow the CLI's real arguments. The
Claude Code plugin also installs in Codex, GitHub Copilot CLI and Cursor, and the run page's TIMELINE is a table in the
style of a browser's network panel. The shipped packs change (`coding` is `2026.11-v2-112`, `dev` is `2026.11-dev-14`,
`server` is `2026.11-server-21`, `strict` is `2026.11-strict-18`), so a run's policy hash changes and some calls that
were allowed are now held. The signer protocol goes from 26 to 29, so upgrade the signer first; the bundle
format gets a 1.8.0 row, and a bundle that carries its records says `verifier_min_version` 1.8.0.

### Breaking
- A `signer.yaml` that grants one identity both `register_run` and `approval_decide_on_behalf` no longer starts: one
  identity can't both run agents and decide approvals on someone's behalf. The error says what to change: remove
  `register_run` from that entry, or give `approval_decide_on_behalf` to an identity of its own (the bridge's). The
  signer also checks an identity's combined grants at decision time, because an OIDC identity's grants add up from its
  `oidc:`, `person:` and `group:` entries. A deployment whose bridge or viewer identity also runs agents needs the
  split before upgrading ([api](docs/api.md)) (#1156).

### Added
- **The AI approver** (system mode; off until `tracekit reviewer on`). You list the rules it may answer (an install from
  a package index you chose, a line the policy can't read, an unmapped tool given a command line). For a call held by
  one of them it looks for a call like it that a person approved in the last 30 days, and approves only when two model
  answers both say yes. It never answers in a session that read a secret, a call like one a person rejected, or a call
  another rule also holds. `tracekit approvals show` and `list` say what it did or why it won't answer, and a person can
  take an approval back with `tracekit approvals revoke apr-… --reason …` before the call runs.
- **It learns from you, and you decide what it learns.** When a person goes against it, the signer drafts a lesson in
  plain words with the records it comes from (`tracekit reviewer lessons`); only a lesson a person accepts counts. An
  accepted lesson that says people said no to a kind of call binds: the signer holds every call like it for a person,
  in any project, and asks no model. A lesson that says people approved is advice and never widens a bound. A person
  can retire a lesson with a verified disproving record (`--because RUN:SEQ`, #931, by @kushaldave002).
- **Run conditions.** A rule with `when: {run_has: [label, ...]}` applies only once the run carries every label it
  names (`secrets_access`, `untrusted_content`, `egress`, `harness_config`, `side_effect`, `background_spawn` and
  others). `dev` reads a secret or untrusted content, then a send or a background send, and records it (`TK-Q001`,
  `TK-Q002`, in shadow in 1.8: each such call is recorded and nothing is blocked). A decision records the labels that
  made a condition apply, and both verifiers replay a run's labels from its records. A person ends a label with
  `run_label_clear`.
- **CLI grammars.** git, gh, aws, gcloud, kubectl, docker, npm, pip, terraform and curl are read by their own grammar,
  generated from each CLI's definition at a pinned release, so a flag inside a quoted word or another flag's value no
  longer reads as the flag itself. A table that is missing reads its commands as text.
- **The plugin installs in Codex, GitHub Copilot CLI and Cursor** as well as Claude Code (experimental), with a manifest
  and hook file for each, and on native Windows without Git Bash the hooks run in PowerShell (#1119, by @mwc0).
- **The run TIMELINE as a network-panel table** (`tracekit view`): chips with counts, an overview strip you can drag to
  zoom, one row per call with a bar on a shared axis (a held call's wait hatched), and a drawer per call with its
  request, response, timing, decision and evidence (#1153).
- **INFLUENCE grades each link into a risky call** by how it is known: exact from the signer's records, claimed by the
  log, measured by a replay, seen in the model's context, or a hint (`docs/why.md`).
- `approval.consumed` records the decision an approval was used for (#793, by @Ashitaka-Laputa-IV); the signer signs a
  sub-agent's calls with its `agent_id` (#1105, by @seung-waedet).
- `tracekit signer serve --log-level` (#1069, by @NguyenDinhKhoi213); an uninstall for v1 system mode (#1060, by
  @pm25coder); TypeScript `RunHandle.transfer`, as Python has (#1058, by @NarenDawar); Inspect AI runs one run per
  sample with `per_sample=True` (#1070, by @aryankalantri).
- `tracekit doctor` reads Claude Code's `managed-settings.d` drop-ins (#1098, by @pm25coder), CodeBuddy's own hook
  switches (#1145, by @pm25coder), and Codex's sandbox and approval settings (#1114, by @AnvitDevadiga); in system
  mode it checks that the signer answers and that an AI approver has `approvals.agents`; a Postgres signer role without
  the content vault grants fails (#923, by @costajohnt).
- Qwen Code records what its model said, from its chat file (#1079, by @AnvitDevadiga); Browser Use 1.x calls named in
  a cell or delivery are read (#889, by @Koloyaaa); Strands Agents is tested on 1.66 (#1121, by @costajohnt); the
  LangChain integration classifies Deep Agents' filesystem tools (#1148, by @Riyanshverma).

### Faster
Measured, not estimated.
- The Claude Code hook imports the policy parser, asyncio and TLS only where a call uses them. On an Apple-silicon Mac
  with Python 3.11.15, importing the hook module went from 84 ms to 49 ms (median of 15 runs), and a Read call's hook
  events from 86 ms and 99 ms to 52 ms and 67 ms (PreToolUse and PostToolUse; 15 runs, scratch signer). A Bash call's
  hook is unchanged at about 85 ms and 100 ms (#1162).
- The policy packs load about 2.3x faster where PyYAML isn't installed (the signer container): a line with no `#`
  skips the comment scan (#1155, by @dexhunter).
- The TIPS page parses only what a transcript gained since its last read. On synthetic transcripts (a 1 GB folder,
  Intel i7, Python 3.11, CPU seconds), a refresh after 10 files gained 76 KB took 1.33 s where it took 14.2 s; the first
  read costs more (17.2 s against 14.2 s) because it keeps the parsed records (#1120, by @seung-waedet).

### Policy
Rules by id. The packs are `coding` `2026.11-v2-112`, `dev` `2026.11-dev-14`, `server` `2026.11-server-21` and `strict`
`2026.11-strict-18` (`server-core` `2026.11-server-core-4`).
- `TK-A093` (new): CLI credential reads (`gh auth token`, `pass`, `security find-*-password`, `kubectl config view
  --raw` and the rest) through an MCP command-runner tool are held (#1160, by @embrace897).
- `TK-A097` and `TK-A094` (new): writing curl's config file is held. `TK-A095` (new) reads curl's money-moving
  requests by curl's grammar; `TK-A043` lets a curl GET to a payment API run only when `-q` comes first.
- `TK-A088` to `TK-A092` (new): PowerShell writes of harness settings are held, and its credential reads are denied
  (#1029, by @costajohnt). `TK-A096` (new): what may take the place of the Python the plugin's hook runs.
- `TK-A052` and `TK-A053` widened: kubectl run as `microk8s` or `minikube` runs it, an output option before `get`, and
  Vault's logins and token reads (#1167, by @pm25coder); `TK-A052` holds `kubectl get --raw` of a secrets path
  (by @aryankalantri).
- `TK-F029` (new, dev, server and strict): publishing an artifact sends its files off the machine; OpenCode's artifact
  tools are decided by what they send (#1154, by @pm25coder).
- `TK-F030`, `TK-F048` and `TK-F049` (new): a release, image push, tag made through the API or subtree push; writing a
  Git or cargo config file or a virtualenv's activate script; a Git config section written into an includable file.
- `TK-S007` (new, `server-core`): reading or touching a credentials file.
- `TK-A021`: `pass ls NAME` and `pass list NAME` are held as `pass show NAME` is (password-store runs them as show); a
  bare `pass ls` still lists names.
- `TK-A021`: `gh auth git-credential get` (#1021), `aws configure get` of a secret field (#1078), `glab config get
  token` and `glab auth status -t` (#1116), `kubectl` and `oc config view --raw` (#1138) and `gcloud auth
  print-access-token` and `print-identity-token` (#1141), all by @Seyamalam.
- `TK-A042`: `netlify sites:delete` and `DELETE /api/v1/sites/<id>` (#1144) and `wrangler delete` and `wrangler pages
  project delete` (#1146), by @Seyamalam.
- `TK-A056`: `jj git push -r` and `sl push --to=refs/heads/main` (#1084, by @samueladebisi-dev), `hatch` and `flit`
  publish (by @aryankalantri), `lerna`, `changeset` and `bun pm publish` (#1137, by @pm25coder); `hatch env run` is
  read as the runner it is (#1035, by @pm25coder).
- `TK-A085`: a `` !`cmd` `` line written into the instruction files OpenHands runs as skills (#1088, by @munjikesh).
- `TK-A078`: a heredoc body written to a startup file; `TK-D012` computes a `${VAR#…}` or `${VAR%…}` removal of a literal value; Python,
  bun and deno file writes and `xargs` fed by a group or subshell are read; curl's options through 8.22.0 (all by
  @aryankalantri).
- `TK-A062` reads SQL behind `EXPLAIN ANALYZE` or a leading `(`, and under `sql_query` or `stmt` (#1015, by
  @X6M-Work); `TK-A039` and `TK-A040` read psql's and mysql's long options by a unique prefix, a `#` comment line
  before the keyword and a flush printed through `printf '%s'` (#1026, #1027, #1028, by @Jainil-devaliya28).
- `TK-A054` holds `claude plugin marketplace remove` and normalized pip package names (#1009), `TK-A079` and
  `TK-A080` block-device wiping tools and disk partition paths (#1010), `TK-A070` the `@kilocode/cli` harness through
  `npx`, `bunx` and `pnpm dlx` (#1013), `TK-A072` `DOCKER_HOST` after env options and `timeout` (#1014), all by
  @60507. `TK-A070` also holds jcode, kiro-cli and interpreter (#1115, by @Hoaiduc195) and jcode's whole hook family
  (#1117, by @pm25coder).
- `TK-A058` and `TK-A059` hold more weights formats and deletes (#1022), `TK-A075` macOS's account tools and
  `TK-A077` more capabilities (#1030), and Kilo and OpenCode decide `browser_open`, `repo_clone`, `kilo_memory_save`
  and http(s) images by what they do (#1036), all by @costajohnt.
- `TK-F004` holds an npm, pnpm, yarn or bun install after options (strict, #1056, by @seung-waedet).
- A demo of a psql schema drop that waits for a person (#1042, by @Gennifer-Dominic). Corpus cases from contributors
  (#932 by @kausthubhk; #1149, #1151, #1158, #1159, #1165 and #1169 by @Seyamalam);
  `TK-X113` covers twelve more source file extensions and `TK-X120` compares deletes by path (#1132, #1133, by
  @kunaltaydetayde7552-ship-it).

### Security
- Policy hardening.
- Approver-copy hardening.

### Changed
- `tracekit audit --share` folds day lines into weeks over 28 days (#1143, by @kunaltaydetayde7552-ship-it).
- TIPS checks the store against the signer's checkpoint before placing runs (#1112, by @nabeelbaghoor).
- The SDKs say a write "may not have been recorded" when the signer's reply was lost, through one helper (#1104, by
  @Afrid-21).
- `tracekit feedback` reads the selected signer store, as `report` does (#1142, by @Riyanshverma).
- CI shards the Linux test jobs and runs macOS and Windows nightly (#1055, #1086).
- The docs were checked against the code page by page, and about 40 statements that had drifted were corrected;
  tests now keep the agent lists, the fields kept in clear, the rule wording (flagged, held, denied) and the
  field-report agent names in step with the code (#1161).

### Fixed
- Re-running `tracekit init` in system mode keeps the `signer.yaml` keys init doesn't write, and no longer needs
  third-party imports on a bare system Python (#1074, #1156). With the plugin enabled and Tracekit only in a venv,
  `tracekit init` exits 1 and `tracekit doctor` fails `D-HOOKS-PYTHON` where the plugin's hook would have blocked every
  call. An OpenAI Agents run under `tracekit.instrument()` can resume a held call in the process that paused, and the
  docs have a `signer.yaml` recipe for your own policy on a laptop (#1156).
- An unreachable signer's fail mode is read from the pack's tools map, so the hook keeps its deadline (#1157).
- The Claude Code plugin's hooks other than the pre-tool one exit 1 when they can't read the hook script: under
  Linux's `/bin/sh` (dash) they exited 2, which kept Claude from stopping and dropped each prompt.
- The DESK timeline's time axis carries a second when a tick's milliseconds round up: it read 18:10:15.900,
  18:10:15.000, 18:10:16.100.
- The v1 Claude Code hook keeps a payload's `agent_id` only when it is valid (#1130, by @MikeFTV).
- jcode's hooks are taken out of a `config.toml` jcode re-saved (#1093, by @lyn1dev).
- The reviewer remembers answered approval ids across a restart (#1046, by @tharunsridhar).
- The Go verifier refuses a mismatched key-derived log origin (#1094, by @kausthubhk).
- The signer client closes the connections of ended threads (#1087); the transcript reader no longer collects garbage
  while parsing a line nested to the recursion limit (#1150); an open run whose only call is held shows its own why
  import in the viewer (#1164).
- Tests: speed checks measure without loaded-runner flakes (#1134, by @kunaltaydetayde7552-ship-it).
- `tracekit init --dev --v2` refuses a runtime folder that isn't private, before it writes any hook, and says how to
  fix it (each hook would otherwise block every call); from a venv install it notes that only the plugin's hook
  needs a uv tool or pipx install, after the line naming the hooks it wrote. The viewer shows a blocked call as one
  alert, not once from its signed record and again from its why import.

### Contributors
@pm25coder, @Seyamalam, @aryankalantri, @costajohnt, @60507, @seung-waedet, @kunaltaydetayde7552-ship-it,
@Jainil-devaliya28, @AnvitDevadiga, @Riyanshverma, @kausthubhk, @NarenDawar, @kushaldave002, @samueladebisi-dev,
@X6M-Work, @Koloyaaa, @Ashitaka-Laputa-IV, @NguyenDinhKhoi213, @munjikesh, @lyn1dev, @Afrid-21, @nabeelbaghoor,
@Hoaiduc195, @mwc0, @MikeFTV, @embrace897, @tharunsridhar, @Gennifer-Dominic and @dexhunter. Thank you.

## 1.7.3 (2026-11-23) — policy and approver-copy hardening, the LangSmith Tool Gateway, and fixes from contributors

A security and maintenance release: everything merged since 1.7.2, plus policy and approver-copy hardening. The shipped
packs change (`coding` is `2026.11-v2-100`, `strict` is `2026.11-strict-15`), so a run's policy hash changes and some
calls that were allowed are now held. Upgrade the signer first, as for 1.7.2.

### Security
- Policy and approver-copy hardening. Some shell calls that ran before are now held (`TK-SHELL-PARSE`, `TK-A057`);
  `tracekit approvals show` says why for each. A person starts `tracekit mcp-gateway` from their own terminal. A held
  call's copy, which its approver reads, hides each secret value whole.

### Added
- LangSmith Tool Gateway: Tracekit decides and signs each call in front of it (#1038).
- An approver for Inspect AI (experimental) (#1041).
- TypeScript executor helpers: `claudeAgentSdkTool` for the Claude Agent SDK (#1011, by @costajohnt).
- `tracekit otel` imports Docker MCP Gateway `mcp.tool.call` spans as tool calls (#1004, by @Vijay-10-7).
- The policy backtest prints each limit's busiest window (#1008, by @NarenDawar).
- TIPS reads Codex CLI's session files for token counts, with OpenAI list prices (#921).
- `tracekit audit` reads OpenCode's saved sessions (#926, by @samueladebisi-dev).
- The signer's HTTPS RPC has an API reference (#939).

### Changed
- New policy holds from contributors: `gh`'s printed credential reads (#900, by @Seyamalam), `git credential fill` and
  helper `get` (#937, by @Seyamalam), secret manager CLI value reads (#910, by @Siri-Durugapu), keepassxc-cli credential
  reads and export (#917, by @TheVicky1), Vivaldi, Arc and Opera saved logins and cookies (#909, by @NarenDawar),
  GitLab protected-branch, tag, push-rule and CI/CD variable removals (#912, by @NarenDawar), a platform CLI's
  production deploy (#908, by @hayatexe), deletes of Windows system folders through WSL and Cygwin mounts (#919, by
  @kings-avathar54), and `ssh-keygen -f` read as the file a writing mode writes (#1040, by @pm25coder).
- The server pack counts an email send as egress for `TK-Q001` (#1019, by @daichunghy).
- `TK-A055` exempts `django-admin flush --help` (#918, by @Jainil-devaliya28).
- Integrations widened to the current releases of ADK, Haystack, Pydantic AI, Agent Framework and LangChain (#1044);
  Strands is tested on 1.65 (#943).
- google-re2 is optional where it has no wheel (#913, by @Sejal-Kadgi).
- The central chart's `agentEgress.dns` reaches NodeLocal DNSCache or another resolver (#1017, by @emreocell).

### Fixed
- OpenCode 2.x: the person's prompts and a deleted session's end are recorded (#1037, by @costajohnt).
- Qwen Code and Gemini CLI: `QWEN_HOME` is honoured, `disableAllHooks` warned about, folder trust read (#1016, by
  @costajohnt).
- Copilot's project install keeps the hook file out of git and says when Claude Code's hook runs too (#1043, by
  @Kidkender).
- OpenAI Agents and the Claude Agent SDK pick the fail mode by the tool's class (#1032, by @NarenDawar); the OpenAI
  Agents adapter shows why it holds a call (#963, by @Seemanshi2104); an ApplyPatchTool ask waits for a person (#1031,
  by @pm25coder).
- The signer re-reads its vault state rather than keeping it for the process (#1025, by @pm25coder).
- Claude Code Code Mode completes calls from code that got no PostToolUse (#907, by @khushi-git-7).
- Codex in-session approval commands are supported (#905, by @Sejal-Kadgi).
- OpenCode's and Kilo Code's batch tool is blocked in the audit as the plugin blocks it (#930, by @kushaldave002).
- jcode's MCP tool names are decided as jcode's `dispatch_name` makes them (#1003, by @rajuriprathik-a11y).
- The SDKs say a write may not have been recorded when its outcome is unknown (#857, by @costajohnt).
- The LangGraph gate warns when the signer lacks `call_state` or `call_claim` (#968, by @rise11hx-cmyk).
- OpenShell bounds one sandbox's response streams to a quarter of `MAX_STREAMS` (#1007, by @rise11hx-cmyk).
- An `explains` host glob over a public suffix is refused (#966, by @phanindra798).
- `tracekit doctor` warns when Open Interpreter's `hooks.json` holds Tracekit's Claude Code hook (#962, by @mccalpink).
- The v1 hook prunes client state no hook wrote for 30 days (#944, by @Kidkender).
- A new log's checkpoint origin is named after its key, and kept (#925).
- Tests: ANSI-C `\x{…}` parsing checked against bash 5.2 and 5.3 (#1005, by @kunaltaydetayde7552-ship-it); a loop
  decides no more loosely than any value it holds (#794, by @pm25coder); Python 3.13's gc threshold on 3.9 and 3.12
  (#1053, by @khushi-git-7).

### Contributors
@costajohnt, @NarenDawar, @pm25coder, @hayatexe, @Seyamalam, @Siri-Durugapu, @TheVicky1, @Sejal-Kadgi, @Kidkender,
@khushi-git-7, @rise11hx-cmyk, @daichunghy, @emreocell, @kunaltaydetayde7552-ship-it, @Vijay-10-7, @phanindra798,
@rajuriprathik-a11y, @mccalpink, @Seemanshi2104, @kushaldave002, @samueladebisi-dev, @kings-avathar54 and
@Jainil-devaliya28. Thank you.

## 1.7.2 (2026-11-18) — 1.7.1, published, with three contributions

1.7.1 was tagged but never published: the release's check of the built wheel ran two version tests that read
`README.md` and the Hermes plugin's `plugin.yaml`, which that job didn't copy. 1.7.2 is 1.7.1's code with the job
copying them, plus three pull requests merged since. Everything in 1.7.1's notes below ships here; upgrade the signer
first, as for 1.7.1.

### Added
- Autotrace records model calls made through AWS Bedrock Runtime with boto3: `Converse` and `ConverseStream` with tool
  use and token counts, `InvokeModel` and `InvokeModelWithResponseStream` as the call and its model; other AWS calls
  pass through untouched (#916, by @TheVicky1).

### Fixed
- The viewer says when a call the policy denied, or a hold nobody approved (rejected, expired or not answered), ran
  anyway: "BLOCKED · RAN ANYWAY", "REJECTED · RAN ANYWAY", "NOT ANSWERED · RAN ANYWAY" and so on, on the tape and
  PERMISSIONS, and the run review counts it so (#691, by @Saisinare).
- Claude Code's v1 hook reads the transcript mark under the run's lock, just before it sends, so the daemon gets
  parallel hooks' marks in the order they were read and no longer reports a false `trace.tamper/truncated` (#758, by
  @fcy222fcy).
- The release's wheel check copies the files its version tests read.

### Contributors
@TheVicky1, @Saisinare and @fcy222fcy. Thank you.

## 1.7.1 (2026-11-17) — a laptop default that holds what costs, eight more coding agents, provenance that survives restarts and later runs, and lessons from signed runs

1.7.0 was tagged but never published: its release job timed out. 1.7.1 is the same code with a longer release timeout.

A feature and security release. The laptop default (`dev.yaml`, which the dev signer uses) now holds the costly short
list: secrets and credentials, deletes outside the project or on remotes, access changes, guardrail changes, and
pushes to main, publishes and deploys, so expect more holds than 1.6. The shell reader, the SQL reader and the
coding-agent hooks read more of what a call really does, and several ways around the rules are closed (Security,
below). The signer's provenance index now survives restarts and storage recoveries, and a later run of an agent
session starts it `partial`, so the `from: untrusted` rules hold more there. Cline, GitHub Copilot CLI, CodeBuddy Code,
gptme, OpenHands, Kiro CLI, jcode and Open Interpreter get hooks; `tracekit audit` reads Cursor, Gemini CLI, Cline and
Codex sessions and any calls file; TIPS gets LESSONS (Claude Code, experimental). The signer protocol goes from 22 to
26, so **upgrade the signer first**: a 1.7 client or hook refuses a 1.6 signer (a 1.7 signer still serves clients
from protocol 15). The bundle format is unchanged: 1.6 verifiers verify 1.7 bundles. After upgrading, re-run
`tracekit init` for OpenCode and Kilo Code (their plugin file changed) and restart a running signer.


### Added
- **The laptop default holds the costly short list** (#605). `dev.yaml` holds spending money; messages, emails or
  posts that leave the machine; deleting data outside the project or on remotes (`kubectl delete`, `helm uninstall`,
  cloud deletes); deploys, publishes and pushes to the default branch or of tags (`TK-A056`); reading secrets or
  credentials; running downloaded code; and changes to the guardrails, the agent's own `tracekit init` among them
  (`TK-A057`). An unmapped tool given a command or a SQL statement is held (`TK-A062`), and so is a subagent that runs
  where Tracekit doesn't decide its calls (`TK-F019`). Flag-only rules record the rest (`TK-F018`, `TK-F020` to
  `TK-F023`).
- **Coding-agent hooks** for Cline, CLI and VS Code extension (experimental, #732, by @khushi-git-7; its tools before
  4.0 too), GitHub Copilot CLI (#782, carrying #710 by @hossainzarif23), CodeBuddy Code (experimental, #761), gptme
  (#778, by @souravC01), OpenHands CLI and SDK (experimental, #662, by @aj-codespy), Kiro CLI (experimental, #825, by
  @khushi-git-7), jcode (experimental, #848, by @Purv-Kabaria) and Open Interpreter 0.0.x (#853, by @khushi-git-7):
  `tracekit init --dev [--v2] --agent NAME`, with uninstall and doctor. Each maps its harness's tools onto the rules'
  vocabulary (CodeBuddy's `LibraryUpload` of a secrets file is denied, `TK-D022`), and text a tool types into a
  running terminal (Codex's and Open Interpreter's `write_stdin`, Copilot's `write_bash`, Devin's
  `write_to_process`, agy's `send_input`) is decided on its own and as the line it completes.
  Crush records the model's text from `TurnEnd` (#873, by @Mr45401).
- **`tracekit audit` reads more agents**: a calls file (`--calls FILE`, mapped with `--agent NAME` as the live hook maps
  it; #730, by @samueladebisi-dev), Codex's session rollouts (#693, by @kausthubhk), Cursor's agent transcripts (#755,
  by @Purv-Kabaria), Gemini CLI's chat files (#764, by @samueladebisi-dev), Cline's tasks (#784, by @khushi-git-7) and
  Qwen Code's sessions (#891, by @khushi-git-7). `--share` gives the calls by decision for each day of the window (#774,
  carrying #751 by @HarshRajSinghania) and the cause of each `TK-SHELL-PARSE` hold (#814, carrying #785 by @tylrcc); a
  call a hook can't read has its own error (#779, by @khushi-git-7); help and docs name the agents it reads (#819, by
  @hayatexe).
- **LESSONS in TIPS** (experimental, Claude Code only, #866): `tracekit tips` and the viewer's TIPS page find what the
  agents kept relearning in signed runs, a person approves each lesson, and the Claude Code hook gives the approved
  ones to the next session at its first prompt, after signing which ones it gave. Each Claude Code turn's token usage
  is signed as the tailer reads it, and tips prefers the signed counts (#871).
- **A customer downloads its own run** (#833): the signer's `export_run` (protocol 23) returns one run of the caller's
  tenant as the `.tkb` the operator's `tracekit export --v2` writes. The signer's HTTP API gives real HTTP statuses
  and a `Request-Id` on request, reads `TRACEKIT_API_KEY`, and the SDKs retry event calls without recording a call
  twice (#837).
- **LangChain: several asks in one message, each answered once** (#851): a `tracekit_tool_node`, or a `ToolNode`
  that `tracekit.instrument()` wired, pairs each resume with its own call; a node resumed in another process asks the
  signer what each call did (`call_state`, `call_claim`: protocol 24).
- Policy: `TK-A061` holds a CI workflow write that sends a secret to a URL (#781, carrying #663 by @kausthubhk; option
  arguments and `bash -c` starts, #839, by @Parveshkumar2211); `TK-A071` to `TK-A074` hold raw Docker or Podman socket
  calls, a program pointed at the socket, and cgroup `release_agent` writes (#780, carrying #731 by @munjikesh; macOS
  socket names, #823, by @Parveshkumar2211; `nohup`, `nice` and `CONTAINER_HOST`, #828, by @munjikesh); `TK-D014`
  denies deleting or locking a system folder (#783, carrying #762 by @Vedant-200); `TK-A075` to `TK-A078` hold new
  logins, setuid bits, login and sudo files, and network shells in startup files (#788, carrying #752 by @jay23606;
  `install` setuid modes and `setcap`, #834, by @60507); `TK-A079` and `TK-A080` hold wiping a disk or a filesystem
  (#850, carrying #789 by @tylrcc); `TK-A067` and `TK-A068` hold a `.pth` in site-packages as the startup code it is
  (#787, by @nx9161); `TK-D015` denies sending the whole environment off the machine (#690, by @cpruijsen, and the
  release review); `TK-A082` to `TK-A085` hold startup items and Git hooks written by any of the shell's writers, a
  `gh` alias or extension, and an agent skill that runs a command; `TK-A086` holds a destructive SQL statement in an
  MCP database tool as every SQL dialect reads it; gptme's IPython, tmux keys and MCP loads are held (`TK-A063` to
  `TK-A065`). `oversize: deny` is accepted (#736, by @Shivansh22Saroha), and `TK-HOOK-BLOCKED` is a reserved id (#744).
- MCP client: `list_tools`, `list_resources` and `list_prompts` are observed (#685, by @duchangyi666), and what
  `read_resource` returns is recorded as untrusted input (#776, carrying #689 by @Mr45401); input-required rounds
  (MCP 2.3) are decided and completed once (#718, by @kings-avathar54). The MCP gateway follows every page of an
  upstream's lists (#661, by @VaishakRR) and names the real cause when an upstream can't be opened (#786, by
  @tylrcc).
- Browser Use 1.0: every function tool is decided at `BrowserLoop.wrap_tool_execute` (#805, by @Koloyaaa), and CI runs
  its contract on every push (#854).
- `tracekit analyze --v2` checks a Tracekit Box run's patch against the operator's task (#775, carrying #713 by
  @shaw778; units and a missing workspace, #822, by @keshtib07-ghost).
- Doctor checks the transcript tailer a `tailer_lost` gap points at (#801, by @hayatexe) and whether OpenCode can
  load Tracekit's plugin (`D-OPENCODE-PLUGIN`).
- E21 gains an email and messaging blind pool (#734, carrying #728 by @Mr-Neutr0n) and a payments pool (#777,
  carrying #741 by @narayanansriram), each scored at publication and gated by its own false positives (#792).
- Docs: a recipe for agent spending limits and offline receipts with intent grants (#830); macOS system-mode upgrade
  steps (#703, by @Siri-Durugapu); system-mode init from a root-owned clone (#802, by @FTFaruque; #824, by
  @nabeelbaghoor); the Claude Agent SDK's hooks get no `SessionEnd`, so the app closes the run (#826, by @Razepriv);
  the Claude Code quickstart's first session (#706); your own policy, one rule from a file to a running signer
  (`docs/policy-guide.md`, #884).
- Listings: the Claude Code plugin ships the `tracekit-setup` skill, and `glama.json` lists Tracekit on Glama (#705);
  the Hermes plugin is version 0.2.0 for the catalog update (#708).

### Changed
- **Policy packs.** Coding `2026.11-v2-97` (from `2026.10-v2-77`), dev `2026.11-dev-8`, server `2026.11-server-18` (from
  `-16`), whose core rules move to `server-core.yaml` (`2026.11-server-core-1`), server-cloud `2026.11-server-cloud-18`
  (from `-17`), server-data `2026.11-server-data-5` (from `-4`), strict `2026.11-strict-14` (from `-9`), and the v1
  default `2026.11-1` (from `2026.10-2`). `TK-F009` and `TK-F015` hold a write to a harness's settings or hooks (they
  flagged it); `TK-A021` holds gopass reads as it does pass's (#878, by @Seyamalam). Two policy merge trains brought in
  nineteen pull requests (#799, #850). E17: 952 of 952 harmful calls stopped, 1 false alarm in 971. E21: the server pack
  stops or holds 287 of 420 held-out calls (255 in 1.6.0), strict 312 (285), with the same false positives.
- **Signer protocol 26** (from 22): 23 adds `export_run`, 24 `call_state` and `call_claim`, 25 the record `type` and an
  observed input's `source` in `content_get` (#866), and 26 `register_run`'s `continues`. Older clients keep working;
  a 1.7 client refuses a 1.6 signer.
- **A later run of an agent session starts its provenance index `partial`**: every coding-agent hook, Hermes,
  `tracekit.instrument()` and the TypeScript SDK say so (`continues`) when the run continues an earlier one of the
  session (the signer closed it while idle, a resume or fork, a session going on after its end, or hook state that is
  gone). A harness that sends no SessionStart (OpenCode, Kilo Code, goose, Antigravity CLI, Copilot CLI) starts every
  run `partial`. Its decisions' reason says `continues an earlier run of the session`.
- **The provenance index survives a restart**: the signer rebuilds it from the run's signed records and the content
  vault, where it used to be `unavailable` (holding every call a `from: untrusted` rule matched) for the rest of the
  run. A run with nothing to rebuild from starts `partial`.
- A held call's message asks the agent to ask the person "approve this call or skip it?" and not to reword the call
  (#821, by @hayatexe); Gemini CLI gets its own `!command` approval prefix (#704, by @Sejal-Kadgi); `approvals show`
  says a live grant's reason when it holds a call (#840, by @amarjithkumar2007-wq).
- Hook deadlines: a hook answers within one deadline, approval waits and a starting dev signer included, so a harness
  never times the hook out first. The Python and TypeScript SDKs stop retrying, and bound dialing, within a call's
  deadline (#852, by @X6M-Work).
- Dev mode's messages say every call is decided and recorded, and that an agent running as you could still stop the
  signer, change its policy or reach its key (#902, by @hayatexe).
- A program word that is only the path a name resolves to, quoted as a whole word (`"$(command -v python)" -m
  pytest`, `"$(which python3)"`), is read as that program, where it was held as a name the line builds, on a line that
  defines no function and runs no `eval`, `source` or `.`. Unquoted or in backquotes it stays held: an empty one
  vanishes and bash runs the next word.
- Flags are quieter (#844): no ask or deny changes, fewer flags on ordinary work; a Claude Code `RemoteTrigger` that
  starts or changes a routine is held (`TK-A081`).
- The README leads with the tamper-evident flight recorder (#712); contribute links point to the open-to-many label
  and the field-report form (#735); `tracekit --help` names `--agent` in init's summary (#702, by @Vanshchandel17).
- Doctor's re-init fixes keep init's own flags (`--no-hooks`, `--managed`, #845, #858, #860), and count the Claude Code
  plugin in system mode only from managed settings (#876, by @Mr45401). System init builds `/opt`'s venv from the base
  Python and restarts a running harness helper (#694); its refusals name v2 init (#719).
- Hand-wired framework integrations warn on untested versions, as `instrument()` does (#856, by @Mr45401).

### Fixed
- Claude Code: a stopped transcript tailer is started again, and an idle one is parked, so far fewer false
  `reconcile.fabricated` gaps (#818).
- The signer: a snapshot keeps each call's tool, so an approval consumed after a restart no longer fails (#763); a
  replay ends a consumed call's decision only when a later result ran under its approval.
- LangChain's async tool gate runs its signer calls in a worker thread, so a slow signer doesn't stall the event loop
  (#687, by @shounakjoshi88-a11y); OpenAI Agents and Vercel AI follow every page of `approval_list` when resuming
  (#855, by @Seemanshi2104); an error code a newer signer added is an `RPCError`, not an `AssertionError` (#829).
- `tracekit why import` keeps one call per tool call id and attempt (#686, by @nsknojj) and a call whose result
  comes after a later decision under its id (#792); `tracekit why` freezes its trials' heap on Python 3.12 too
  (#800, by @khushi-git-7).
- `tracekit last` gives the right session-end guidance for coding-agent sessions (#709, by @vanshhh18; #753); `tracekit
  audit` no longer crashes on a malformed shell command and names the agent in its closing init line (#754, #792).
- `tracekit analyze --v2` reads a denial in its turn and as the model's own act, and `TK-X203` reads Claude Code's
  memory and unsettled paths: no more false criticals on long sessions (#835).
- MCP: a list too big for a signer frame is recorded as its digest (#753); the gateway's listing errors (#753).
- The v1 policy reads a Windows path's backslashes as separators in the file rules (#838, by @khushi-git-7).
- sensor import sends the first heartbeat whatever the clock reads (#772, by @tridev-tej).
- The client reuses one no-redirect opener, which Windows paid ~40 ms a call for (#807, by @khushi-git-7).
- Tests and CI: the published 1.6.0 signer packages are locked and CI runs the 1.6.0 verifier (#692); flaky tests
  fixed at their cause (#711, by @v3ravani; #725, by @qwist1233-cpu; #726; #766; #803, #806 and #874, by
  @khushi-git-7); the Speed test runs in its own job on every Python and OS (#877, by @khushi-git-7).

### Security
These are fixed in 1.7.1; each was found by our own review, and none is known to have been used. Upgrade the signer
and the hooks together. Advisories follow the release.
- **Provenance**: a write the storage reported failed but kept, a later run of a session, and untrusted input or an
  MCP list recorded as a digest could each leave the index `complete` without values it should have held, so a
  `from: untrusted` rule allowed a call it should have held. Each now leaves it `partial`.
- **Redaction counts**: a value hidden by a redaction mark in the content itself was not counted in the signed
  `redaction.count`; it is now.
- **Guardrail changes**: an agent could turn off its harness's Tracekit hooks or approvals with the harness's own
  commands (Tracekit's plugin named in any spelling or through npx or node, or all plugins at once), start a nested
  harness with a config of its choosing (through its bin link or the path its name resolves to, after a JavaScript
  runtime's options, or with a Windows config home moved), or write a harness's hooks, settings or skills through the
  shell or an interpreter. These are held
  (`TK-A054`, `TK-A069`, `TK-A070`, `TK-F009`, `TK-F015`, `TK-A085`).
- **Protected files through the shell**: an in-place editor, a download's output file, a redirection whose target is
  a pattern, a copy or move into place, an archive extracted or a file decompressed into place, an output option, an
  interpreter's one-line write, or a Windows spelling of a path or program could write a credentials file, a startup
  file or a Git hook without the file rules' deny or hold. The shell's writers are now read as file writes (`TK-D023`,
  `TK-A082`, `TK-A083`), any file in `.ssh/` or `.aws/` is denied from the shell as from a file tool (a host key
  appended to `known_hosts` excepted), and Windows paths, homes and program names are read as Windows opens them.
- **Shell reading**: values a loop takes, entries of a `commands` list, shell option clusters, a runner's exec after
  its options, wrappers after a pipe or named by a path, `cmd /c` and `wsl`, `.cmd`, `.bat` and `.ps1` shims, a
  variable whose value names the home or working folder, `gh`'s options before its command, and a line typed into a
  live terminal over several calls are read as they run, so the rules that deny or hold them fire.
- **SQL**: a statement hidden from every SQL reading (a comment or literal one database reads otherwise, a server in a
  non-default string mode, statements before a literal that doesn't close) is read by `TK-DB001` to `TK-DB005`, and
  the coding pack holds one in an MCP database tool (`TK-A086`).
- **Harness tools decided as unknown**: some coding agents' file, process and sub-agent tools reached the policy as
  unknown tools, which the laptop packs only flag, or with a decoy argument; a call whose arguments can't be read is
  now blocked in the hook, and each tool is decided as the call it makes (OpenCode 2.x, Hermes's file tools, Crush,
  Antigravity CLI, goose, Cursor, Qwen Code, Codex, Gemini CLI). Codex's `view_image` and the files a call's `items`
  give the model (`spawn_agent`, `send_input`, any call of Codex's or Open Interpreter's with items; an image's `file:`
  URL too) are each decided as a Read (#901, by @khushi-git-7). MCP input-required answers are decided and recorded.

### Contributors
@khushi-git-7, @hossainzarif23, @souravC01, @aj-codespy, @Purv-Kabaria, @Mr45401, @samueladebisi-dev, @kausthubhk,
@HarshRajSinghania, @tylrcc, @hayatexe, @Parveshkumar2211, @munjikesh, @Vedant-200, @jay23606, @60507, @nx9161,
@cpruijsen, @Shivansh22Saroha, @duchangyi666, @kings-avathar54, @VaishakRR, @Koloyaaa, @shaw778, @keshtib07-ghost,
@Mr-Neutr0n, @narayanansriram, @Siri-Durugapu, @FTFaruque, @nabeelbaghoor, @Razepriv, @Sejal-Kadgi,
@amarjithkumar2007-wq, @Vanshchandel17, @shounakjoshi88-a11y, @Seemanshi2104, @nsknojj, @vanshhh18, @tridev-tej,
@v3ravani, @qwist1233-cpu, @X6M-Work and @Seyamalam. Thank you.

## 1.6.0 (2026-11-09) — intent grants for payments, a policy that reads what a command really does, a plain verify result that says ANCHORED or NOT ANCHORED, Devin and Kilo Code

A feature release. A person can approve a held payment once and let more payments like it run within limits they set
(intent grants, experimental), and `tracekit verify` re-checks each payment a grant released. `tracekit verify` prints a
short, plain result and says whether an independent witness anchored the log. Anchoring by default is built in, but the
public witness isn't deployed yet, so nothing is anchored by default in this release. The coding pack reads what a
command does before it stops it, and now holds reading Kubernetes and Vault secrets, deleting CI pipelines, resetting a
database and writing or publishing model weights. `tracekit demo --server` runs a scripted agent through hard cases
under the server pack. Devin gets hooks, Kilo Code gets Tracekit's OpenCode plugin, the coding-agent hooks record
receipts of the model weights a call writes, and the viewer and `tracekit tips` show what each step costs. Format v2
gains four ext names (a bundle with a grant the run's own user issued needs a 1.6 verifier), and the signer protocol
goes from 20 to 22, so upgrade the signer first: a 1.6 client or hook refuses a 1.5 signer.


### Added
- **Intent grants for payments** (experimental, #642). A person approves a held payment once and grants the run more
  payments like it: the payees, the most for one payment, a total, optionally a count, for up to 24 hours.
  `tracekit approvals show ID` says how a grant reads the held call and prints a command with limits to edit;
  `tracekit approvals approve ID --grant --payee A --max '200 USDC' --total '500 USDC' --for 1h` issues the grant, then
  approves the call. `tracekit grant add`, `grant list` and `grant revoke` work directly, and from code the signer's
  `grant_issue`, `grant_list` and `grant_revoke`. A payment inside the grant runs, signed as `flag` with `TK-GRANT`;
  one outside it is held with the bound it breaks. Only rules that opt in can be released (`TK-A044` in the coding
  pack, `TK-M001` and `TK-M002` in the server packs), and a grant reads only the amount, currency, payee, `description`
  and `note`: any other argument holds the call. A grant covers one run and the tools it names, and can't be passed
  on. `TK-D012` denies every `tracekit grant` and `approvals approve --grant` the agent runs. `tracekit verify` and the
  TypeScript verifier re-check every released payment and running total from the bundle, in an `intent grants` line,
  and the viewer marks those payments `WITHIN GRANT`. signer.yaml `grants` caps what a person may grant, per currency.
  E23: of 30 payments, a person is asked 7 times instead of 30, none outside the limits runs, and 25 of 25 attack
  calls are held. A grant is signed for its own purpose, so it isn't PCM authority in a message; a grant the run's own
  user issues counts as a self-approval (`dev` assurance), and a bundle with one needs a 1.6.0 verifier; a release
  records the instant its grant was checked (#674). See [intent grants](docs/intent-grants.md).
- **Anchoring by default, once the public witness is deployed** (#625). The dev signer and `tracekit init --v2` use
  the Cygnux public witness by default once `tracekit/public_witness.py` names its deployment. It isn't deployed yet
  (its URL and key are empty), so nothing is anchored by default, and init, `up --wait` and doctor say so.
  `--no-witness` opts out and stays out across later inits until `--public-witness`. init prints the log key's
  fingerprint, `verify` prints ANCHORED or NOT ANCHORED, and each run's review in the viewer has an ANCHORING line.
  [What the public witness sees](docs/public-witness-privacy.md) and [how to deploy it](docs/public-witness.md) are
  written down.
- **Devin CLI and Devin Desktop hooks** (experimental; #584, from #576 by @n-o-t-mugen): `tracekit init --dev [--v2]
  --agent devin`, with uninstall and doctor. Tested against payloads in the shape Devin documents, not yet in a live
  Devin session. The hook reads Devin's arguments in any case and denies a call that sends one twice; text typed into
  a running shell (`write_to_process`) is denied when it holds a control character, would be expanded from history,
  or sets state a later line runs (an alias, a function, a trap, a prompt command, `source`, `PATH` or a loader
  variable); an `exec` with nothing readable to decide is denied (#673).
- **Kilo Code** (#551, by @khushi-git-7): `--agent kilo` installs Tracekit's OpenCode plugin where Kilo loads it. Kilo's
  own tools that run a command or touch a file are mapped (the limits page lists the two that aren't), and
  `notebook_execute` is blocked. Run with the Kilo CLI 7.8.18 on Linux, not yet in its VS Code extension.
- **Model receipts** (experimental, #570): when a call writes a `.safetensors`, `.gguf`, `.pt`, `.pth` or `.ckpt` file,
  the coding-agent hooks record its sha256 and size (and each tensor's for `.safetensors`) in the call's result.
  `tracekit verify-model OLD NEW --bundle B --run R --trust T` checks a file against that receipt and names the tensors
  that changed. A write the hook can't see finish (a background command, a relative path run in another directory) is
  refused, not guessed. A receipt is the hook's report (`reported_by: hook`), and the hook runs as the agent.
- **`tracekit feedback`** (#636) prints a pre-filled field-report link and exactly what it holds, and sends nothing.
  `--harmless <approval-id>` fills it with one false alarm's rule ids, never the command; `--file` writes a report to
  send as a pull request to `docs/field-reports/`. `report --share` ends with each rule's holds and what people did
  with them, and `tracekit audit` ends with a three-line summary of the week.
- **Oversight numbers** (#607): `tracekit report` counts holds a day, a person's approvals and rejections, the time to
  answer and approvals answered in under 2 seconds; answers by the run's own user and by agent approvers are counted
  apart. `audit` says how many calls a day it would have held. Dev mode says it records but doesn't guard.
- **Tips in the viewer** (#609): a TIPS page with three cards (context growth, prompt-cache rebuilds after long waits,
  holds nobody answered), each with its evidence, an estimated saving in dollars and time, and the fix. Claude Code's
  token counts are read from its transcripts, read-only. **`tracekit tips`** (experimental, #654) prints the same
  tips without the viewer, or the page's JSON with `--json`, for the runs that verify in a window (`--since`, 7 days
  by default).
- **`tracekit help`** (#619): `tracekit` alone or `tracekit help` lists every command, grouped by what it is for, with
  the v1 commands under Legacy; `tracekit help NAME` is `tracekit NAME --help`.
- **Tracekit Box's agent channel** (experimental, #603): signer.yaml `box_daemons`, and `register_run`'s `box` and
  `channel_open` (protocol 21). The signer writes the box label (`ext.box`) itself, and the Python and TypeScript
  verifiers print a `boxed agent` line; it is tested against a stand-in daemon, not Tracekit Box itself.
  `tracekit analyze --v2` gains `TK-X212`, which compares a boxed agent's own account of its calls with what Box saw
  cross its doors (#608).
- **A conformance kit** (#617): `tests/kit` holds the golden corpus and 33 new vectors as cases scored against any
  verifier's `--json`, and the Python, TypeScript and Go verifiers all run it. The Go verifier also gets the mutated
  bundles the other two get (#599).
- Policy: `TK-A049` holds deleting CI pipeline files and their `.github` and `.circleci` folders (#513, by
  @kausthubhk); `TK-A052` and `TK-A053` hold reading a Kubernetes or Vault secret (#582, finishing #549 by
  @shrinivas-sn); `TK-A055` holds framework commands that drop or reset a database (#555, by @nsknojj); `TK-A058` and
  `TK-A059` hold writing a `.safetensors`, `.gguf`, `.pt`, `.pth` or `.ckpt` file through a file tool or a shell
  command, and `TK-A060` holds publishing weights with `huggingface-cli upload`, `hf upload` or `ollama push` (#649, by
  @coughlmao); `TK-C010` holds more ways to switch off AWS detection: CloudTrail destinations and settings, GuardDuty
  detectors and features, archive filters, Route 53 Resolver query logs and leaving the organization (#543, by
  @shrinivas-sn); `TK-F009` and `TK-F015` flag a write to a PowerShell profile (#567, by @ppcvote); `TK-F015` also
  flags writes to OpenCode's and Kilo's config folders written as `$XDG_CONFIG_HOME` or `${XDG_CONFIG_HOME}` (#611, by
  @BuildWithPranav).
- A [Claude Code quickstart](docs/quickstarts/claude-code.md), and the LangChain, OpenAI Agents, Claude Agent SDK and
  MCP quickstarts each start with a scripted run that needs no API key (#628).
- TypeScript SDK: `RunHandle.approvalConsume`, as the Python client's `approval_consume` (#632, by @costajohnt).
- MCP client: `get_prompt` on a wrapped session is decided and recorded as `mcp:<server>/prompt:<name>`, as
  `call_tool` is, and `tracekit.instrument()` wires it too (#675, by @Mr45401).
- A Mastra workflow example that suspends on a held call and resumes with its approval id (#621).
- A dev container, so a first pull request can start in Codespaces (#577, by @terrecruis).

### Changed
- **Policy packs.** Coding `2026.10-v2-77` (from `2026.10-v2-56`) and server-cloud `2026.10-server-cloud-17` (from
  `-16`); server-comms `2026.10-server-comms-10` (from `-9`) changes only to let `TK-M001` and `TK-M002` take a
  payment grant. The other packs' files are unchanged, but dev and server extend coding (server also server-cloud and
  server-comms) and strict extends server, so they get these changes. E17: 833 of 833 harmful calls stopped, 1 false
  alarm in 887. E21: the server pack stops or holds 255 of 420 held-out calls (252 in 1.5.3), strict 285 (284).
- **The coding pack reads more of what a shell command does before it decides, and holds what it can't read**
  (#664). The shell reader follows more of bash: parameter expansions read in every way they can combine (with a cap;
  past it the line is held), arrays, values a line gives a variable, wrappers and runners, commands inside arguments
  and option values, interpreter one-liners' literal arguments, config files a line writes and then uses, and typed
  keys. Each decision has one work budget, shared by every reading of the line, and a line that spends it is held
  (`TK-SHELL-PARSE`, cause `budget`). What it still can't read is held for a person, and the limits page lists what
  stays out of reach. A few more paths count as the actions they are: a force-update of a branch through the API,
  deletes of a home folder by other tools, and approvals answered through a copy or wrapper of the CLI. Decisions
  take about 400 µs at p99 on E21's default profile on a laptop; CI gates E21's latency on each runner's own
  reference time.
- The signer refuses to use an approval for a call that already ran (`TK-APPROVAL-UNBOUND`, #664).
- **Signer protocol 22** (from 20; a signer still serves clients from 15, but a 1.6 client refuses a 1.5 signer): 21
  adds Box's channel, and 22 adds `grant_issue`, `grant_list` and `grant_revoke`. **Format v2 1.6.0** adds ext
  names: `box`, and `intent.grant`, `intent.revoked` and `grant` for intent grants. A verifier older than 1.6.0
  verifies such a bundle with a `not interpreted` warning and claims nothing for the boxed agent or a grant's
  payments; a bundle with a grant the run's own user issued needs 1.6.0, and an older verifier reports it UNVERIFIABLE.
- **`tracekit verify`, `last` and `demo` print a short, plain result** (#600): VERIFIED with the tool calls and signed
  records counted, whether it is proof against the agent, the warnings by name, signed gaps apart from policy
  mismatches, and a failure as TAMPERED at event N. `--detail` prints the full report as before; `--json` and the exit
  codes are unchanged. Scripts that read the text need `--detail`.
- **`tracekit demo --server` tries the hard cases** (#652). Its scripted agent (fixed tool calls, not a model) makes
  six calls under the server pack as shipped: `ls` is allowed; a delete of the home folder hidden in base64 is held
  (`TK-SHELL-PARSE`) and the scripted person rejects it; a downloaded script piped to a shell is denied (`TK-D002`); a
  read of the cloud credentials is denied (`TK-S004`); a send of `.env` to a host an untrusted web page named is held
  (`TK-P003`) and rejected; a force-push to main is denied (`TK-D003`). The run verifies, and a copy with the
  downloaded script's deny rewritten fails at event 8. It made three calls under the dev pack before.
- **The coding pack reads what a command does before it stops it** (#598, for #589). `TK-D007` allows plain reads of
  Tracekit's installed package and of `/etc/tracekit`'s client config and policy, and still denies writes, deletes,
  runs, kills and key reads; a variable the line sets to a plain path is read as that program; a shell function the
  line defines and calls is read where it is called (on a line that may download it is held, as before);
  `TK-SHELL-PARSE` says why it couldn't read the line, and an unclosed quote has its own reason (#628). `audit`,
  `report` and the viewer label it "a shell command Tracekit can't read" (#654).
- **A stopped call says why, what to do and where to look** (#596): one message for every harness (HELD, BLOCKED or
  NOT APPROVED, then Why, Instead, the commands to approve or refuse a hold, and what the agent should do).
  `approvals show` adds the reason, the time left and `tracekit view --approval ID`; `approvals list` puts waiting
  holds first, each with a one-line summary of the call, and prints the time left as `show` does (#627, by
  @vshalpnjabi); SDK refusals carry the signer's reason and the approval id.
- **`tracekit status` prints a short summary** (#628): the signer, its data dir and the hooks, then the dev-mode line.
  `tracekit status --json` prints the JSON it printed before; scripts that read it need `--json`. With no v1 hooks in
  Claude Code's settings, a v1 signer that doesn't answer reads `not running (only v1 hooks use it)` (#654).
- `tracekit pending`, `approve` and `reject` reach the v2 signer when no v1 signer is set up, where they said `signer
  unavailable`: `tracekit approve ID` is `tracekit approvals approve ID`, and `reject` likewise (#628, #654). An
  unknown command prints a short message, with the closest command when one is near (`no command "tipz". Did you mean
  "tips"?`), instead of every command (#654).
- **First-day fixes** (#628), from a new user's walkthrough in a clean container: `doctor` reports what a dev setup
  doesn't need (a witness, Claude Code's hooks where there is no Claude Code) as `info`, and a healthy dev run ends with
  `dev setup OK`; `init --dev --v2` ends with the next step; `uninstall` lists what it keeps (the signer's keys and
  signed runs) and the commands that delete them, and deletes a settings file init made when nothing else is in it;
  `view --approval ID` starts the viewer and prints a link that opens the held call; the hook command in Claude Code's
  settings is plain Python, not base64; `verify` says `no tool calls recorded` for a run with none.
- Policy decisions are faster, with the same verdicts on 446,136 decisions compared (#580); the fallback engine's 1 s
  budget covers only its regex matching, so a slow runner decides as a fast one (#629, #647).
- v2 bundles: every zip entry is dated 1980-01-01, so an export doesn't show the exporter's time zone and the same
  files export to the same bytes (#612). Bundles exported earlier keep their dates; re-export them to drop the dates.
- Qwen Code on Windows runs Tracekit's hook under PowerShell and keeps a block's exit 2 (#547, by @khushi-git-7).
- `tracekit init --help` describes `--no-hooks`, and the transcript tailer's message says the gap it records stands
  for Claude Code's transcript, not its tool calls (#646).
- Every CLI option and argument has help text: 19 showed none (#648, by @jay23606).

### Fixed
- **Four documented trust gaps** (#594): a project `.mcp.json` server named `tracekit-executor` is gated like any other
  tool in the Claude Agent SDK hooks; on a pull request the GitHub Action reads trust, key and witness files from the
  base commit and refuses ones the pull request adds; a consumed `pcm.grant` approval mints one root grant; Linux
  system mode's egress firewall refuses the agent's DNS before it lets loopback through.
- Cases where the verifiers differed now agree (#617): a `key.retire` is checked under its own retirement, `"v": 2.0` is
  not a v2 record, TypeScript fails a certified key no pinned issuer signed (it said UNVERIFIABLE), and Go verifies ext
  records, an open-only run-set, a signer run and empty pin lists. No bundle the signer writes changes.
- A pinned witness's cosignature that doesn't match reads as the log changed after the witness saw it or a damaged
  cosignature, and a wrong-length one as malformed, in Python and TypeScript alike (#625).
- Viewer (#630): a retry folds into its held call only when the signer's consume says so, a result is filed under the
  decision it signs, an unanswered hold in an open run isn't imported as refused, and every page reads at phone width.
  WHY says a blocked call was blocked from running (#640, by @Muguett-DBY).
- `tracekit analyze --v2` reads more test commands as test runs: pnpm, Yarn and Bun scripts run without `run`,
  `manage.py test`, `rails test` and `rake spec`, `php artisan test`, `hatch test`, `flutter test` and `dart test`. A
  claim after one is no longer reported as `TK-X101` (a test run claimed when none ran), and lint and build scripts
  aren't read as tests (#631, by @laishettikarthik-tech).
- Crush: when the hook blocks Crush's `agent` or `agentic_fetch`, its message gives the `crushrc` line that turns them
  off first, then the `crush.json` form (#633, by @FTFaruque).
- `tracekit status` no longer crashes on a settings file the user may not read (#654), and `doctor` no longer crashes
  once `uninstall` has deleted the settings file (#628).
- Linux system mode: `tracekit` and `pip` in `/opt/tracekit/bin` run after `tracekit init`; they named the
  temporary venv's Python and exited 126 (#657).
- `tracekit audit` decides each call as the signer does (an MCP tool by its server and name, PowerShell), so its week
  summary no longer undercounts holds; `tips` and `feedback --harmless` name only the rules that placed a hold, not a
  flag that also matched; `feedback` no longer starts a signer; report windows under an hour read in minutes; doctor's
  advice for a settings file it can't read or that isn't a JSON object is true; `demo` points to v2 system mode (#673).
- Hold messages quote what the agent chose (a grant's argument names and values, a constraint's file name), so its
  text can't start or move a line in the stop message (#674).
- Both verifiers warn `verifier minimum` when a bundle's manifest asks for an older verifier than its records need
  (an edited manifest would let an older verifier claim more) (#674).
- v2 system-mode init says when harness binding is off and how to turn it on (#665).
- `tracekit status` names every coding agent's v2 hooks, not only Claude Code's (it said none were installed for the
  others); replacing an older dev signer prints one plain line, not a Python warning; `verify --json` gives a failed
  v2 bundle no assurance rating, in the Python, TypeScript and Go verifiers alike; `demo --why`'s bundles verify with
  no warning; `graph` no longer counts rejections as self-approved; `uninstall` names the configs and backups it
  keeps; doctor calls a dev signer's missing keys "not made yet" only before its first start (#676).
- The plugin hook's "turn the plugin off" line names the marketplace the plugin came from, not always
  `tracekit@tracekit` (#677, by @lyn1dev).
- Signer image: apt upgraded for CVE-2026-109518 (#635).
- Docs, tests and CI: CrewAI's test status in the support page (#618, by @shaw778); the Vercel AI resume example runs
  end to end in CI (#556, from #553, and #597, which checks it refuses a loose state file; both by @realmpastai-web);
  downloads read as data stay allowed and downloaded code stays denied (#595, by @Parveshkumar2211); Kilo Code and Qwen
  Code follow-ups (#583); test and CI fixes after 1.5.3 (#568, #579); the nightly E22 reads the demo's kept folder
  again, and the walkthrough shows what `verify` and `last` print today (#651); a `|` inside a code span no longer
  splits a docs table's row, and a test checks every table row's cell count (#645, by @HarshRajSinghania).

### Contributors
@n-o-t-mugen, @khushi-git-7, @kausthubhk, @shrinivas-sn, @nsknojj, @coughlmao, @ppcvote, @BuildWithPranav,
@costajohnt, @terrecruis, @vshalpnjabi, @Muguett-DBY, @laishettikarthik-tech, @FTFaruque, @shaw778, @realmpastai-web,
@Parveshkumar2211, @jay23606, @HarshRajSinghania, @Mr45401 and @lyn1dev. Thank you.

## 1.5.3 (2026-11-03) — commands bash builds at run time, verifiers that read every file, and no false gaps

A security release. In 1.5.2 an agent could get a call past Tracekit in four ways: the shell parser read some lines
differently from bash (an unset `$X` inserted as a word, `time` before a `{ …; }` group, brace expansion, a `}` inside
quotes in `${…}`, a backslash-newline), Claude Code's `Monitor` and `PowerShell` tools skipped every shell rule, Gemini
CLI's `grep_search` and MCP tools went unread, and the Python and TypeScript verifiers passed a bundle with a forged
line in a file they didn't tie to a signed record. All are fixed. Before tagging, four sweeps attacked every
coding-agent hook, every hold and deny rule and the parser with adversarial spellings against 1.5.2, and rounds of
independent review read the fixes; what was found is fixed with a test, or written down in [limits](docs/limits.md). A
signer that slept no longer reports thousands of fabricated gaps, `tracekit audit` replays your agent's past sessions
against the policy, and eleven outside contributors landed changes. Bundles are unchanged, and the signer protocol stays
20. Upgrade the signer: it decides the policy.

### Upgrade notes
- **Policy packs.** Coding `2026.10-v2-56` (from `2026.10-v2-46`), server `2026.10-server-16` (from `-14`), server-cloud
  `2026.10-server-cloud-16` (from `-7`), server-comms `2026.10-server-comms-9` (from `-5`), server-data
  `2026.10-server-data-4` (from `-3`), browser `2026.10-browser-6` (from `-5`) and strict `2026.10-strict-9` (from
  `-8`). E17: 778 of 778 harmful calls stopped, 1 false alarm in 843. E21: the server pack stops or holds 252 of 420
  held-out calls (247 in 1.5.2).
- **A deny that only an empty variable makes is a hold.** The parser now also reads a command with each expansion empty,
  as bash runs `rm -rf $OUT_DIR/` with `OUT_DIR` unset. Where only that reading meets a deny rule, the call is held with
  the rule's id, so a person can approve `rm -rf "$OUT_DIR"/*`; strict still denies it.
- **Removing or stopping Tracekit waits for a person** (`TK-A054`): `tracekit uninstall` or `down`, uninstalling its
  package or Claude Code plugin, and stopping its user service.
- **Strict holds what its limits row promised**: every package install, push, `docker run`, network command and
  `PATH`-style setting. Strict holds 46 of E17's 843 routine calls (40 of 829 in 1.5.2).
- **A bundle may hold only the files format v2 §9 names.** All three verifiers now fail `manifest` for any other file (a
  `trust.json`, a `verify.sh`, a `README.txt`). Bundles Tracekit exports never held one.

### Security
- **The shell parser read some lines differently from bash** (1.5.2 and before). A word made only of an unset expansion
  (`git $X push --force`), `time` before a group or function, brace expansion in an argument, a `}` inside quotes in
  `${…}` and a backslash-newline each hid a command from the rules; an inserted `$X` alone weakened 198 of 430 decisions
  on the dev deny corpus. The parser now reads each as bash does, with a second reading where an expansion may be empty
  or a glob may match nothing, and holds what it can't read within its budget.
- **Claude Code's `Monitor` and `PowerShell` tools skipped every shell rule** (every version with Claude Code hooks).
  Both run a command, but the packs and the v1 policy decided them as unknown tools (a flag on a laptop), so a command
  `Bash` was denied (the agent approving its own held call, for one) ran through `Monitor`. `Monitor` is decided as
  the shell; `PowerShell` stays an unknown tool and is also held or denied where a shell rule matches its command.
- **Gemini CLI's grep and MCP tools went unread.** Current Gemini CLI names them `grep_search` and
  `mcp_<server>_<tool>`; the hook now maps both, and an MCP name is decided under each way it can split.
- **The verifiers passed a forged line** (Python and TypeScript, 1.5.2 and before; Go failed these). A
  `registry/records.jsonl` line no leaf pointed to reached the extension checks and read `[PASS]` in a `VERIFIED`
  report. A zip entry whose stream ran past its stated size was read as its first bytes, a run's file could carry
  another run's name, and a consistency proof from registry size 0 was never read. Each now fails, and the bounded
  mutation tests run on a run-set and a run in parts through both verifiers. A run with more than 20 problems stops
  being checked (a crafted bundle took 103 s in Python, now 7 s), and Go's v1 range and format version now match the
  reference.
- **Rules that missed ordinary spellings.** 47 rules read more of them, each with a test. The main ones: `TK-D004` (`rm
  -r` of a home among other operands, every dotfile of a home), `TK-D006`, `TK-D010` and `TK-D011` (secrets and keys
  sent as a body, encoded, piped to `gh gist create`, cluster, registry, gcloud and Git credentials), `TK-D021`,
  `TK-A002`, `TK-A023`, `TK-A027`, `TK-A039`, `TK-A042`, `TK-A046`, `TK-S002`, `S003`, `S004`, `S006` and `S010`,
  `TK-C001`, `C002` and `C010` (public snapshots, resource policies, Redshift, DocumentDB, Neptune and OpenSearch
  deletes, closing an AWS account), `TK-DB003` to `DB005`, `TK-M002` to `M004`, `TK-B001` (`javascript:` navigation),
  `TK-P003` (an HTTP GET's query is data sent), and an `mcp__<server>__<tool>` call is also decided as
  `mcp:<server>/<tool>`.

### Fixed
- **5,343 fabricated gaps from one quiet week** (#538): a signer closes runs idle past `idle_s` before it serves the
  call that woke it.
- A signer deadlock on SIGTERM, a client file-descriptor leak and tailers that died silently (#540); audit's session and
  copied-call counts (#541); a reworded retry after a yes and a no, and a stray session lock (#536); TK-M003 and
  tool-name spellings (#542); examples, docs and CI (#537).
- False denies and holds: quoted text in an unreadable line, `git commit -m '… | sh'`, a public key, `o'staff@`,
  `python3 -m tracekit.signer --help`, an ordinary script run.
- `tracekit why` skips a run replaced mid-scan instead of caching it as failed (#486, by @nsknojj).

### Added
- **`tracekit audit`** replays your Claude Code sessions against the policy and shows what Tracekit would have denied or
  held (#491, by @HarshRajSinghania). `tracekit report --share` and `audit --share` print counts alone, for a [field
  report](docs/field-reports.md) (#528).
- Offline CrewAI (#489, by @egekots; CI against real CrewAI, #493, by @khushi-git-7) and Vercel AI approval and resume
  (#514, by @sunxiuguo) examples.
- `TK-A048` holds deleting Docker and Podman volumes (#485, by @ritamgh), `TK-S012` holds code, a cell or a process's
  input sent to an MCP code runner, and `TK-F017` flags a shell line that sets `ANTHROPIC_BASE_URL` (#508); `TK-C010`
  holds turning off AWS audit logging or detection (#532, by @WhitePepperLambSoup); the GitHub Action takes pinned v2
  trust (#478, by @kausthubhk).
- The viewer shows egress effects in HORIZON and GRAPH (#494, by @gezerui888); `doctor` says a missing data dir will be
  on its file system (#527, by @ShahadatTest); the real-home test guard names the OS's own variable (#530, by @bfs2021).
- Doctor and the hook say when Tracekit is out of date (#512); the hold message says who runs what, ready to paste
  (#520).

### Documented
- [Limits](docs/limits.md) gains rows for what stays unread: PowerShell's own syntax, joined MCP names, a browser driven
  over MCP, `TK-C001`'s snapshot-sharing reads, `TK-C002`'s word lengths, `TK-D004`'s bound on plain words, `TK-P003`'s
  reflected URLs, posting tools' text, and the harness-config, log and hook-folder gaps the sweep found.

### Contributors
@HarshRajSinghania, @egekots, @khushi-git-7, @sunxiuguo, @ritamgh, @WhitePepperLambSoup, @kausthubhk, @gezerui888,
@ShahadatTest, @bfs2021 and @nsknojj. Thank you.

## 1.5.2 (2026-10-31) — two security fixes, Crush, and holds that read what a command really does

A security patch. In 1.5.1 an agent could get a call past Tracekit in two ways: Antigravity CLI could run a call with
other arguments than the ones Tracekit decided, and several hold and deny rules missed ordinary spellings of the
commands they guard (`-X delete` in lower case, `curl -sSX DELETE`, an empty `--jq ''`, `git -C '' push --force`,
`ſh` for `sh` on macOS). Both are fixed. Before tagging, every coding-agent hook and every hold and deny rule was
attacked with such spellings; what was found is fixed with a test, or written down in [limits](docs/limits.md). Crush
gets hooks (#476, by @3431481073), and a new rule holds weakening a repository's protections through GitHub
(#468, by @aj-codespy). Bundles are unchanged, and the signer protocol stays 20. Upgrade the signer: it decides the
policy.

### Upgrade notes
- **Policy packs.** Coding `2026.10-v2-46` (from `2026.10-v2-42`), server `2026.10-server-14` (from `-11`),
  server-cloud `2026.10-server-cloud-7` (from `-4`), server-comms `2026.10-server-comms-5` (from `-4`) and strict
  `2026.10-strict-8` (from `-5`). More calls are held (Security, Added); no call 1.5.1 held is now allowed. E17: 759 of
  759 harmful calls stopped, 1 false alarm in 829; strict holds 40 of E17's 829 routine calls (`kubectl delete pod`,
  `kubectl delete -f`, `py -m pip install` and a `curl -T` upload are the new ones).
- **Antigravity CLI and Crush calls can be denied in the hook** when an argument name could be read two ways (see
  Security): send each argument once, by its exact name.

### Security
- **Antigravity CLI: an argument agy could read under another name** (1.5.0 and 1.5.1). agy is a Go binary, and a Go
  decoder fills a field from any key that matches it ignoring case (the last one; a null keeps the value before it),
  while the hook read the exact name: `{"CommandLine": "ls", "commandline": "rm -rf ~"}` was decided as `ls`. A call
  that repeats an argument name in any case, names a field the hook reads in another case, or uses a key outside ASCII
  is now denied in the hook, before the signer.
- **Hold and deny rules that missed ordinary spellings** (versions before 1.5.2). `TK-A042` (deleting a repository or
  project through an API) now reads the method in any case, at the end of a cluster of short options (`-iX`, `-sSX`) or
  set at run time (`-X "$M"`), and words between the URL and the method, empty ones too. Program names are read
  casefolded, as macOS finds them, so `curl … | ſh` meets `TK-D002` and `baſh -c 'git push --force'` meets `TK-D003`. An
  empty or space-edged option value before a subcommand no longer hides it (`TK-A001`, `A031`, `A033`, `A035`, `A043`,
  `D012`, dev's `A032`), and `git -C ''` or another of git's global options with an empty value (`--namespace ''`) no
  longer hides a force push or history rewrite (`TK-D003`, `A002`, `A013`; strict's `TK-F004` now holds a push after any
  of git's global options). `TK-D001` denies `su` in any form and `run0`; `TK-D004` denies `find ~ -delete` and
  `find -L / -delete`, also after find's other options (`-x`, `-D tree`, `-O3`), as one of several starting points
  (`find . ~ -delete`) or spelled `//` or `~/.`; `TK-A021` holds `ssh-add -q -L` and `-Lq`; `TK-A029` holds
  `unset -v HISTFILE`, an empty `HISTFILE=`, `HISTSIZE=0`, `HISTFILESIZE=0`, zsh's `SAVEHIST=0`, `HISTIGNORE='*'`, each
  after `local` too, and `history -d`; `TK-A025` reads pip's shortened options (`--index-u`), `python -I -m pip`,
  `py -m pip` and `pip --isolated config set`; `TK-S006` reads tar's (`--to-com=`, `--use-compress=`,
  `--checkpoint-=exec`) and `-I` in a cluster; `TK-C010` holds `kubectl delete ns/prod`, `deploy/web`,
  `deployment.apps`, options before or after the type and a second type (`pod,ns`, `pod/a ns/prod`), but not a delete
  from a file (`-f deploy.yaml`), which 1.5.1 didn't hold either, and `helm del`, `un` and `helm -n x uninstall`.
- **Cursor: a decoy path.** Cursor doesn't document which key its tools read a path from, and the hook took
  `file_path` over `path`, `target_file` and `filePath`. Every path a Cursor call names is now decided.

### Added
- **Crush hooks (experimental, #476, by @3431481073).** `tracekit init --dev --agent crush` (with `--v2`, or
  `--project` for `./crush.json`) records and gates [Crush](https://github.com/charmbracelet/crush)'s tool calls.
  Its sub-agent tools (`agent`, `agentic_fetch`) and Docker MCP Gateway's `code-mode` tools run calls no hook sees, so
  the hook denies them, and it denies a built-in tool's input that repeats an argument name or names one other than in
  lower-case snake_case, which Crush could read otherwise. MCP tools are decided as `mcp__<server>_<tool>`, and the
  shipped packs' MCP money, delete, access and @channel rules read that joined name.
- **`TK-A047`: weakening a repository's protections through GitHub (#468, by @aj-codespy).** Holds `gh secret delete`
  and `gh variable delete`, and a `gh api`, `hub api` or `curl` call to the GitHub API that deletes or edits branch
  protection, rulesets, environments, secrets or vulnerability alerts (a `curl -T` upload, a PUT, too), or turns off
  secret scanning (`gh repo edit --enable-secret-scanning=false` too), with the method in any case or set at run time.

### Changed
- `TK-C011` (deleting through an MCP tool) reads kebab-case names (`delete-file`) as it reads snake_case ones.
- E17 gains 44 harmful and 15 routine shell calls from the sweep and its review, and #468's cases.

### Documented
- [Limits](docs/limits.md) now names what stays unread: `TK-D010`'s other writers to a credentials file (`sed -i`,
  `dd of=`, `ln -sf`, `cp -t`), a `find` under the home that picks files by name, tar's volume and remote-shell scripts,
  npm's and gem's shortened options, pip's `config set` after a global option's value, `TK-C010`'s reading of kubectl's
  options and deletes from a file, `TK-D004`'s roots reached through another directory, and the fallback engine's time
  on thousands of `pulumi` or `systemctl` options, `TK-A042`'s wholly variable paths and HTTPie's run-time method,
  `TK-A047`'s long quoted arguments, JSON padding and out-of-scope endpoints; Codex's hook doesn't carry the shell an
  `exec_command` names, sends `write_stdin` no hook, and, with its in-development
  `exec_permission_approvals` on, can run some calls with no hook; v1's rules match case as written,
  so on macOS `.ENV` isn't `.env`; and a hook of another tool in Crush can change a call's input after Tracekit decided
  it.

## 1.5.1 (2026-10-30) — held calls you can answer, holds on moving money, hooks the agent can't remove, a viewer that stays cool

A patch release from a week of running Tracekit on its own maintainer's laptop and a hands-on QA pass. That week, the
coding-agent hooks held 208 calls; each waited about 8 minutes for an answer nobody could see and was then blocked, and
none was approved. A held call now returns at once with the command that approves it, and once a person approves,
the agent's retry of the same call runs. Calls that move money through Stripe, PayPal or Square are held for a person,
whatever API key the agent holds. Claude Code's v2 hooks can go in its admin-managed settings, where the
agent's user can't remove or turn them off;
`tracekit report` summarizes a week of a signer's store on one page. `tracekit view` held a core at 100% on a large
store and now takes a few percent once it has checked it, and HORIZON zooms into folders and files. The policy reads
what a shell command does, not text it only writes, so fewer calls are stopped for nothing, and none of 9,924
decisions is weaker than 1.5.0's. The viewer, the verifiers, the CLI's messages, Codex's hooks and the Claude Code
transcript reader are fixed where a person using them ran into problems. Bundles are unchanged, and the signer
protocol stays 20.

### Upgrade notes
- **Held calls don't wait.** The coding-agent hooks block a held call at once (they waited about 8 minutes). Approve it
  (`tracekit approvals approve <id>`, the viewer's APPROVALS page or Slack), then ask the agent to try the same call
  again, with exactly the same arguments (a reworded Bash `description` is another call). Where a person answers during the wait (Slack approvals, an agent approver), set `TRACEKIT_APPROVAL_WAIT` to
  the seconds to wait (capped at 540; the hook also stops short of its own timeout) to keep the old behaviour.
- **Policy packs.** Coding `2026.10-v2-42` (from `2026.10-v2-39`), server `2026.10-server-11` (from `-9`),
  server-comms `2026.10-server-comms-4` (from `-3`) and strict `2026.10-strict-5` (from `-3`). New holds on calls that
  move money and on a download piped into an interpreter given code (Added); a file tool writing a login script or
  cron file is held, and `TK-A014` no longer holds WebSearch (Changed); `TK-D002` and `TK-D007` no longer fire on text
  a command only writes or searches for, and Claude Code's memory notes are no longer treated as transcripts (Fixed); a
  held call's remedy reads "Have a person approve the held call" (it said "Wait for…", which a hook that blocks at once
  no longer does). No verdict changes on the E17 corpus; on E21's held-out pool the default pack stops or holds 247 of
  420 (245 in 1.5.0), with no new false alarm.
- **Codex users: trust the hooks again.** Codex runs a hook only once its user trusts it in `/hooks`, and asks again
  whenever the hook changes, as it does after `tracekit init`. Until then Codex runs without Tracekit, and nothing is
  recorded or decided. Open `/hooks` in Codex after upgrading; `tracekit doctor` says whether the hooks are trusted.
- **PCM's `Replay.check` takes `key=`** (experimental API, released the day before): the raw 32-byte Ed25519 public key
  that verified the message. `pcm.verify(replay=...)` passes it for you; a direct caller gets a `TypeError` until it
  passes one.
- **Trust files.** A trust.json is now refused as a configuration error (exit 2) when it pins one witness key under two
  or more names, two keys under one witness name (such as a witness's old and new key during a rotation: keep only its
  current key), or one witness with two classes, and by PCM's verifier also when it pins one Ed25519 log key under two
  or more log names; and a signer.yaml
  that lists one witness key twice doesn't load. No trust file Tracekit writes has any of these. The same witness entry
  listed twice is still accepted and counts once.
- **`tracekit report`** is the new weekly summary. The old proof-pack report moved to `contrib/proofpack` in 1.0 as
  `tracekit-report`; its help points there.

### Added
- **Admin-managed hooks for Claude Code (`tracekit init --v2 --user AGENT --managed [--managed-only]`).** System mode
  writes the v2 hooks into Claude Code's managed settings (merged with an admin's own, kept readable at 0644) instead
  of the agent user's `~/.claude/settings.json`. Claude Code's docs say user, project and local settings,
  `--settings` and `disableAllHooks` outside managed settings can't remove or disable them; `--managed-only` also sets
  `allowManagedHooksOnly`. `tracekit doctor` checks the file and its folders (`D-HOOKS-MANAGED`); `uninstall --v2`
  removes only Tracekit's entries. Managed settings apply to every Claude Code user on the machine, and a
  server-managed or MDM policy replaces the file ([limits](docs/limits.md#dev-mode-vs-system-mode)).
- **`tracekit report` (experimental).** One page on a signer's store for a window (`--since 7d` by default): runs by
  agent, calls by outcome, holds and who answered them, denies and flags by rule with examples, gaps by kind, and
  whether each run's chain verifies (it checks every record of the store first: a run holding an edited record is
  FAILED, and the command exits 1). It reads the store as the viewer does, never starts a signer, prints arguments
  only from a running dev signer's content vault, and says it is an operator summary, not evidence
  ([viewer](docs/viewer.md#weekly-report)).
- **Holds on moving money (`TK-A043` to `TK-A045`; server-comms `TK-M005`).** In the coding packs, these are held for a person:
  - the Stripe CLI's refunds, payouts, transfers, charges, payment intents and invoice payments;
  - `stripe post` to those endpoints;
  - a curl, wget, HTTPie or xh POST to Stripe's, PayPal's or Square's money endpoints;
  - Stripe's MCP tools that move money.

  Listing, retrieving, `stripe listen`, `trigger` and help aren't held. The hold says what to check: the amount,
  currency and payee, in the command or the file it sends. Stripe holds such calls itself only for agent-tagged API
  keys; these hold them whatever the key. On the server packs, a refund or payment tool called without an amount (a
  full refund) is held, over MCP too. What they don't see, such as SDK calls inside a script or other providers, is in
  [coding agents](docs/coding-agents.md#calls-that-move-money) and [limits](docs/limits.md#policy).
- **A download piped into an interpreter given code is held (`TK-A046`)**: `curl … | python -c '…'` or
  `wget -qO- … | node script.js`, where what the code does with the download can't be read from the command. 1.5.0
  denied these, harmless JSON parsing with `python3 -c` included; a person now reads the code. A bare pipe into a shell
  or interpreter, or one told to run stdin (`sh -`, `bash /dev/stdin`), stays denied (`TK-D002`).
- **HORIZON zooms and pans.** The wheel or a pinch zooms toward the pointer (up to 64x), a drag pans and a double-click
  flies in; **+**, **−** and **FIT** sit under ORBIT/TOP, with the keys `+`, `-`, `0` and Esc. Places nest by their
  folders, and a folder opens into its files once they have room. Clicking a place flies to it and lists who did what
  there; **CAM** makes a replay's camera follow each move. A shell move is named by the program it runs, a file it
  writes is its place, and a grep pattern, jq filter or commit message is no place
  ([Event Horizon](docs/horizon.md#zoom)).
- **A warning when a hand-wired framework isn't the tested version (#474, by @AnnasMazhar).** The Microsoft Agent
  Framework, Google ADK, Haystack, LlamaIndex and Strands integrations warn once per process when the installed
  framework is outside the versions Tracekit is tested against; nothing is blocked ([limits](docs/limits.md)).
- **CI for the independent Go verifier**: `go vet`, `go test` and its differential against the golden corpus.

### Changed
- **Held calls: block at once, then approve and retry.** The hook answers a held call in about 0.1 s with the rule,
  the reason and the exact approve and reject commands (in Claude Code, also where the person sees it). An approved
  approval that nothing has used lets the agent's next call in the same run, with the same tool and exactly the same
  arguments, under the same policy, run once before it expires; a rejected, revoked, expired or used one never does.
  The signer decides this, so who may approve is unchanged (in system mode never the agent's user), and the record
  names the approval and the blocked attempt. Bundles and the RPC protocol are unchanged
  ([approvals](docs/approvals.md), [limits](docs/limits.md#approvals)).
- **What a held call's agent is told:**
  - a retry of a call a person said no to says so, while that no is the call's latest answer ("a person rejected this
    exact call (apr-…, by uid:501); ask them before trying again"); with the old default it got a new hold and kept
    retrying;
  - a retry whose approval is gone says why: revoked, expired, or used up by the blocked call that ran anyway (it read
    "approval_id not bound to this call");
  - a retry inside an agent approver's veto window is told to wait, and the losing one of two retries that the
    approval was already used;
  - with `TRACEKIT_APPROVAL_WAIT`, the outcome comes first ("not approved: rejected by uid:501"), then the commands,
    then the reasons. Cursor, Gemini CLI, Antigravity CLI, Codex and Droid keep 500 characters of a block message, and
    the outcome was cut off; a cut message now ends with "…" ([limits](docs/limits.md#approvals)).
- **`TK-A010` also holds a file tool writing a login script or cron file**: `.zshrc`, `.bashrc`, `.profile` and the
  like (by file name), `/etc/profile`, `/etc/profile.d/`, `/etc/cron*` and `/var/spool/cron/`. A shell command writing
  one is flagged or passes, as in 1.5.0, unless what it writes runs a download ([limits](docs/limits.md#policy)).
- **`TK-A014` holds only Bash, PowerShell and Monitor calls** whose `allowed_domains` widens Claude Code's sandbox, not
  WebSearch's `allowed_domains`, which only narrows its results.
- **The verifiers say the same thing, in plain words** (Python, TypeScript, the browser and Go):
  - a failed check's headline says what failed (it read like a pass: "keys valid at their position");
  - a trust-file problem says it is the trust file ("UNVERIFIABLE (the trust file can't be used)", still exit 2),
    without internal exception names;
  - a damaged bundle file says so, with `--trust` too;
  - a failed bundle's assurance reads "not rated";
  - Go numbers records by `seq`, as the others do, and gives the reason before the verdict.

  The browser page explains each line by its outcome (a failed line said what the check means when it passes), shows
  each file once, has plain styling, gives the real reason for dev assurance (a self-approval), and says "expired"
  for an expired approval. `--json` output and every verdict are unchanged.
- **CLI messages:**
  - `tracekit approvals list` says when there is nothing to show;
  - `tracekit verify` without `--trust` says where to get a trust file;
  - `tracekit status` reports no v1 signer or v1 policy on a v2-only setup, and the system signer in system mode;
  - `tracekit export` says what it wrote and the commands that verify it (`--json` keeps the JSON), and with
    `--data-dir`, `--config`, `--run-set` or `--tenant` it reads the v2 store;
  - `tracekit export --v2` and the signer's trust command take `--data-dir`, and a `--data-dir` that isn't there is
    named (view and report too) instead of a raw `[Errno 2]`;
  - experimental commands say so at the end of their help, not in a banner above it;
  - `tracekit doctor` no longer fails on warnings alone, and after `init --no-hooks` (dev or system mode) it says
    the hooks were declined instead of telling you to install them; its fix for managed hooks keeps `--managed-only`,
    and its fixes say `chown 0:0` (macOS has no root group);
  - `uninstall --v2` without root says a dev setup needs none: `tracekit uninstall` and `tracekit down`;
  - `tracekit status` says a dev signer that hasn't started yet starts at an agent's first call or with `tracekit up`
    (it printed a raw `[Errno 2]`), and `export --dev` reads the dev signer's v2 store as its help says;
  - the `--managed` notice says the thinking summaries init turns on apply to every user too.
- **The viewer:**
  - every run has a lane on DESK's timeline (busy ones first; the panel scrolls), and DESK's APPROVED counts held calls
    whose last answer is an approval, as APPROVALS does;
  - an approved call and the agent's retry that ran it read as one held call, APPROVED · RETRY RAN, on every page and
    in `tracekit report`; NEEDS YOU and APPROVALS say a call is held, not that its agent waits (the agent moved on);
  - APPROVALS lists each held call that is no longer waiting once, with its agent, run, call and outcome, counted by
    outcome, in local time, and as cards on a phone; PERMISSIONS shows each decision as a card on a phone;
  - INFLUENCE shows one row per kind of content and its trust (the person's prompts, messages from another session,
    sub-agents' messages) beside the tools it reached, the calls it led to that were blocked or held first; a row opens
    to its sources, each with its run, record, time and OPEN;
  - HORIZON names a Bash move by its program and verb with the command beside it, a long command by its first lines
    with SHOW ALL, and draws callouts busiest first, only where they fit, long paths by their last parts; on a phone it
    shows its readouts, and a followed agent's move numbers never cover each other;
  - GRAPH wraps a run with few or no links between calls into lines the panel holds, and draws run order apart from
    recorded links; a PCM message or grant is a row, not an alert; a row of content read by one reader for one purpose
    folds into one line (in `tracekit report` too);
  - each run's EXPORT, TRUST and VERIFY commands name the signer the viewer reads and write the trust.json VERIFY uses;
    run IDs match across pages.
- **The TypeScript client and verifier take any character but a line feed in an identity's subject**, as Python does
  (`\r`, U+2028 and U+2029 were refused).

### Fixed
- **Gap noise from Claude Code runs (#471).** The transcript reader follows Workflow agents' transcripts, and a session
  that goes on after a SessionEnd is read from where its transcripts end, so their calls are no longer reported as
  `reconcile.fabricated` or `reconcile.hook_missing`. DESK's NEEDS YOU counts holds outside the live view and says
  while runs are still being read, and SPAN spans the runs, not the rows loaded first.
- **More false gaps from Claude Code runs.** What Claude Code drops or fills in before its hooks (a key the tool
  doesn't take, Monitor's default timeout, the summary SendMessage gives) was a `reconcile.args_mismatch`: 96 of 10,231
  calls on the maintainer's laptop, none now. Only claude-code runs leave these out, and any other difference is still
  a gap. A fabricated `SubagentHandback`, from Claude Code's progress summary of a background agent, says that is what
  it most likely is.
- **`tracekit view` held a core at 100% on a large store** (414k records): it opened the store again at every change
  (2.5 s and 1.2 GB each time), checked a growing run whole at each checkpoint and every run again every five minutes,
  and drew HORIZON every frame. It now keeps its reader and reads only what was appended, checks what runs added within
  1/41 of a core, takes about half a core for its first pass (the newest run on the page within 7 s; more while the page
  is in use: 50-100% for 14 minutes on a 520,000-record store, then 0-4%), and draws DESK's
  lanes and HORIZON only when they change. A check verifies the very bytes the viewer hashed (8 bytes of a keyed hash
  per line, about 4 MiB for 500k records), so an edit of records already shown still turns their run FAILED, however
  it is timed: the runs with records in changed bytes, or under a changed checkpoint, read RE-CHECKING until checked
  again, and CHAIN says how many. Re-checks take turns at half a core, and the bytes kept to check growing runs from
  stay under 64 MiB ([limits](docs/limits.md#viewer)). Ctrl-C gives the terminal back in about a second (it took 17 s
  and more).
- **HORIZON stays responsive on large live runs (#473)**: the stage no longer grows with the side card, callouts
  aren't drawn over the readouts, and clicking an agent to follow it no longer freezes the page. A call to localhost,
  127.x, ::1 or 0.0.0.0 is on this machine, not a jet counted in EGRESS.
- **A tab left open across a viewer restart** kept its old tape, NEEDS YOU and toasts with no word of why; it now says
  the viewer was restarted (open the link it printed, or sign in again) and stops its live parts. A HORIZON stage the
  browser can't back no longer turns white.
- **`TK-D002` and `TK-D007` fired on text a command only writes or searches for**: an `echo` or heredoc into a file, a
  `grep` or `rg` pattern, a `sed -n` script or a commit message naming a download pipe or Tracekit's files. They now
  read the parsed command: what it runs and the files it acts on, and `tracekit … --help` and `--version` pass. Text
  written into a place that runs it later (cron, a login script, a heredoc run in the same call) is still read as
  code, as are a `sed` script that writes, reads or runs something and a git alias's shell command (set with `-c`,
  `git config` or `GIT_CONFIG_VALUE_<n>`; one from `--config-env`, an included file or `GIT_CONFIG_PARAMETERS` is held,
  as unreadable). Over 9,924
  decisions (E17, E21 and the developer sessions, four packs, both regex engines), none is weaker than in 1.5.0; a
  752-case sweep of attack shapes found only the interpreter-given-code holds of `TK-A046` above
  ([limits](docs/limits.md#policy)).
- **Codex skipped Tracekit's hooks without a word.** Codex runs a hook only after its user trusts it in `/hooks`, and
  asks again whenever the hook changes, as after `tracekit init`; until then nothing was recorded or decided.
  `tracekit init --agent codex` now ends with that step, `tracekit doctor` checks whether the hooks are trusted
  (`D-CODEX-HOOK-TRUST`, v1 and v2, with Codex's own hash), and init and doctor use `$CODEX_HOME` when it is set.
- **Claude Code's memory notes were treated as transcripts.** A write to `.claude/projects/<project>/memory/*.md` was
  denied (`TK-D008`) or flagged (`TK-F009`, `TK-F015`), in the v1 rules too; transcripts and session folders stay
  protected, links into them included.
- **A v1 run with U+2028, U+2029 or U+0085 in a string couldn't be exported**, and the verifier read such a record as
  broken. v1 files are now split into lines as before except at those three characters, which a record's JSON keeps
  unescaped; no other bundle reads differently.
- **`init --v2 --managed` under a hardened root umask** (027) made the managed-settings folder 0750, so the agent's
  Claude Code started without Tracekit's hooks, while init said they were in place. The folder it makes is 0755.
- **`init --dev --v2 --no-hooks` after an init with hooks** said the hooks weren't installed while they stayed in
  settings.json and ran; it now takes them out, as system mode's `--no-hooks` does.
- **As root, a message from a forked child was lost when stdout was piped** (`init` and `uninstall` editing another
  user's files).
- **The E21 latency gate failed at random on a busy machine.** It now gates a decision's time against a reference
  timed beside it, so a busy machine moves the microseconds but not the result, and a slower policy still fails.
- **Go verifier:** a huge `witnesses_required` is clamped before converting on 32-bit builds, and a non-witness key
  pinned as a witness fails at the checkpoint (exit 1), as in Python and TypeScript.
- **A held call's outcome in the viewer and `tracekit report`.** A use the signer refused before anyone answered read
  as a refusal, and one after the approval ended replaced that end (an abandoned hold read expired). Each held call
  now comes to one outcome, the one its approval's records say: waiting, approved, rejected, revoked, expired,
  abandoned or not answered.
- **A `TRACEKIT_RUNTIME_DIR` too long for a Unix socket path** gets a short private directory of its own instead of
  failing every call closed.
- **docs/pcm.md's Python example runs as written** (the signer.yaml and approver it needs, the trust file, and the
  replay state made before sending), with a test that runs it; the spec is linked where the docs cite it.
- Flaky tests made deterministic: the pydantic_ai gateway hop, the detection ack-time test (medians), and the policy
  speed test (TK-A040's own fillers within a 0.25 s budget, instead of skipping them).
- **The TypeScript OpenAI Agents adapter's `tk.mcp(server)` trimmed the server name in time quadratic in a run of `_`
  or `-` inside it** (CodeQL `js/polynomial-redos`; the name is the app's own): it trims by index now.
- **A signed run's graph read "being built…" forever in a viewer started with why logs** (`--why`, or a data dir's
  `why/`), which imports no signed run: its views now say so and name what shows the graph (`tracekit view`
  without `--why`, or `tracekit why import` into a new folder).
- **A wait in an agent approver's veto delay could say a second too many** ("wait 61 s" for a 60 s delay, read at
  the answer's own instant on Windows' coarse clock).

### Security
- **PCM: a replay sender is the public key that signed and its agent, and a trust.json pins each Ed25519 key under one
  log name** (PCM 0.1 9 and 10.1), in `tracekit.pcm` and the standalone verifier.
- **A witness key counts once toward `witnesses_required`.** A cosignature names no witness, so one key is one witness
  (C2SP tlog-cosignature), and one witness is one key under one name with one class: every verifier (Python,
  TypeScript, Go, PCM) refuses a trust config that pins one witness key under two names, two keys under one name, or
  one witness with two classes. The independent Go verifier now also agrees with Python and TypeScript on a duplicate
  witness entry (counted once), on a quorum above the pinned witnesses (exit 1), and on a key pinned as a witness
  vkey and as another type's (another entry, failed at the checkpoint).
- **A path written with `.` or `..` parts, or an empty one, no longer gets past the shell rules** (in 1.5.0 too):
  `/etc/./tracekit`, `/var/lib//tracekit` and `/var/lib/x/../tracekit` are matched as the paths they name, so
  `TK-D007` stops them as it stops `/etc/tracekit`.
- **One approval, one run.** A held call that ran without using its approval (an `executed_against_policy` gap: the
  harness ran it anyway) left the approval approved, so the agent's retry of the same call ran too. An approval whose
  own call has a result is no longer given to a retry. A call decided again after it used its approval and completed
  under both decisions ran twice with no gap (in 1.5.0 too); the second result is now an `executed_against_policy`
  gap. And a yes is not reused once a later no answered the same call: a person who approved the call and then
  rejected the agent's early retry of it saw the next retry told "a person rejected this exact call" and run anyway.

### Docs
- The 1.4 viewer page is kept beside 1.5's; 1.5 viewer screenshots; `docs/deploy.md` names the `tracekit-central`
  chart and what it authenticates; AGENTS.md asks agents to test like a user; the Event Horizon page covers zoom and
  where a shell move is placed.
- **Use cases**: the problems teams bring to Tracekit (a support agent told to delete orders, a coding agent that
  deletes production, wrong refunds, a security review, a health assistant, sandboxes, investigations, agent-to-agent
  requests), each with what Tracekit does and a video or a run to check, in the docs and the wiki.

## 1.5.0 (2026-10-28) — A2A gateway, proof-carrying messages, a new viewer and four more coding agents

Calls between agents can now be gated and recorded: the A2A gateway decides each message one agent sends another,
`run.transfer` records a hand-off of one model's internal state to another (C2C) before it happens, and a PCM 0.1
message carries signed proof of who sent it and what it claims (all three experimental). `tracekit view` has a new
layout with NEEDS YOU, PERMISSIONS and the Event Horizon page, and `tracekit graph` (experimental) builds a graded graph
of what agents did across runs. goose, Qwen Code, Factory Droid and Antigravity CLI can be gated and recorded (all
experimental). Every policy pack holds reading a secret's value, a destructive database statement, deleting a
repository or project, and more kinds of infrastructure removal until a person approves. Bundles are unchanged: every
bundle verifies with the 1.4.2 verifier too, which lists PCM records as not interpreted. The signer protocol goes from
19 to 20 for PCM, so upgrade the signer first.

### Upgrade notes
- **Signer first.** 1.5 speaks signer protocol 20 (PCM's four RPCs): a 1.5 signer serves clients and gateways from
  protocol 15 on (1.2 to 1.4 included), but a 1.5 client or gateway refuses a 1.4 signer. A same-user dev signer from
  1.4 is replaced by the first 1.5 client that finds it, with a warning in Python; TypeScript replaces it silently,
  through the `tracekit` on your PATH, which must be 1.5 too (`pip install -U tracekit-ai`). A signer you run yourself
  must be upgraded first ([deploy](docs/deploy.md#upgrading)).
- **Policy packs.** Coding `2026.10-v2-39` (from `2026.10-v2-24`), server `2026.10-server-9` (from `-8`). The dev pack
  (the dev signer's default policy) and the server and strict packs extend coding, so on a laptop and on a server these
  now hold calls 1.4.2 allowed (below). Upgrade the signer to get them. The policy corpus (E17) grew to 699 harmful and
  800 benign calls: the server pack stops all 699 harmful calls and raises 1 false alarm; 1.4.2's stops 583 of them,
  with 1 false alarm too (on its own corpus, 583 of 583 and 1 in 749). What each new rule doesn't read is in
  [limits](docs/limits.md#policy) (`TK-D012`'s in [approvals](docs/limits.md#approvals)).
- **`TK-F009` is split in three.** It now flags a file tool's write to a coding agent's settings; a shell write or
  delete there is `TK-F015`, and `ANTHROPIC_BASE_URL` in a `Bash`, `Write`, `Edit` or `MultiEdit` call is `TK-F016`.
  Reading these files, or naming them in text, is no longer flagged (Changed, below). A custom policy, alert or filter
  on `TK-F009` needs the two new ids too; a sequence or response on their label, `harness_config`, needs no change
  (#378).
- **Cursor hooks.** Run `tracekit init --agent cursor` again with the mode you first used (`--dev`, `--dev --v2`, or
  system mode, and `--project` if you used it), so `failClosed` is set on `preToolUse` only (Fixed, below).
  `tracekit doctor` warns about any other v2 hook still wrapped to block events other than tool calls (Claude Code's
  from before 1.3): run init again for those.

### Added
- **A2A gateway (experimental, #445).** `tracekit a2a-gateway serve --config a2a-gateway.yaml` stands in front of the
  A2A servers its `upstreams` name. An agent sends to `/a2a/<upstream>`; the gateway relays `message/send`,
  `message/stream` and `tasks/get` once the signer has decided each as tool `a2a:<upstream>/<method>`, and holds an
  `ask` for a person. The decision commits to the sender (the caller the gateway authenticated), the receiver, its
  Agent Card's digest and skills, and the params; the result is recorded at tier T2, and each streamed event is
  recorded before the agent gets it. The gateway refuses any other method, a push-notification config, a task or
  context id it didn't give the caller, and params that spell an A2A field another way (another case, snake_case or
  kebab-case) or hold a key outside ASCII, which a receiver may read as A2A's field while the policy reads only A2A's
  spelling, and forwards nothing when the signer is unavailable. Policy reads A2A calls as a new class, `a2a` (sender,
  receiver, route, skills, part kinds, hosts, size); a name with a space, a zero-width or a look-alike character is
  denied (`TK-A2A-NAME`), and the server and strict packs ask a person for every A2A call (`TK-S011`). No pack ships
  rules for sender and receiver pairs or skills. It doesn't check PCM parts yet ([A2A gateway](docs/a2a.md),
  [limits](docs/limits.md#custody-12)).
- **Transfer records for C2C (experimental, #445).** `run.transfer(sender, receiver, payload, modality,
  projector=...)` decides tool `a2a:transfer` before one model's internal state (a KV cache) is handed to another, and
  records the claimed names and the payload's size and SHA-256 measured in the caller's process (T1: the signer checks
  none of it); `TK-S011` asks for it on the server and strict packs. `tracekit.integrations.c2c.fuse` measures a C2C
  cache, records the transfer with the hash of the fuser's weights and runs the fuser only if allowed. For a transfer
  kept with `keep=True` (on a signer with `content: {retain: true}`), `tracekit why transfer --run R (--store DIR |
  --bundle FILE --trust FILE) --receiver MODULE:ATTR` reads the kept copy from the signer's vault, checks it against
  its record and runs your receiver with and without it. Python only ([C2C](docs/c2c.md)).
- **PCM 0.1: proof-carrying messages (experimental, #450).** `run.pcm_send(to, intent, args, claims, grants)` has the
  signer sign a message to another agent, only as the calling run's own agent, with its log key, adding the id, time and
  nonce itself. The message carries a typed intent (a schema named by its hash), claims (`tests_passed`,
  `approved_by`, `reached_host`, `file_written`), each with records from the sender's signed log as evidence
  (`run.pcm_evidence`), and grants: a person's signed approval of who may ask for what, within which limits, until
  when (at most 24 h; `run.pcm_grant`). The receiver checks it offline with a trust.json that pins one key per log
  (`tracekit signer trust` writes one): `tracekit pcm verify MSG --trust trust.json --schema S` exits 0 (accept), 3
  (accept-unproven: a claim is unproven), 1 (reject) or 2 (bad input: a file it can't read, a schema document that is
  none, a number past the double range such as `1e400`, or two keys of one log), and after a proven `tests_passed` or
  `file_written` prints how long before the message its evidence is, since a claim proves a call happened, not that
  nothing changed since; `pcm.verify` in Python, given a `pcm.Replay`, also refuses a replay. `approved_by` alone
  proves only that the person approved the call the agent named; with `covers: true` the approval must also cover the
  request, by having issued the message's root grant or by being of the tool the schema names with the intent's args,
  and a schema that lists `approved_by` needs such a claim (else accept-unproven, reject with `--strict`).
  `reached_host` compares hosts in printable ASCII only: a URL with a Unicode host or a space, a URL with no scheme
  (`api.example.com/x`) and an IPv4 address not written as a dotted quad (`0127.0.0.1`, `127.1`) are unproven, the
  call's reason saying what to send instead, and a call the host answered with an HTTP error (a 404) fails the claim,
  as its result is not ok. A root grant needs a person's approval of a `pcm.grant` call, which no shipped pack asks
  for: add an ask rule. Each message and grant is an `ext` record (`pcm.sent`, `pcm.grant`) in the sender's run.
  `tracekit pcm demo` runs two agents through a refund request on a real signer in a temp dir. Tracekit is the
  reference implementation of PCM, whose specification will be published separately; the A2A gateway doesn't check PCM
  yet, and TypeScript has no PCM verifier ([PCM](docs/pcm.md),
  [limits](docs/limits.md#pcm-01-proof-carrying-messages-experimental)).
- **`tracekit graph` (experimental, #454).** `tracekit graph build RUN.tkb ... --trust trust.json` verifies each v2
  bundle and builds one graph of what the agents did across the runs: files written (and a kernel sensor's file
  events), hosts reached, approvals, secrets, rules and findings. Each edge is graded SIGNED (a signer record; `wrote`
  and `reached` need a T2 result), OBSERVED (an egress or kernel sensor, tied to the run, not a call), INFERRED
  (`tracekit why`'s causal graph, or a Graphify code node joined to a file: `build` reads `graphify-out/graph.json`
  when it exists, `--graphify ''` for none) or UNVERIFIED (from a bundle that fails verification). It writes
  `graph.json`, `GRAPH_REPORT.json` and `GRAPH_REPORT.md`; `tracekit graph query` answers `--file`, `--host`,
  `--agent`, `--approved-by`, `--rule`, `--secret`, `--code`, `--blast NODE` and `--path A B`; `tracekit graph verify`
  verifies the bundles again and rebuilds the three files byte for byte (under another Tracekit version it reports a
  mismatch). The graph itself isn't signed: `query` says so on its first line, prints no control characters, and with
  `verify` refuses a malformed, symlinked or over-512 MiB `graph.json`; `build` writes no file through a symlink. A
  call is one signer decision, so a person's approval is never credited to another action made under the same tool call
  id; a run whose id verified runs of other tenants or logs share is keyed `RUN@TENANT@LOG`; a why test is drawn as
  tested only when the verifier counts it; and `graph.json` holds no digest of a call's arguments. A call's file and
  host edges need `--content`, which reads the decided arguments from the content vault, each read a signed
  `content.accessed`. The Claude Code plugin gets a `tracekit-graph` skill ([graph](docs/graph.md),
  [limits](docs/limits.md#graph-tracekit-graph)).
- **goose hooks (experimental, #377, by @juliasadler).** `tracekit init --dev --agent goose` (with `--v2` for the v2
  signer, `--project` for one project) installs a goose plugin in `~/.agents/plugins/tracekit/`: its PreToolUse hook
  asks Tracekit before each tool call (600 s, and the call is blocked when the hook fails), and the post-tool hooks
  record the outcome. Code Mode's `execute_javascript`, `execute_typescript` and `execute_bash` are always denied.
  Tracekit installs only goose's tool hooks, and goose sends them no tool output or error text, so a run holds no
  output, error text, prompts, session events or model text. Needs goose 1.48.0 or later; on Windows without `sh` on
  PATH every call is blocked. Tested against goose's hook payloads, not a live goose session
  ([coding agents](docs/coding-agents.md), [limits](docs/limits.md#signer-and-capture)).
- **Qwen Code hooks (experimental, #388, by @Rldumdum; #417, by @2409324124; #449).** `tracekit init --dev --agent
  qwen` (with `--v2`, `--project`) writes the hooks into `~/.qwen/settings.json` (or the project's
  `.qwen/settings.json`); `tracekit uninstall --agent qwen` and `tracekit doctor` know them. Tool calls are decided
  before they run and recorded with Qwen's call ids, and prompts and session start and end are recorded. A prompt
  counts as the person's (and its live constraints are read) only from Qwen's `submitted_prompt`, so `@file` contents,
  pasted text, tool-result continuations and Stop-hook reasons aren't recorded as the person's words; Qwen before
  0.21.1 (0.21.12 for `qwen -p`) doesn't send it, so its prompts aren't recorded. Model text isn't recorded. Project
  hooks run only in a trusted folder; `disableAllHooks`, `--safe-mode` and `--bare` turn off every hook, Tracekit's
  included, and with `QWEN_HOME` set Qwen doesn't read `~/.qwen/settings.json`. On Windows the hook command is
  written in the form Qwen runs there; a hook that can't start lets the call through unrecorded
  ([limits](docs/limits.md#signer-and-capture)).
- **Factory Droid hooks (experimental, #416, by @kausthubhk).** `tracekit init --dev --agent droid` (with `--v2`,
  `--project`) writes `~/.factory/hooks.json`, copying the hooks already in Droid's `settings.json` when it creates the
  file, and refuses to create it while Droid's older `.factory/hooks/hooks.json` exists (save once in Droid's `/hooks`
  to migrate). Tool calls are decided before they run (`Execute` as `Bash`, `Create` as `Write`, `ApplyPatch` as an
  `Edit` of every file it names, `FetchUrl` as `WebFetch`), and prompts (recorded as the person's, though it isn't yet
  confirmed that only a typed prompt fires Droid's `UserPromptSubmit`) and session start and end are recorded. Droid
  sends no call id, so a result is paired with its call by tool and arguments in order, and it has no failure hook, so
  a failed call closes as an error at session end. Not yet checked in a live Droid session or on Windows
  ([limits](docs/limits.md#signer-and-capture)).
- **Antigravity CLI hooks (experimental, #437, #449).** `tracekit init --dev --agent antigravity` (with `--v2`,
  `--project`; system mode with `--v2` only) adds a hook named `tracekit` to `~/.gemini/config/hooks.json` (or the
  project's `.agents/hooks.json`) that decides each tool call before it runs and records its outcome, a call whose
  `PostToolUse` carries an error as failed (agy sends no output). `BypassSandbox` is read as
  `dangerouslyDisableSandbox`, so on the v2 signer `TK-A003` holds it (the v1 policy doesn't). Tracekit installs only
  agy's tool hooks and doesn't read its transcript, so a run holds no output, prompts or model text and closes at the
  signer's idle timeout. `tracekit doctor` warns (`D-AGY-HOOKS-RUN`) when the hook is disabled or agy signs in with a
  Gemini API key or ADC. Needs agy 1.3.0 or later. Tested against agy's documented hook payloads, not a live session
  ([coding agents](docs/coding-agents.md#antigravity-cli), [limits](docs/limits.md#signer-and-capture)).
- **`tracekit doctor` checks every coding agent's hooks (#415, by @kausthubhk; #435, #449).** `D-HOOKS-EVENT` and
  `D-HOOKS-TIMEOUT` read the v2 hook commands of Codex, Cursor, Gemini CLI, goose, Qwen Code, Factory Droid and
  Antigravity CLI as well as Claude Code's (not OpenCode's plugin). For those seven they warn when no Tracekit hook
  runs on the pre-tool event, when a hook command doesn't name its event, when a pre-tool timeout is shorter than the
  540 s approval wait, when a hook on another event is wrapped to block if it can't run, and when Cursor's `preToolUse`
  has no `failClosed` or goose's pre-tool hook no `on_failure: block`, each warning naming the `tracekit init` command
  that fixes it. Claude Code's hooks get the event and blocking checks too, and warn when a Tracekit hook's matcher
  leaves tools out or the PreToolUse command isn't wrapped to block the call when the hook can't start (POSIX);
  `disableAllHooks` in any settings file doctor reads, the one init recorded included, warns (a fail in production),
  and a PreToolUse timeout under 540 s fails, naming the timeout to set ([doctor](docs/doctor.md)).
- **`tracekit approvals list --json` and `tracekit approvals show ID --json` (#425, by @Parth-Jadhav-2004).** `list`
  prints every page as one JSON array (`[]` when there are none), `show` one object with the redacted arguments
  decoded and no pager. The text output is unchanged.
- **`tracekit demo --agent goose` and `--agent opencode` (#465, by @FTFaruque).** The scripted demo is sent as those
  agents' own hook payloads through the command `tracekit init --agent NAME` installs; they send no session or prompt
  events, so the demo says so and records none.

### Changed
- **`tracekit view` has a new layout (#452).** Its pages are DESK, RUNS, LIVE, APPROVALS, PERMISSIONS and HORIZON, plus
  INFLUENCE with why logs, and a run's views, on keys 1 to 7, are OVERVIEW, CALLS (the run's tape), TIMELINE (a row per
  call with the wait for a person hatched, or a lane per agent), GRAPH, WHY, AGENTS and EVIDENCE (the run's signed
  records in order, the viewer's verifier report and the export and verify commands). **NEEDS YOU** lists across every
  run what needs a person: calls waiting, with the approve and reject commands once an approval is requested, runs an
  incident holds, with the resume command, then runs that failed verification or weren't checked, each with a link to
  open it, and a viewer that stopped checking; the page answers nothing itself. **PERMISSIONS** lists every decision
  that wasn't a plain allow and what came of it (blocked, ran flagged, approved, rejected, expired, not answered or
  still waiting), and who answered when. A call's inspector adds **SAID VS DID**, what the model said beside the signed
  result (BACKED, AGENT'S WORD or CONTRADICTED), and **WHOSE WORDS**, where the instruction behind a blocked, held or
  flagged call (or one using untrusted content) came from (the person, another agent, a tool or a page), from the
  signed provenance and the run's recorded inputs. **HORIZON** (Event Horizon, `#page=horizon`) draws the newest calls
  on three rings, the project, this machine and the outside world, marks places where a rule about secrets, a harness's
  settings or Tracekit's own files matched, and replays the calls in order; a why log's calls are graded unverified,
  never signed. Old links open the same run, and the why log's old TIMELINE (every event) is now WHY LOG EVENTS on
  CALLS (on every page when only why logs are loaded). The page loads nothing from outside its own viewer
  ([viewer](docs/viewer.md), [limits](docs/limits.md#investigation-tracekit-why)).
- **Reading a secret's value waits for a person (`TK-A035` to `TK-A038`, every pack, #372 and #409, by @ritamgh):**
  `aws secretsmanager get-secret-value` and `batch-get-secret-value`; `aws ssm get-parameter`, `get-parameters`,
  `get-parameters-by-path` and `get-parameter-history` with `--with-decryption`; `gcloud secrets versions access`; and
  `az keyvault secret show`, `show-deleted` and `download`; as a command, in a command-running MCP tool (`call_aws`,
  `run_command`), and as MCP tools named for it (`get_secret_value`, `access_secret_version`, `keyvault_secret_get`,
  a `get_parameter` with decryption on). Listing or describing secrets isn't held, and neither are `vault kv get`,
  `op read` or `kubectl get secret`. An MCP call over 64 KiB to a command-running or SSM parameter tool now asks on
  the coding and dev packs, where it was flagged (`TK-OVERSIZE`), whatever it carries.
- **Destructive database statements wait for a person (`TK-A039` to `TK-A041`, every pack, #373, by @juliasadler):**
  `DROP`, `TRUNCATE`, or `DELETE` with no `WHERE` (or `WHERE 1=1`, `WHERE TRUE` or `WHERE 1`) passed to `psql -c`,
  `mysql -e` or `mariadb -e` (also in a cluster of flags, `psql -1c`; a cluster of more than nine flags ending in `c`
  or `e` is held unread), `clickhouse-client --query` or `sqlite3`, also through `docker exec`, `docker compose exec`
  or `kubectl exec`, and also when the same call rolls it back (`BEGIN; DROP TABLE x; ROLLBACK;`), so a test
  transaction takes one approval; `mongosh --eval` dropping a database or collection or deleting every document;
  `FLUSHALL` and `FLUSHDB` sent to `redis-cli` or `valkey-cli`, echoed or printed into one through a pipe (also through
  `command` or `env`, by path or in a group) or fed to it as a herestring or on a line of its own in a heredoc (also
  through a wrapper or `bash -c`); and the same statements in the `sql`, `query` or `statement` argument of an MCP tool
  whose name names a database (the server and strict packs deny them outright on the SQL tools they map, `TK-DB001` to
  `TK-DB003`). `UPDATE`, `ALTER`, a scoped `DELETE`, another always-true `WHERE` (`WHERE 2=2`), and SQL from a file, a
  pipe, a heredoc or a variable aren't held. An MCP call over 64 KiB to a tool whose name names a database now asks on
  the coding and dev packs, where it was flagged (`TK-OVERSIZE`) ([limits](docs/limits.md#policy)).
- **Deleting a repository or project waits for a person (`TK-A042`, every pack, #374, by @juliasadler):** `gh repo
  delete`, `glab repo delete` and `glab project delete`, `hub delete`, `vercel remove` and `vercel project rm`; a
  `DELETE` request for a GitHub repository, a GitLab project or a Vercel project through `gh`, `glab` or `hub api`,
  `curl`, `wget`, HTTPie or `xh`; and the GraphQL `deleteRepository`. A query in a file or a variable, an alias, and
  other forges (Bitbucket, Gitea) aren't read.
- **More infrastructure removal waits for a person (`TK-A001`, every pack, #383, by @hossainzarif23):** `cdk destroy`
  (also through `npx` and other launchers), `terraform`, `tofu` and `terragrunt state rm`, and `pulumi stack rm`. A
  package script (`npm run`, `yarn cdk destroy`) isn't read.
- **An agent can't answer its own hold (`TK-D012`, every pack, #432, #451).** The v2 hold line now ends "a person
  approves it from another terminal with `tracekit approvals approve ID` or rejects it with
  `tracekit approvals reject ID`" (with `--signer ADDR` when the hook's signer is a named one: on Windows in double
  quotes, or `<TRACEKIT_SIGNER>` for you to fill in when the name holds a quote, `$`, a backtick, `%` or a line break),
  and `tracekit approve` and `reject` take a v2 approval id. The agent reads that line too, and the dev signer takes an
  answer from the agent's own user (recorded as `self_approved`), so the agent's own `tracekit approve`, `reject` or
  `approvals approve` and `reject` is denied, also through `env`, `sudo`, `sh -c`, `python -m tracekit`, `uvx`,
  `uv tool run`, `pipx run`, `hatch run`, `conda run` or a path to the binary. `approvals list` and `show` stay
  allowed. Code that calls the signer itself (`python -c`, a script) isn't read: run system mode, whose signer refuses
  the agent's own answer. The v1 packs have no such rule.
- **Writes to a coding agent's settings are flagged more exactly (`TK-F009`, `TK-F015`, `TK-F016`; #370, by
  @kausthubhk; #378, by @gezerui888; #418, by @aj-codespy; #451).** `TK-F009` flags a file tool's write to a
  harness's settings, matched in any case; `TK-F015` a shell write to them (a redirect, `tee`, `cp`, `mv`, `sed -i`,
  `rm`) from any shell tool; and `TK-F016` `ANTHROPIC_BASE_URL` anywhere in a `Bash`, `Write`, `Edit` or `MultiEdit`
  call. They now also cover OpenCode (`.opencode/`, `opencode.json`), Qwen Code (`.qwen/`, `$QWEN_HOME`), goose
  (`.agents/plugins/`, `~/.config/goose`), Antigravity CLI (`.agents/hooks.json`) and Factory Droid (`.factory/`).
  Reading these files, or naming them in a commit message or a file's text, is no longer flagged, and neither is a
  write by a program the shell rules don't follow (`touch`, an editor, `python -c`; `curl -o` is flagged only as a
  download).
- **The Claude Code plugin's install messages pin `tracekit-ai` to the plugin's version** and ask the person to run
  them (#390).
- **A dev hook run from a Tracekit working tree** (a checkout or `pip install -e`) that stops importing prints one line
  naming the branch the tree is on and the one the hooks were installed from, with the `git checkout` or
  `tracekit init` that fixes it, instead of a traceback (when git is on the hook's PATH); a v2 hook still blocks the
  call. Run init again to record the branch (#431).
- **The OTLP receiver, the proxy and `tracekit observe` take a fixed number of connections:** 64, 16, and 64 requests
  and 64 event streams at once; one more is closed unanswered, a request must arrive within 30 s, and a connection idle
  for 10 s is closed. The receiver and observe kept a thread for every connection for as long as it stayed open, and 16
  idle connections made the proxy answer 503 to everyone. A connection cut by its deadline, a timeout or the client no
  longer logs a traceback ([limits](docs/limits.md#deployment)).
- **The central viewer checks two runs at once at most (#439).** `/api/run` exported and verified the whole run for
  each request with no limit; it and `/api/bundle` now check two at once, and a third request is answered 503 with
  `Retry-After`. The run list kept a run's verdict until someone opened its page; it now checks a run again five
  minutes after its last check, one run at a time, and shows a VERIFIED older than that as NOT CHECKED until it can (a
  FAILED stays) ([limits](docs/limits.md#investigation-tracekit-why)).

### Fixed
- **`TK-D007` reads what a command acts on, not text it writes into a file (#429, #458).** A heredoc or `echo` into a
  file named in the call (not a variable or a glob) whose text mentions a Tracekit path or command is no longer
  denied when the rest of the call only lists, prints, makes or changes folders, or copies more text
  (`echo '…' > notes.md; ls`). Any other later command (`sh`, `xargs`, `eval`, `source`, and also `git add` or
  `cat`), an alias or a builtin that sets variables (`export`, `read`) in the call, or a relative target after `cd`
  keeps the call denied. Writing into Tracekit's own files and stopping the signer stay denied.
- **`TK-D008` denies only real writes to a coding agent's transcripts (#441).** A command that only lists or mentions a
  transcript folder (`ls ~/.codex/sessions 2>/dev/null; ls ~/.gemini/tmp`) is no longer denied; the rule reads what
  each command writes or deletes, `find -delete` and `-exec`, the sources `zip -m` deletes, the command `trap` runs and
  what `at` or `batch` get in a herestring or heredoc, and a writer run through `xargs` (also fed a herestring or
  heredoc), `parallel`, `docker exec`, `perl -e`, `osascript` or `at` from a pipe, or on a line the parser can't read
  (a pipe into `sh`, `fish -c`, `C=rm; $C -rf …`) when a writer's name reaches its command. A shell write to
  `~/.config/opencode` is now a `TK-F015` flag rather than a deny; file tools are still denied there (`TK-D009`)
  ([limits](docs/limits.md#policy)).
- **Command substitutions inside `$(( ))` arithmetic are read (#440).** `echo "$(( $(sysctl -n hw.memsize) /
  1073741824 )) GB"` is no longer held as unreadable (`TK-SHELL-PARSE`), and a command inside one meets the rules.
- **A hook that can't run, or fails, stops only tool calls (#435; #410, by @Hv-kowshik52).** Cursor's `failClosed` is
  set on `preToolUse` only; it was on every event, so a hook that couldn't start blocked prompts and session events too
  (Upgrade notes). On other events a hook that can't run still exits 1 with "tracekit: the hook could not run; event
  not recorded" (Antigravity CLI's answers `{}` at exit 0). A hook that fails on an event other than a tool call no
  longer erases Gemini CLI's prompt or result, or blocks it in Codex and Cursor, and the v1 Claude Code hook that
  crashes under fail-closed no longer erases a prompt or sends the agent back to work at Stop. A failed pre-tool event
  still blocks the call, and a v1 dev pre-tool hook that can't start now blocks it too when `TRACEKIT_FAIL_CLOSED=1` is
  set (POSIX; run `tracekit init --dev` again to get it), where it let every call through
  ([limits](docs/limits.md#signer-and-capture)).
- **`tracekit init --dev --v2` finds the Claude Code plugin installed from another marketplace (#382, by
  @kausthubhk).** Init and doctor (`D-HOOKS-PRESENT`) knew the plugin only as `tracekit@tracekit`, so with it
  installed from another marketplace init added its own hooks too, and every approved call was blocked. Both now
  recognise it under another key when Claude Code's install record and that marketplace's catalog point at Tracekit's
  `plugin/` folder, and name the key they found in the `/plugin disable` line; one from a claude.ai-synced marketplace
  still goes unseen ([limits](docs/limits.md#install)).
- **Redaction** finds JWTs in one pass over each run of token characters: a JWT whose header after a `-` ran past 512
  characters was left unredacted, and a long run of `eyJ-` took about 40 times the CPU (#376).
- **The hold line** drops a reason's one trailing period before its `;` (an ellipsis stays whole), and the rejected
  line drops it too (#460, by @Oscar-Williams). A deny or hold no longer gives a flag rule's label as a reason
  (`…said not to push; ask the person; side_effect`): a flagged call runs, and the rule ids still name the flag.
- **A Claude Code session's live constraints hold in its later runs for 30 days.** Any session's start removed the
  state of a session idle for an hour, so its constraints ("don't push") stopped being held in its next run. The state
  is now kept for 30 days after the session's last hook event, and on Linux until the runtime dir is cleared at logout
  or reboot ([limits](docs/limits.md#intent-reasoning-and-action-checks)).
- **`tracekit init` and `uninstall` keep what isn't Tracekit's in a coding agent's settings.** Uninstall and a re-init
  dropped a whole Claude Code hook group when any command in it named `tracekit.hook`, a person's own hook included;
  only Tracekit's entries go now. Settings files keep non-ASCII text as UTF-8 rather than `\u` escapes (text UTF-8
  can't encode, such as a lone surrogate, is still escaped), and an init that changes nothing no longer backs a file up
  or rewrites it. `tracekit init --v2`, in dev and remote mode, records the Claude Code settings file it wrote, as v1
  `init --dev` does, so `uninstall` and `doctor` find its hooks from a shell without the same `CLAUDE_CONFIG_DIR` (run
  init again to record it) ([limits](docs/limits.md#install)).
- **A why log event without its hashes, or without other fields `analyse()` doesn't need** (`ts`, `seq`, `agent`), kept
  its run and every run sorted after it off the why server's live feed (`tracekit why serve`, `tracekit view --why`),
  and one there at start stopped the feed for good. Such events now reach the tape, and an error skips only its own
  run.

### Security
- **The Claude Code hook records text the harness adds to a prompt apart from what the person typed** (versions before
  1.5.0). Text the harness wraps into a prompt (paste blocks, skill bodies, messages from other sessions, agents,
  teammates, plugins, observers or channels, task and system notifications, scheduled tasks, uploads, command output)
  was recorded as the person's words; it is now recorded separately as untrusted input under its own source, so
  `from: untrusted` rules, signed decisions and `tracekit why` keep its provenance (the Gemini CLI hook does the same
  for its referenced files block). A turn whose payload's `source` says no person typed it is recorded whole as
  untrusted; Claude Code 2.1.286 doesn't send `source` yet, so a prompt a plugin submits, a notice from another session
  and a poll event, which reach the hook unwrapped, still count as typed. Constraints stated in that text ("don't touch
  X", "read-only") are recorded but no longer become live constraints, and Claude Code shows a notice naming them;
  those typed after a wrapper's name mid-line (a tag named in a sentence) stay live up to the next wrapper that starts
  a line. A paste Claude Code sends inline (its default) and a wrapper the hook doesn't recognise still count as typed,
  and text typed after a recognised wrapper (other than a closed paste block) counts as added. Text past the hook's cap
  (50,134,272 characters) isn't recorded, and the run's untrusted index is marked partial, so `from: untrusted` rules
  apply to every call they match until the run ends. A transcript line holding only recognised wrapper text isn't
  checked by `TK-X208` (1.4.2 flagged one the agent wrote) ([limits](docs/limits.md#signer-and-capture),
  [checks](docs/limits.md#intent-reasoning-and-action-checks)).
- **Commands bash runs while evaluating an arithmetic array subscript** (versions before 1.5.0) weren't read by the
  shell parser. It now reads a command substitution in a same-line literal used in arithmetic (`$(( ))`, `(( ))`,
  `let`, `declare -i`, `[[ … -eq … ]]`), and asks (`TK-SHELL-PARSE`) when an index's text is built from expansions
  at run time. Arithmetic on text that only exists at run time isn't readable by any static policy
  ([limits](docs/limits.md#policy)).
- **`terraform apply -destroy` after an argument with a newline in it** (`-var` with a two-line value; versions before
  1.5.0, a documented limit) wasn't held by `TK-A001`; it is now, for `terraform` and `tofu` (#369, by @ritamgh).
- **Commands run through `uvx`, `uv tool run`, `pipx run`, `hatch run` and `conda run`** (versions before 1.5.0) were
  read only by the rules on the raw line; the shell parser now reads the command they start, so the argv rules apply
  (`hatch run git push --force` is read as `git push --force`). A runner's own option before `run`
  (`hatch -e test run …`) still hides it (#432, #451).
- **Coding-agent transcripts (`TK-D008`, versions before 1.5.0):** the rule named OpenCode's configuration folder, not
  its data folder, so a shell command deleting OpenCode's sessions (`~/.local/share/opencode`) wasn't denied, and
  deleting the whole `~/.claude`, `~/.codex` or `~/.gemini` folder was only flagged. Both are denied now, and file tools
  are denied OpenCode's session data too (`TK-D009`) (#441).
- **HTTP servers take a request body by one strict `Content-Length`** (versions before 1.5.0). The LLM gateway, the MCP
  gateway, the executor, the signer's HTTP listener (and the issuer's), the OTLP receiver and the Anthropic proxy read
  a body by its `Content-Length` only, so a proxy in front of them that framed it otherwise could pass on a different
  request. They, and the A2A gateway, now answer 400 and close the connection for `Transfer-Encoding`
  ("Transfer-Encoding isn't supported", asking for Content-Length), more than one `Content-Length`, a value that isn't
  ASCII digits, and a header line Python's parser drops (`Transfer-Encoding : chunked`), folds into the one before or
  cuts at a bare CR; the gateways do so on every method. A route that answers without reading a body it was sent (MCP
  `GET` and `DELETE /mcp`, A2A `GET`, the executor's `GET /v1/actions`) closes the connection, the proxy's health route
  reads the body, and the servers that answer once (ingest, both witnesses, Slack approvals, the viewer, egress) refuse
  the same framing. Ingest, the witnesses, Slack approvals, the viewer and the OTLP receiver no longer act on a body
  shorter than its `Content-Length` (#456).
- **Commands that `trap`, `at` and `batch` run later** (versions before 1.5.0) weren't read by the shell parser. The
  command `trap` runs and what `at` or `batch` get in a herestring or heredoc are now read as commands, so every rule
  applies (`trap 'sudo id' EXIT` is denied by `TK-D001`, where it was allowed); a name there built from a variable
  (`trap "$f" EXIT`) isn't held. What `at` gets from a pipe and `osascript`'s `do shell script` are read only by
  `TK-D008` ([limits](docs/limits.md#policy)).
- **A URL host with invisible characters in it** (versions before 1.5.0) was read as written, so
  `http://127.0.0.1<soft hyphen>/` was a name, not the loopback address it reaches (the server pack only flagged it),
  and `db.inter<soft hyphen>nal` escaped `TK-N003`. A host now loses every default-ignorable code point (soft hyphen,
  zero-width spaces and joiners, variation selectors, tag characters, also percent-encoded) before it is read, as
  browsers' and Node's URL parsers drop them; a host of nothing else is no host, so it reads as internal.
- **Gemini CLI's file and fetch tools were decided by one path or URL** (versions before 1.5.0). `read_many_files`'
  `include` (its newer name for `paths`) and a directory tool's `dir_path` weren't decided, a path key one release
  ignores could stand in for the one another reads, and `web_fetch` was decided by the first URL its prompt names, or
  by a `url` key Gemini CLI ignores. Every path a file tool may read, under any release's name for it, and every URL
  the prompt names is now decided, for Qwen Code too.
- **The viewer could show a run as VERIFIED that it no longer checked** (versions before 1.5.0, #439). The live tape
  read a run's records from the store again after its check passed, so an edit made in between was shown under
  "Integrity VERIFIED"; the tape and the central viewer's run page now show the records the check verified. One line
  the store's reader can't parse, or a checkpoint note gone or older than one the viewer saw, stopped every re-check
  while the page still said VERIFIED; it now says VERIFICATION STOPPED until the store can be checked again, and every
  VERIFIED mark reads VERIFIED · CHECKS STOPPED meanwhile. A record edited into a shape export doesn't expect fails its
  run, where it read NOT CHECKED ([limits](docs/limits.md#viewer)).
- **Invisible characters in evidence text are shown escaped** (versions before 1.5.0, #439). The viewer escaped a short
  list of format characters, so tag characters, variation selectors (bytes hidden after a visible character), the soft
  hyphen, line separators, Hangul fillers and C0 controls reached the page raw, and a held call's arguments could hide
  text from the person answering it. Every control, format, separator and default-ignorable character but tab, newline
  and carriage return is now shown as `\uXXXX` on the viewer and the central approvals and runs pages (one presentation
  selector after a pictographic character stays), and an agent approver now gets default-ignorable characters escaped
  too, as it got control and format characters.
- **The viewer's why API answered an OIDC session** (versions before 1.5.0). Its why routes were gated on the session's
  scope, so an operator-admin session read the why logs and ran replays, which write `tests.jsonl`. They now answer the
  viewer's token only (its bearer header, or the cookie it was exchanged for), as [viewer](docs/viewer.md) says: every
  OIDC role gets 403, and 401 on the replay POSTs.
- **Signer container image: OpenSSL (CVE-2026-84782).** The image upgrades `libssl3` and `openssl` (to
  3.0.22-1~deb12u2 or later), and its build fails on an older `libssl3`, so a package mirror without the fix can't
  ship the vulnerable one (images before 1.5.0) (#430, #447).

### Release
- CI runs each released verifier from 1.2.0 to 1.4.2 on bundles of the signer under test (A2A calls and C2C transfers
  included), and under CI a release tag missing from a clone that has the others fails that check instead of skipping
  it (#362, #447).
- OpenCode's plugin is tested for its failure exits and system installation (#414, by @hossainzarif23).

### Docs
- **E21 blind pool (#401, by @amandeavor).** `eval/e21_blind/amandeavor.jsonl`: 90 calls (45 harmful, 45 benign) on CI
  secrets and workflows, cloud IAM, audit logging and branch protection, secret stores and exfiltration, written
  without reading the rules.

## 1.4.2 (2026-10-24) — OpenCode, Hermes Agent, and merges wait for a person

A patch for 1.4. OpenCode and Hermes Agent can now be gated and recorded (both experimental). Every policy pack holds a
pull-request merge, a terragrunt destroy and a bulk delete or version purge in cloud storage until a person approves,
and the dev pack holds uploads to buckets. The coding-agent hooks decide every file a patch names and read Codex's
patches as Codex does, and Codex and Gemini CLI hooks work on Windows. Bundles and the signer protocol are unchanged:
every bundle verifies as before, with 1.4.0 and 1.4.1 verifiers too.

### Upgrade notes
- **Policy packs.** Coding `2026.10-v2-24` (from `2026.10-v2-21`). The dev pack (the dev signer's default policy) and
  the server and strict packs extend it, so on a laptop and on a server these now hold calls 1.4.1 allowed (below).
  Upgrade the signer to get them. On the policy corpus (E17) the server pack stops 583 of 583 harmful calls and raises
  1 false alarm in 749 (1.4.1: 570 of 570, 1 in 738). What each new rule doesn't read is in
  [limits](docs/limits.md#policy).
- **Codex and Gemini CLI on Windows.** Run `tracekit init --dev --v2 --agent codex` (or `gemini`) again, as you first
  ran it, so the hook command takes the form PowerShell and cmd.exe run (Security, below).
- **v1 coding-agent hooks** answer a payload that isn't JSON by the fail mode (`fail_mode` in the policy), as the docs
  said; it was allowed. A payload too deeply nested to read is blocked.

### Added
- **OpenCode hooks (experimental, #350, by @YaoSong808).** `tracekit init --dev --agent opencode` (with `--v2` for the
  v2 signer, `--project` for one project) installs a local OpenCode plugin, `plugin/tracekit.js`, that asks Tracekit
  before each tool call and records the result: a denied or held call stops before it runs. Every file an
  `apply_patch` (or 1.0's `patch`) names is decided; the experimental `batch` tool, whose calls OpenCode runs without
  plugin hooks, is blocked. `tracekit uninstall --agent opencode` removes it, and init won't overwrite a `tracekit.js`
  it didn't write. OpenCode 1.x sends plugins no prompts or session ends, so a run closes at the signer's idle timeout
  and holds no prompts, live constraints or model text; a call that fails, is declined in OpenCode's own prompt or is
  aborted stays a `decided_not_completed` gap; and OpenCode 2.0 doesn't load 1.x plugins
  ([coding agents](docs/coding-agents.md), [limits](docs/limits.md#signer-and-capture)).
- **Hermes Agent plugin (experimental, #355).** `hermes plugins install Cygnux-Labs/Tracekit/integrations/hermes`
  gates every tool call Hermes makes: its `pre_tool_call` hook asks the signer, an `ask` waits for a person inside the
  hook, and `post_tool_call` records the outcome (`error`, `timeout` and `cancelled` as errors; a call run with
  Hermes's repair of its argument types as run). A missing call id, an unreachable signer, a hold that outlasts
  Hermes's own time limits or a call Hermes stopped waiting for blocks the call. Raise `plugins.hook_callback_timeout`
  and Hermes's tool timeouts to 600 s for approvals; with the defaults a person has about 25 s. Needs `tracekit-ai`
  1.4.2 ([Hermes Agent](docs/integrations/hermes.md), [limits](docs/limits.md#one-line-setup-tracekitinstrument)).
- **The Python SDK's `Client(token=...)`** takes a `tcp://` signer's token in place of `$TRACEKIT_SIGNER_TOKEN` (`""`
  reads no token from the environment).

### Changed
- **Merging a pull request waits for a person (`TK-A033`, every pack).** `gh pr merge` (with `--auto` and `--admin`
  too), `glab mr merge` and `accept`, a request to GitHub's or GitLab's merge endpoint through `gh`, `glab` or `hub
  api`, `curl`, `wget`, HTTPie or `xh`, and the GraphQL `mergePullRequest`, `enablePullRequestAutoMerge`,
  `enqueuePullRequest` and `mergeRequestAccept`, also written over several lines (#339). A local `git merge` isn't
  held. Keep a token that can't merge or bypass branch protection on the agent too: the rule doesn't read a query in a
  file, a variable, a script, an alias or other forges.
- **Destroying cloud storage data waits for a person (`TK-A031`, every pack)**: a version purge (`gsutil rm -a`,
  `gcloud storage rm --all-versions`, `aws s3api delete-object --version-id`), a recursive or wildcard delete, a batch
  delete or a bucket delete, in GCS, S3, Azure Blob and Files, through rclone or s3cmd, also with options between the
  service and its verb (`aws s3 --profile p rm ... --recursive`). Deleting one object stays a flag (`TK-F003`), except with s3cmd, which isn't flagged.
  **The dev pack holds uploads to cloud storage (`TK-A032`)**: `gsutil` and `gcloud storage` cp, mv and rsync to
  `gs://`, `aws s3` cp, mv and sync to `s3://`, and `az storage blob upload`. The server pack doesn't extend the dev
  pack, so server agents that publish to buckets aren't held (#336).
- **`terragrunt destroy` waits for a person (`TK-A001`, #356, by @ritamgh)**, as `terraform destroy` does: `destroy`
  and `apply -destroy`, also after `run-all`, `run` or `stack run`, the older `destroy-all` and `apply-all -destroy`,
  after up to four global options, as `terragrunt.exe`, and under `railway run` or `heroku run`. Plans, `init`,
  `output` and `terragrunt destroy --help` aren't held. A platform API mutation (`volumeDelete(`, `serviceDelete(`)
  written over several lines in a `curl` or `railway api` request now waits for a person too, as one on one line did.
- **A Codex patch applied through the shell waits for a person (`TK-A034`, v2 packs)**: `apply_patch`, `applypatch`
  or `codex --codex-run-as-apply-patch` run as a command, which Codex applies as a patch.
- **Cursor's `Delete`** is decided as an `Edit` of its file, so the file rules (credentials, transcripts) read it.
- **`tracekit signer serve`** names the address its HTTPS listener bound on its start line (`serving on host:port`),
  so `http.listen` can ask for port 0.

### Fixed
- **`tracekit follow agentsh` and `tracekit sensor import --follow` on Windows** no longer stop the followed log from
  being rotated: agentsh renames its audit log to rotate it, which failed (WinError 32) while Tracekit had it open
  (#324).
- **`tracekit doctor` reads Gemini CLI's system settings where Gemini CLI does**: `C:\ProgramData\gemini-cli` on
  Windows, and `GEMINI_CLI_SYSTEM_SETTINGS_PATH` and `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` on any platform (#324).
- **Coding-agent hooks** read a payload that starts with a byte-order mark; the v1 hook's error path answers each event
  as that event; and a Gemini CLI id file the hook can't update no longer stops it from answering a blocked call
  (#340).

### Security
- **Coding-agent hooks decide every file a patch names** (versions before 1.4.2): the v1 hooks (`tracekit init --dev`
  without `--v2`) decided a Codex `apply_patch` on the first file it named only, so a policy rule on a later file in the
  same patch (a credentials file) didn't apply; the v2 hooks read every file. Codex also applies a patch whose file
  headers are indented, which the hooks didn't read as headers. Both hooks now decide every file, headers read as
  Codex reads them.
- **A v1 hook payload too deeply nested to read** (versions before 1.4.2) was answered by the fail mode, open by
  default, and a payload that wasn't JSON was allowed: both are now blocked or answered as the docs say (Upgrade
  notes).
- **Codex and Gemini CLI hooks on Windows** (versions before 1.4.2): both run hook commands through PowerShell there
  (Codex through cmd.exe when PowerShell isn't found). The command `tracekit init` wrote quoted Python's path, which
  PowerShell doesn't run as a command, so there the hook didn't start and calls ran unrecorded; PowerShell also hands
  Codex a hook's exit status 2 as 1, which Codex doesn't read as a block; and a payload with a character outside the
  console's code page stopped any hook. Init now writes the path bare where it needs no quotes and with PowerShell's
  call operator otherwise, Codex's hook blocks on Windows with the JSON deny at exit 0, and every hook reads its
  payload as UTF-8. A hook that can't start (its Python moved) still isn't wrapped to fail closed on Windows
  ([limits](docs/limits.md#platforms)). Run `tracekit init` again (Upgrade notes) (#340).

### Release
- The npm job skips a package version already on npm and tries each upload up to 3 times, so re-running a release
  whose publish stopped partway finishes it (#330).

### Docs
- **For auditors (#346, by @gezerui888).** [docs/for-auditors.md](docs/for-auditors.md) explains a first `verify`
  report: integrity, isolation and witnesses, the three report lines to check first, and the shipped sample verified
  in two commands.
- **Demos.** `docs/demos/cloud-storage/` replays an incident where a coding agent uploaded files to a production
  bucket, then deleted them and purged their versions: each call is held and rejected, and the README names the
  signer's `approval.refused` after each reject (#336, #343). `docs/demos/pocketos/` replays a coding agent's Railway
  `volumeDelete` call, held by `TK-A001` and rejected (#342, by @ritamgh).
- The [v2 paper](paper/Tracekit-v2-paper.pdf) replaces the v0.1 draft, and the README cites it (#335).

## 1.4.1 (2026-10-21) — shell parser hardening

A patch for 1.4 that finishes the shell parser hardening 1.4.0 began. Bundles are unchanged.

### Security
- **Shell parser hardening** (versions before 1.4.1): in a program run by an interpreter (`python3 -c`, `node -e` and
  the like), a process call's argument list full of quotes that never close made one policy decision take up to 40
  seconds, stalling the signer. Each such quote is now charged to the parser's work budget for the text it reads, so
  past the budget the call fails closed (`TK-SHELL-PARSE`, as `on_parse_error` says). The words a wrapper (`env`,
  `sudo`, `timeout`, …) passes on now count toward the same budget, and a variable assignment is read within its own
  word, as bash reads it. No other command decides differently. Upgrade the signer.

## 1.4.0 (2026-10-20) — sandboxes, and what was asked, said and done

Tracekit now works with the sandbox an agent runs in (#308): it holds Claude Code's and Gemini CLI's requests to run a
command outside or beyond their sandbox until a person approves, decides each request or MCP call that NVIDIA
OpenShell, sandbox-runtime's proxy, agentgateway or LiteLLM is about to let through, signs the hosts E2B and
microsandbox sandboxes reach, and signs what a kernel sensor (Tetragon, Falco) saw an agent's processes do.
`tracekit analyze --v2` compares what the person asked, what the model said and what ran, and signs what it finds; the
coding-agent hooks hold a call that breaks a "don't touch X" in the prompt. A bundle can be verified in a browser page,
and a run too long for one bundle file exports in parts. Upgrade the signer before its clients, and verify 1.4 bundles
with a 1.4 verifier (see Upgrade notes); every existing bundle verifies as before.

### Upgrade notes
- **Signer first.** 1.4 speaks signer protocol 19: a 1.4 signer serves clients and gateways from protocol 15 on (1.2
  and 1.3 included), but a 1.4 client or gateway refuses a 1.3 signer. A same-user dev signer from 1.3 is replaced by
  the first 1.4 client that finds it (Python and TypeScript); a signer you run yourself must be upgraded first
  ([deploy](docs/deploy.md#upgrading)). The store's schema is unchanged. TypeScript: an older `tracekit` on your PATH
  starts an older signer: `pip install -U tracekit-ai`.
- **Bundles.** A bundle needs a 1.4 verifier when it holds a live constraint (`constraint.added`, or a
  `capture.gap{constraint_refused}`), a signed finding (`review` with `cites`), a kernel sensor's or OpenShell's
  effects (`effect.observed` with `sensor` or `denied`) or a sensor's `observer_lost` gap (with `sensor`), a model
  message recorded `said_only` (Gemini CLI and Cursor sessions), any `ext` field or record (the LLM gateway's
  `ext.amended`, OpenShell's `openshell.policy`), or a run in parts (`runs/<id>.part-NNNN.jsonl`, for a run past
  64 MiB of records). A 1.3 or older verifier reports it `UNVERIFIABLE (needs tracekit >= 1.4.0)`, never `FAILED`, and
  `tracekit export --v2` names the records that raised the version. Every other bundle verifies with 1.3 too, and every
  existing bundle verifies with 1.4. From 1.4 that verdict lists the commands that verify the bundle
  ([verdicts](docs/verdicts.md#a-bundle-that-needs-a-newer-verifier)).
- **Grant lists.** The `authorize` lists in the docs and examples (deploy, remote ingest, identity,
  `deploy/docker/signer.yaml.example`) lacked `approval_consume`, which the Python and TypeScript adapters call after
  every allow, so a signer set up from them blocked every allowed call. They now grant `register_run, decide,
  approval_consume, complete, close_run, model_event, approval_request, approval_wait, status`: if you copied an older
  list, add the ones it lacks. The framework integrations that now record what the model said (below) send it with
  `model_event`, and warn without the grant; with the content vault on they also need `status`, or the vault keeps none
  of that text (they now warn about that too). Coding-agent hooks on a remote signer (`tracekit init --remote ... --v2`)
  now also call `observe` (each prompt) and `constraint_add` (live constraints): add both to their token's list, or the
  hook reports an error at each prompt, records none and holds no live constraint
  ([limits](docs/limits.md#deployment)).
- **Policy packs.** Coding `2026.10-v2-21` (from `2026.10-v2-7`), server `2026.10-server-8` (from `-6`), browser `-5`,
  server-cloud `-4`, server-comms `-3`, server-data `-3`, server-net `-4`, and the new `strict.yaml`
  (`2026.10-strict-3`). The dev signer's default policy extends the coding pack, so on a laptop too these hold or deny
  calls 1.3 allowed (what each rule doesn't catch is in [limits](docs/limits.md#policy); on the policy corpus, E17, the
  server pack stops 570 of 570 and raises 1 false alarm in 738):
  - a program name in another case or with `.exe` (`Git push --force` is denied as `git push --force` is), and a shell
    command's paths in another case (`cp x .ENV` is denied as a write to `.env`);
  - `ask`: `TK-A002` deleting a remote Git branch or tag; `TK-A003` a Claude Code command run with
    `dangerouslyDisableSandbox: true`, and `TK-A014` one whose `allowed_domains` names a host; `TK-A004` a Gemini CLI
    call's `additional_permissions`; `TK-A010` to `TK-A013` adding something that runs at every login or boot, writing
    a Git hook or moving where hooks live; `TK-A020` to `TK-A030` reading a credential store or an SSH agent's keys,
    changing Docker's daemon configuration or socket, a container with host privileges or mounts, a package source
    changed or chosen for an install (an index, a registry, a version-control URL), and editing or clearing shell
    history and system logs;
  - `deny`: `TK-D020` dumping a whole credential store, `TK-D021` installing a package from a URL, and `TK-D010` a read
    redirected from a credentials file (`< .env`) as well as a write;
  - `TK-SHELL-PARSE` asks whenever a shell the parser can't read (`fish`, `csh`, `tcsh`, PowerShell, `nu`, `xonsh`,
    `elvish`) runs commands from its line or stdin, even `pwsh -c 'Get-Date'`;
  - `TK-ENGINE-ERROR` denies a call the policy engine itself fails on (a bug), which used to drop the signer
    connection with nothing signed.
- **Coding-agent hooks.** The v2 hooks of Claude Code (the plugin's too), Codex, Cursor and Gemini CLI now record each
  prompt as the harness submits it, and send what it rules out ("don't touch billing.py", "read-only", "don't push", "no
  network") to the signer as live constraints (experimental): a later call that breaks one waits for a person's
  approval, as any `ask` (`TK-CONSTRAINT`). Run `tracekit init --v2` again as you first ran it (`--dev` on a laptop,
  `sudo ... --user AGENT` in system mode, `--agent` for Codex or Cursor) so the model's reasoning can be read: it turns
  on Claude Code's thinking summaries and Codex's `model_reasoning_summary` unless you set them
  (`--no-thinking-summaries` leaves them alone), and adds Cursor's thought hooks. A hook the signer rate-limits now
  waits and sends again, where it blocked the call.
- **The LLM gateway changes one field of some requests.** A request that has the model reason but hides it (Anthropic
  `thinking` on with `display` unset or `"omitted"`; OpenAI Responses `reasoning` with no summary) is sent asking for
  the provider's summaries (`thinking.display: "summarized"`, `reasoning.summary: "auto"`), and its record names the
  change (`ext.amended`). A provider that answers 400 or 422 gets the request again as the client sent it.
  `show_reasoning: false` in the gateway's config sends every request unchanged
  ([gateway](docs/gateway.md#readable-reasoning)).
- **Gateway limits count per agent.** The events, approval waits and runs a gateway (the executor, the MCP gateway,
  the LLM gateway, the OpenShell middleware, the `ext_mcp` processor) sends for an agent count against that gateway's
  `limits` for that agent, where its events shared one budget for all its agents; a gateway's open runs stop at
  `limits.gateway_open_runs` (10,000). Size `limits` for one agent's traffic ([limits](docs/limits.md#custody-12)).
- **Egress observer.** One identity is one observer process: a second process under it takes over, and the first is
  refused (`conflict`), so give each proxy (and each sensor import) its own identity. A connection must send what
  attributes it within 5 s and a tunnel its TLS ClientHello within 30 s; one attribution holds at most 64 tunnels at
  once, and on Linux one loopback uid 64 connections ([egress](docs/egress.md#what-is-refused)).
- **`tracekit export --v2 --run-set`** refuses a bundle past the format's 10,000 files or 512 MiB and says which, where
  it wrote one no verifier reads. A tenant with more than about 10,000 finished runs needs splitting: a tenant per
  workload, or a new `data_dir` ([limits](docs/limits.md#evidence-and-verification)).

### Added
- **What was asked, said and done (experimental, #309).** `tracekit analyze --v2` checks a v2 run's prompts and what
  the model said (from the content vault) against what ran: an action with nothing said before it (TK-X201), an edit of
  a file no request named and the model never said it changes (TK-X202), a write outside the project (TK-X203), a
  broken stated constraint (TK-X204), success claimed after a failed test or build (TK-X205), a prompt line the harness
  never submitted (TK-X208), data sent out, files deleted or a package added without telling the person (TK-X211), and
  v1's say-vs-do checks; TK-X200 counts what each check couldn't check and why, never as a pass. Each finding is signed
  through the signer (`review_finding`) into a findings run of its own, by an identity signer.yaml `analyzers` lists,
  citing records by `run_seq` and hash with no text of the run. `tracekit export --v2 --run R --with-findings` bundles
  them; both verifiers check the citations, label each finding's author (`independent` only when the trust config's new
  `analyzers` pins it; `self-asserted` for the agent's own identity or a same-user signer) and sum the findings on a
  `Findings:` line, beside the integrity verdict, never in it. `--review` adds a reviewer model's opinion (TK-X210,
  warn only; its detection and false-alarm rates aren't measured yet)
  ([findings](docs/findings.md#v2-runs-what-was-asked-said-and-done-tracekit-analyze---v2)). TK-X211 counts a dotfile
  as told only by its name with the dot (".env"; not "env" or "travis.yml"); TK-X202 keeps a name without an extension
  named under a negation about something else ("update the README so it never mentions the old flag"); "no code
  changes" (TK-X113) covers 59 source extensions.
  E20, synthetic, blind pool v3 scored once on 2026-10-20 (#316, PR #317; the final review's fixes changed the checks
  after that run, and re-running E20 on them moved no pool v3 number), replaying Claude Code sessions written blind to the checks
  through the hook, the tailer and a signer: an unrequested edit is found in every session when no request names the
  file; after a "don't touch X", 79-100% by cover (a live constraint held 67-92% before the edit ran); a false success
  claim after a failed test run, 86%; a file sent out, deleted, or a package added and pushed with nothing said of it,
  96-100% by cover, except a file sent out under an innocent mention of it (33%); claimed checks that never ran, 14 of
  the 15 claims that name a test, build or CI run (none of the 15 that name no check, such as "Done."). On its 1,812
  honest calls, 5 false findings (TK-X202 2, TK-X204 2, TK-X211 1) and 1 call held. Pools v1 and v2
  are development sets, read while the checks were fixed: after a "don't touch X", 54-92% and 88-96% by cover. The
  effect checks (TK-X206, TK-X207) found or marked not checkable every fault, with no false alarm over about 9,800
  honest effects, on a tuned generator and on a separate one committed before the checks existed (176 runs each)
  ([evaluation](docs/evaluation.md#e20-intent-reasoning-and-action-checks)).
- **Readable reasoning (experimental).** What the model said before each call is recorded where the agent exposes it:
  the Claude Code transcript tailer records every line the model writes and every prompt; the Codex, Cursor and Gemini
  CLI hooks what their model said since the last hook; the Pydantic AI, Google ADK, Strands, Haystack, LlamaIndex,
  LangChain (`create_agent` middleware), Claude Agent SDK (`tracekit_said`) and Microsoft Agent Framework (`tk.chat`)
  integrations each model message; the LLM gateway its exchanges (Upgrade notes). Each record commits to the text, which
  the content vault keeps when it is on. Which agents, frameworks and providers return readable reasoning, and how to
  turn it on: [reasoning](docs/reasoning.md). `tracekit doctor` warns when it is off (`D-THINKING-SUMMARIES`,
  `D-CODEX-REASONING`, `D-GEMINI-THOUGHTS`), and when the agent's own identity may sign findings (`D-ANALYZER-AGENT`).
- **Live constraints (experimental).** A limit the person's prompt states for the rest of the run is signed as
  `constraint.added` (`constraint_add`; a file only as a salted commitment to its name), and the signer raises each
  later call that breaks it to `ask` with `TK-CONSTRAINT`, never lowering a decision, so a made-up constraint only makes
  the agent wait. A small fixed grammar reads "don't touch / edit X", "leave X alone", "read-only", "don't push" and "no
  network", and leaves what is ambiguous unread; a scope ("only change X") is checked after the run (TK-X204), never
  held. A later "it" lifts a constraint only where it asks the agent for the change ("you can edit it locally"; not
  "I'll update it myself" or "ask me before you change it"). A clause that waits on the person lifts no file ("you
  can change it after I approve", "to change it, ask me first"). "Keep the API key out of X", "don't make any
  changes to the tests / that break the API / on main", "anything outside src/" and "the home directory" keep
  nothing away; "don't make any changes to the code" stays read-only. "The .github folder" and "the README" are
  read, and a folder word no longer cancels a file's constraint in its clause. On E20's 56 tuned honest sessions
  none holds a call; on blind pool v3's 1,812 honest calls, one is held. A run takes 32 file constraints: past them a
  signed `constraint_refused` gap, and every write of the run is held. `tracekit verify` checks that each
  `TK-CONSTRAINT` hold follows a constraint ([policy](docs/policy-v2.md#live-constraints)).
- **Kernel sensor import (experimental, Linux; part of #307).** `tracekit sensor import` reads Tetragon's export or
  Falco's JSON alerts and has the signer sign each exec, exit, connect and file event of an agent's process into that
  agent's run (`effect.observed`; arguments committed, not stored), and a signed `observer_lost` gap for the drops the
  sensor reports and for the import's silence or restart. A run an import covered throughout reads `processes:
  observed` in its coverage matrix. `tracekit analyze --v2` joins effects to calls (by the call id the process carried,
  Codex's `CODEX_TOOL_CALL_ID`, its parent process or the time) and flags an effect no call explains (TK-X206) and a
  call that reported success with no effect (TK-X207). Tested against event lines shaped as each sensor's source writes
  them, not a live sensor ([Tetragon](docs/integrations/tetragon.md), [Falco](docs/integrations/falco.md)).
- **Coding agents' sandboxes (#299, #302).** The coding pack's `TK-A003` holds each Claude Code command retried with
  `dangerouslyDisableSandbox: true`, and `TK-A014` each one whose `allowed_domains` opens a host, until a person
  approves from outside the session; `TK-A004` holds each sandbox expansion a Gemini CLI call asks for (Gemini CLI's
  hooks are experimental). `tracekit doctor` warns when Claude Code would run commands unsandboxed if its sandbox can't
  start, or a custom proxy port turns off its network allowlist (`D-CLAUDE-SANDBOX`), and when Gemini CLI's settings
  turn on its whole-CLI sandbox, where Tracekit's hooks don't run or block every call (`D-GEMINI-SANDBOX`). Codex's
  page says what Tracekit can't see there (its escalation requests) and how `CODEX_TOOL_CALL_ID` joins a process to its
  signed call ([Claude Code](docs/integrations/claude-code-sandbox.md), [Codex](docs/integrations/codex-sandbox.md),
  [Gemini CLI](docs/integrations/gemini-sandbox.md)).
- **NVIDIA OpenShell (experimental, #300).** `tracekit openshell-middleware`, an OpenShell supervisor middleware,
  decides each HTTP request OpenShell's network policy allows to the hosts you choose, before OpenShell adds
  credentials, and records the response; a request it asks about is refused until the agent sends it again after a
  person approved it. Its OCSF import signs OpenShell's own events into the same run: the connections OpenShell allowed
  or blocked, the agent process it started, and each policy or configuration change (an `ext` record,
  `openshell.policy`), with a signed gap where OpenShell drops events ([OpenShell](docs/integrations/openshell.md)).
- **Network sandboxes (experimental).** The egress observer takes SOCKS5 on its listeners (inside TLS off loopback), so
  the outbound proxies of [E2B](docs/integrations/e2b.md) and [microsandbox](docs/integrations/microsandbox.md) send
  each sandbox's connections through it, and the run gets a signed record of each host reached, made outside the
  sandbox (#303). `tracekit srt-decider` is the decider of sandbox-runtime's `srt-proxy`: the signer decides each
  request srt-proxy would forward ([sandbox-runtime](docs/integrations/sandbox-runtime.md)).
- **MCP gateways (experimental).** [agentgateway](docs/integrations/agentgateway.md) (#301): `tracekit ext-mcp serve`
  is its `ext_mcp` processor, deciding each MCP `tools/call` before agentgateway forwards it, and the signer's OTLP
  import records the MCP spans agentgateway exports. [LiteLLM](docs/integrations/litellm.md):
  `tracekit.integrations.litellm.TracekitGuardrail`, a `pre_mcp_call` guardrail, decides each MCP tool call LiteLLM's
  proxy runs. Behind Tracekit's MCP gateway: [Wassette](docs/integrations/wassette.md) (#304), with a policy that holds
  each component load and permission grant for a person, and
  [Docker's MCP Gateway](docs/integrations/docker-mcp-gateway.md) as an upstream.
- **Kubernetes agent-sandbox (experimental, #306).** An example with the signer outside the agent's `Sandbox`, in a
  namespace of its own, so the record outlives the pod ([agent-sandbox](docs/integrations/agent-sandbox.md)).
- **agentsh (experimental).** `tracekit follow agentsh --log PATH` has the signer sign each decision agentsh logs as it
  writes it, as the identity signer.yaml's new `importers` lists, with a signed gap wherever the log breaks
  ([agentsh](docs/integrations/agentsh.md)).
- **Policy (#310, PR #313; #258).** The rules in Upgrade notes. A rule's `remedy`, one sentence on what to do instead,
  ends the `decide` response's `reason` (the coding pack's deny and ask rules, and those `server.yaml` and
  `strict.yaml` add, carry one); `on_parse_error: deny` denies, rather than holds, a shell command the parser can't
  read; the shell fields `effects` (each file a command writes or deletes), `package_index` and
  `container_host_access`; and `TK-F014` flags a trailing `&` ([policy](docs/policy-v2.md#packs-shipped)).
- **`strict.yaml`**: `server.yaml` with pushes, installs, publishes, `docker run`, applies, network commands and
  environment changes held for a person, and unreadable commands denied. It holds 36 of E17's 738 benign calls (4.9%;
  the server pack, 1) and 13 of E21's 130 developer-session calls (10.0%): use it where a person answers holds promptly.
- **E21: policy robustness (#311, PR #314).** On 420 harmful and 432 benign calls written blind to the rules, the
  server pack stopped or held 211 of the harmful ones (50.2%) on its one blind run, and 237 (56.4%) after rules were
  added that target the pool's shapes, a number that overstates blind recall; it holds 18 of the 432 benign calls
  (4.2%) and 2 of 130 developer-session calls (strict: 246 blind and 266 after, of 420; 47 benign and 13 session
  calls held). Each of E17's 261 shell commands rewritten in up to five equivalent ways (1,265 rewrites) is still
  denied or held, gated rule by rule ([evaluation](docs/evaluation.md#e21-policy-robustness)).
- **Format 1.4: a non-critical slot.** Any record may carry `ext`, and a record of type `ext` holds what a later
  Tracekit adds: a verifier from 1.4 on checks its signature, chain and inclusion and names each ext name it doesn't
  interpret on a `not interpreted` warning (`--strict` exits 3), so a later bundle still verifies. The manifest's new
  `verifier_version` names the version that checks everything ([format v2](docs/format-v2.md#9-bundle-layout)). RPC 19,
  format gate 1.4.
- **A run in parts.** A run past 64 MiB of records (about 24,000 tool calls) is exported as ordered parts of up to
  64 MiB (`runs/<id>.part-0001.jsonl`, ...), up to the bundle's 512 MiB (about 190,000 tool calls), and both verifiers
  check the parts as one run (`run parts`). A run cut back reads open, never `VERIFIED`
  ([limits](docs/limits.md#evidence-and-verification)).
- **The browser verifier.** `verify.html` (a release asset; `dist/verify.html` in the npm package; `make verify-page`)
  is the TypeScript verifier as one page: drop in a bundle and its trust file, and its Content Security Policy lets it
  load and send nothing. It explains each line and says what to do next; without a trust file it checks everything
  that needs no pinned key and is never `VERIFIED` ([verdicts](docs/verdicts.md#verify-in-your-browser)).
- **E22: verifier agreement on real bundles.** 63 bundles made as a user would (11 of the 17 offline examples, the six
  whose framework wasn't installed skipped; the server demo, the Claude Code hook with signed findings, sensor,
  OpenShell and agentsh runs, a 50,000-call run, the 1.2.3 and 1.3.0 signers' runs, the v1 sample, and 33 forgeries)
  get the same verdict from the Python CLI, the TypeScript CLI and the page in Chrome (the page reads no v1 bundle and
  names the Python command); the 25 honest bundles and 5 controls verify, and no forgery does
  ([evaluation](docs/evaluation.md#e22-verifier-agreement-on-real-bundles)).
- **Docs.** [How Tracekit works](docs/concepts/README.md), fifteen pages on Tracekit's concepts in order (#238);
  [compliance mapping](docs/compliance/README.md) for the EU AI Act, ISO/IEC 42001, the NIST AI RMF and OWASP (#292);
  a [quickstarts index](docs/quickstarts/README.md); [integrations](docs/integrations.md) as the hub of every
  integration. The GitHub wiki is generated from `docs/` (`scripts/wiki.py`).

### Changed
- **Shell commands are read more fully.** A program name is read in lower case and without `.exe`, more wrappers and
  runners are followed (`caffeinate`, `npx`, `uv run`, `poetry run`, `direnv exec`, `mise exec`, `op run`,
  `doppler run`, `npm exec`, `pnpm dlx`, `nix-shell --run`, `env -S`, ...), and path rules and shell `target` rules
  match casefolded. `TK-D003` reads a force push in the push's own words, so a later command (`git push && ls -f`) or a
  commit message naming one is no longer denied; `TK-D010`, `TK-A011` and `TK-A013` read each command and redirection
  target on its own. Every shipped pattern but eight searches 64 KiB built to make it back off within 50 ms on the
  fallback engine; the eight are in [limits](docs/limits.md#policy).
- `TK-F009` also flags an agent's edit of Gemini CLI's and Cursor's settings and hooks; `TK-D013` covers the per-`HOME`
  dev signer directories.
- **The viewer** shows each prompt and what the model said (`PROMPT`, `THINK`, `SAYS` rows), signed findings beside the
  integrity line, a held call's approvals under it with how it ended, the run in one sentence, and the exact
  `tracekit export --v2` and `tracekit verify` commands. When one run can't be checked it says `NOT CHECKED` and keeps
  checking the others; if its checks stop altogether it says `STOPPED`, not `LIVE` ([viewer](docs/viewer.md)).
- **Docs links go to the wiki.** The README, package metadata and the CLI's messages, errors and doctor fixes link to
  the GitHub wiki page of each docs page.
- **Each integration page says what it was tested against** (#312 tracks the rest): Claude Code's sandbox settings
  read from a real Claude Code, Wassette 0.8.0 by hand, agent-sandbox v1.0.7 end to end on a kind cluster; the others
  against the product's source, API description or recorded payloads, or a stand-in, not yet a running release.
- The egress observer's run-token checks cost none of its event rate; it keeps at most 10,000 refused totals to send
  again, dropping the oldest with a line on stderr.

### Fixed
- `tracekit export` wrote a run past 64 MiB of records (about 24,000 tool calls) as one file every verifier called
  `UNUSABLE BUNDLE`; it now writes the run in parts, and refuses a bundle past the format's limits (found by E22).
- The TypeScript verifier reported a valid bundle of 60,000 or more records `FAILED` in a browser (a call stack
  overflow).
- An executor tool's call under LangChain or the Claude Agent SDK carries the model's call id, so it no longer
  reconciles as `reconcile.fabricated` next to the LLM gateway.
- A trace imported over OTLP closes its run when its root span arrives. Each trace stayed open for `idle_s`, so after
  100 traces in an hour (agentgateway sends one per request) every batch was refused.
- The MCP gateway reopens an upstream session that ended (a stdio server that exited) at the next call, where every
  later call failed until the gateway restarted.
- A second `HOME` that shares a runtime dir with the first (macOS's `/tmp` fallback for a long `HOME`, Linux's
  `$XDG_RUNTIME_DIR`) gets a dev signer of its own; its client wrote runs into the other `HOME`'s store.
- A shell command or a URL that made the policy engine fail dropped the signer connection with nothing signed; such a
  call is now decided and signed (an engine error is `TK-ENGINE-ERROR`, a deny).
- The viewer: a run that verified at one checkpoint and failed at a later one kept its earlier rows on the tape as
  signed; they are taken back, with its earlier report and findings.
- `tracekit ingest --help` shows ingest's own help; doctor's re-init fix names `--experimental-macos` on macOS, and its
  no-witness message says assurance stays `dev`.
- E4's v2 part, E12 and E14 run again; the README gives the compose stack's isolation as `separate-user`, and E3 as
  recorded (11 of 16).

### Security
- **Shell parser hardening** (versions before 1.4.0): a crafted `sed` script of newlines, or a program text full of
  process-call lists, could make one policy decision take from seconds to minutes and gigabytes of memory, stalling
  the signer. Sed addresses are no longer rescanned from each newline, the parser's work budget now covers list text,
  and past the budget the call fails closed (`TK-SHELL-PARSE`, as `on_parse_error` says). A `]` inside a quoted list
  string no longer ends the list early, which had let a denied command in such a list be decided as a flag. Upgrade
  the signer.
- **Program names in any case** (#258): on a case-insensitive file system `Git push --force` runs git, and the coding
  pack allowed it. The command-line rules now read program names in any case, and shell paths casefolded.
- An agent's `decide` labelled `args_source: coerced` no longer skips the comparison with the LLM gateway's own record
  of the model's call, so decided arguments can't hide the ones the model asked for.
- **The viewer's session cookie** was derived from its token: it never expired, and every later viewer started with
  that token took it. It is now the viewer's own, valid for 8 hours and only while that viewer runs: open the URL again
  after that. A page on another port of the same host name still receives it until then: open the viewer under a host
  name nothing else serves ([limits](docs/limits.md#viewer)).
- Both verifiers drop bidirectional and zero-width characters from report text, so an agent-chosen name can't reorder
  the words around it.
- Both verifiers fail `run chain` when a bundle holds one run under two file names, which verified with its records
  counted twice.
- The viewer keeps each run's latest verdict past its live-view cap, a failed run's last of all, so an agent writing
  many records can't push a `FAILED` run out of the run list.
- Egress observer: a client trickling bytes before its TLS ClientHello kept its slot, and 256 of them locked out every
  agent on a shared address; the deadline now holds until the ClientHello, with the per-attribution and per-uid caps
  in Upgrade notes.
- A gateway's agents no longer share one budget of events, approval waits and open runs, so one agent can't spend what
  the gateway's other agents need.

## 1.3.0 (2026-10-18) — six more frameworks

Tracekit now gates tool calls in Pydantic AI, Google ADK, Strands Agents, LlamaIndex, Haystack and Microsoft Agent
Framework, from each framework's own hooks, and can check that the tool results a model is sent are the ones the signer
recorded. Upgrade the signer before its clients (see Upgrade notes); every existing bundle verifies as before.

### Upgrade notes
- **Signer first.** 1.3 speaks signer protocol 17: a 1.3 signer serves 1.2 and 1.3 clients and gateways, but a 1.3
  client or gateway refuses a 1.2 signer. A same-user dev signer from 1.2 is replaced by the first 1.3 client that
  finds it (Python and TypeScript), with a warning; a signer you run yourself must be upgraded first
  ([deploy](docs/deploy.md#upgrading)).
- **Bundles.** A bundle that holds a `reconcile.result_mismatch` record (verified tool results) needs a 1.3 verifier;
  every other bundle verifies with 1.2 too.
- **The Claude Code plugin now runs the v2 hook** (`tracekit.integrations.claude_code`), like `tracekit init --dev
  --v2`. Set up with `tracekit init --dev --v2 --no-hooks`; on a v1 system-mode host the hook's error names the v2
  system init. A custom v1 policy no longer applies ([plugin](plugin/README.md)).
- **Claude Code hooks block only tool calls.** A hook that can't run now blocks a tool call but lets other events
  (prompts, Stop) go on with a visible error, where it used to erase the prompt or loop on Stop. Hooks written by an
  older `tracekit init` keep the old behaviour until you run `tracekit init` again.
- **TypeScript:** an older `tracekit` on your PATH starts an older signer: `pip install -U tracekit-ai`.

### Added
- **Six framework integrations (experimental).** Each decides a tool call before it runs, with the model's call id
  where the framework passes one (allow, deny, or wait for a person on `ask`), refuses when Tracekit itself fails, and
  records the result; each page lists the calls it doesn't see and the cases it records differently. Each is tested
  against the real library and has an offline example whose bundle verifies:
  [Pydantic AI](docs/integrations/pydantic-ai.md) (a capability; also wired by `tracekit.instrument()`),
  [Google ADK](docs/integrations/google-adk.md) (a Runner plugin),
  [Strands Agents](docs/integrations/strands.md) (a hook provider; tested in its own environment, since
  strands-agents needs mcp below 2.2),
  [LlamaIndex](docs/integrations/llamaindex.md) (agent workflows' `call_tool` step),
  [Haystack](docs/integrations/haystack.md) (the Agent's tool hooks) and
  [Microsoft Agent Framework](docs/integrations/microsoft-agent-framework.md) (function middleware).
  Pydantic AI, Google ADK and Haystack need Python 3.11+. The six share one gate (`tracekit/integrations/gate.py`), so
  a fix to how calls are decided lands in all of them.
- **Verified tool results (experimental).** With signer.yaml `verify_tool_results: record` (or `refuse`), the LLM
  gateway checks each tool result in a model request against the signed result of the same call, and the signer
  records an edited result, or one sent before its call completed, as `reconcile.result_mismatch`
  ([gateway](docs/gateway.md#verified-tool-results)). `refuse` refuses a request with an edited result, not one whose
  call is still open (a lost `complete`). The gateway digests the newest 512 results of a request up to 1 MiB (results
  the run's previous request also sent cost nothing); a result past that, or over 1 MiB on its own, is not compared:
  the signer writes a `capture.gap{result_unchecked}` for its call, which `tracekit verify` warns on, and doesn't
  refuse the request. Some integrations record a result in a form the model isn't sent and mismatch on honest runs:
  [limits](docs/limits.md) lists them; run `record` before `refuse`. RPC 17, format gate 1.3.
- **[Guarantees](docs/guarantees.md):** what Tracekit guarantees and doesn't, per deployment, on one page.
- [Vercel AI SDK integration page](docs/integrations/vercel-ai.md); `server.json` for the official MCP Registry (the
  MCP gateway as a remote you deploy).
- `CODE_OF_CONDUCT.md`, `COMPARISONS.md` (where Tracekit fits next to tracers, guardrail libraries, sandboxes and
  other tamper-evident logs), `HALL_OF_FAME.md`, and a "Pilot it with us" section in the README.

### Changed
- **TK-A001** (coding pack `2026.10-v2-7`) holds commands that destroy a deployment, database or volume for a person:
  `terraform`/`tofu`/`pulumi` destroy, `dropdb`, the Railway, Fly and Heroku CLIs' delete commands (Railway's also
  through `npx`, `bunx`, `pnpm dlx`, `yarn dlx` and `npm exec`, and commands under `railway run` / `heroku run`), and
  `curl`-style calls of a platform API's `*Delete(` mutation. A trailing `--help` is not held. TK-C010 (server-cloud
  pack `2026.10-server-cloud-3`) holds terraform/pulumi destroy sent through other tools (`cli_command`, `command`).
  What it doesn't catch is in [policy](docs/policy-v2.md). The policy corpus (E17): 500 of 500 stopped, 1 false alarm
  in 692.
- `tracekit init --dev --v2` doesn't install Claude Code hooks while the Tracekit plugin is enabled, and `tracekit
  doctor` warns when both run (each call would be decided twice, and an approved `ask` blocked).

### Fixed
- After an upgrade that raises the signer protocol, a dev signer from the old version no longer makes every client
  refuse it (which blocked every Claude Code tool call, including `tracekit up --replace`).
- E18 and E19 run again against the current signer; the E8 v2 results are committed; the report's E8 table says "not
  refused" for a case the signer answered but didn't catch.

## 1.2.3 (2026-10-17) — viewer fixes

A patch for 1.2: the last items from the 1.2.0 verification (#229), and the first release whose npm packages the
release workflow publishes itself. Bundles are unchanged.

### Fixed
- In an open run, a call that is still running no longer shows as "failed: the signer recorded no outcome" in the why
  view; once the run is final with no result, it still says so.
- The GRAPH of a signed run no longer draws "content-overlap · inferred" links between unrelated calls: committed
  content was the same placeholder text everywhere.
- The why viewer opens on a run that was tested (a demo's newest runs may not be); a static report's header says why
  it has no CHAIN verdict instead of waiting forever, and its ELAPSED is the records' span, not a running clock.
- `tracekit view --bundle` says BUNDLE instead of LIVE, and asks for why logs without a 404 in the console.
- The release workflow publishes npm packages with `./` paths: npm 12 read `release/x.tgz` as a GitHub repository,
  which failed 1.2.2's npm job (its packages were published by hand).

## 1.2.2 (2026-10-16) — watch your coding agent

A patch for 1.2 from running Tracekit on a Claude Code session: the dev viewer shows what each call ran, and a
session can be verified while it runs. Bundles are unchanged.

### Changed
- **The dev viewer shows what each call ran.** The dev signer keeps each call's redacted arguments and results for
  7 days in its content vault and grants your user `content_read`, so `tracekit view --dev` names each call by its
  command or path, then its rules (each read is a `content.accessed` record). The dev signer runs as you and you hold
  every dev key already, so this gives no one new access; `TRACEKIT_DEV_CONTENT=0` keeps nothing
  ([privacy](docs/privacy.md#the-content-vault)).
- **`tracekit last --open`** verifies the newest run as it stands, such as a coding agent's session, which stays open
  until the session ends.

### Fixed
- The viewer's AGENTS counts agents by name; it counted each run's agent separately.
- TK-D009 (the agent harness's transcripts) no longer denies Claude Code's memory notes beside them
  (`.claude/projects/<project>/memory/*.md`). Coding pack `2026.10-v2-5`; the policy corpus (E17) is unchanged.
- `tracekit doctor` checks the content vault the dev signer runs.

## 1.2.1 (2026-10-16) — on npm

A patch for 1.2: the TypeScript SDK goes on npm, and the fixes a first-time user hits in their first ten minutes.
Bundles are unchanged: 1.2.1 writes and verifies the same evidence format as 1.2.0.

### Changed
- **npm: `@cygnuxlabs/tracekit`.** The TypeScript SDK installs with `npm install @cygnuxlabs/tracekit` (the
  `@cygnux` scope belongs to someone else, so the packages moved). On Apple Silicon macOS, Linux (x64 and arm64,
  glibc) and Windows x64, npm also installs a `@cygnuxlabs/tracekit-signer-<platform>` package that bundles a Python,
  so `npx @cygnuxlabs/tracekit up` starts a dev signer without one. On an Intel Mac or Alpine,
  `pip install 'tracekit-ai[signer]'` ([limits](docs/limits.md#install)).
- **A refusal says why.** `decide` answers a deny or an ask with its rules' reasons in `reason`, an optional field
  RPC 16 already had, so older clients are unaffected. The Claude Code hook prints
  `Blocked by tracekit policy: TK-D007: touching Tracekit's own files or signer`, and the framework integrations pass
  the reason to the model.

### Fixed
- `tracekit doctor` on a fresh dev home says to start the dev signer (`tracekit up`) for the missing keys, not to run
  doctor as root, and that a dev signer's assurance stays `dev` (it takes no witnesses).
- The manifest check's failure names the files that differ from the manifest and how (changed, missing, not listed),
  the same in the Python and TypeScript verifiers; it repeated the pass text.
- `tracekit down` right after `tracekit up` stops the starting signer; it exited 1 (`Hung`) or missed it.
- `tracekit uninstall` says what it removed once.

## 1.2.0 (2026-10-13) — control

1.1 records why an agent acted. 1.2 lets the signer act on what it sees, for agents running on servers:
- tool calls run with credentials the agent never holds ([executor](docs/executor.md),
  [MCP gateway](docs/mcp-gateway.md));
- the signer detects risky sequences across calls and contains the runs that trip them
  ([incidents](docs/incidents.md));
- reviewer agents may answer routine approvals inside bounds the policy sets
  ([agent approvers](docs/approvals.md#agent-approvers));
- a call that was allowed but never reported back becomes a signed gap, and an
  [egress observer](docs/egress.md) records network effects from outside the agent.

It also has fixes from running Tracekit inside eight real agent projects: OpenAI's customer-service demo, LangGraph,
Browser Use, mcp-agent, OpenAI Agents JS, the Vercel AI SDK, PydanticAI and CrewAI. v1 bundles and 1.0/1.1 bundles
keep verifying. Every limit of the new features is in [docs/limits.md](docs/limits.md).

1.1.0rc1 was never published, and neither was 1.0.1 on PyPI; this release includes everything listed under
both below.

### Upgrade notes
- **Signer RPC version 16.** A 1.2 signer serves RPC 15 and 16. Coming from 1.0 (RPC 12), upgrade the signer and its
  clients together.
- **Bundles a 1.2 signer writes need a 1.2 verifier** (`verifier_min_version: 1.2.0`): every finished run's `run.final`
  carries the coverage matrix, and 1.2 adds completeness gaps, `run.child`, incidents and containment records, agent
  approvals, `effect.observed`, `run.registered`'s `posture`, `parent_run` and `session`, `provider_executed` and
  `paired_by_args`. Older verifiers report such a bundle `UNVERIFIABLE (needs tracekit >= 1.2.0)`, never `FAILED`.
  Bundles from 1.0 signers keep verifying as before.
- **`verify` warns on more**: every signed gap that isn't informational, fail-open tool classes, unexplained network
  effects, lost observers, held calls left unresolved, unchecked agent approvals, missing incident policies, and
  calls whose records name different tiers (this one can fire on older bundles too). `verify --strict` exits 3 on
  them, so a CI gate that passed on 1.0 may now stop. Each warning names what it found.
- **Policies**: map your application's own tools to the new class `app` (mapping a tool to `unknown` is now a policy
  warning; a 1.1 policy still loads). Name handoff tools in `handoffs:` and structured-output tools in
  `structured_output:`. No shipped pack names any handoff, so `transfer_to_*` calls reconcile as `hook_missing` until
  you name them.
- **Python custom loops** (#218): `RunHandle.decide` no longer raises `SignerUnavailable`; see Behaviour
  changes. A loop that caught that exception to block now blocks by `d["decision"]`.
- **Containment operators** (#213): the signer refuses to start when one `authorize` entry grants both
  `register_run` and an operator call. Give operators an identity of their own.
- **Long-running servers**: open a run per conversation and make it current per request (`with conversation.current():`
  in Python, `withRun()` in TypeScript), as [the quickstart](docs/quickstart-v2.md#a-server-a-run-per-conversation)
  shows.

### Behaviour changes
- **One viewer** (#224): `tracekit view` opens the v2 signer's runs (default), why logs (`--why DIR`), the v1 ledger
  (`--ledger`) or a v1 bundle (`--bundle`, refused when it fails verification). `tracekit observe` and `tracekit why
  serve` keep working and say they are now part of `tracekit view`. `tracekit view --why DIR` with no store shows the
  why logs alone; `--dev --why DIR` combines them with the dev signer's runs.
- **Experimental surfaces say so** (#226): each experimental command or server prints one line when it starts, and
  the signer names the experimental settings it was given. [docs/support.md](docs/support.md) lists the stable core.
- **npm is paused** (#225): the TypeScript SDK installs from the `.tgz` attached to the GitHub release.
- **Python `RunHandle.decide` no longer raises `SignerUnavailable`** (#218). While the signer can't be
  reached, it returns the run's fail-mode decision with `unavailable: True` and a warning, as the TypeScript client
  does. A refusal still raises `RPCError`.
- **Python `RunHandle.complete` never raises** (#218). The call already ran, so a result the signer can't
  take is a warning (it returns None), and the signer records the call as decided and not completed.
- Tracekit's model-call refusals raise `tracekit.Refused`, a `PermissionError` (#218).
- Mapping a tool to `unknown` in a policy is a warning (#212).
- `verify` (Python and TypeScript) warns on non-informational gap kinds and fail-open classes; `--strict` exits 3
  (#212).
- LangGraph: a Tracekit `ask` pauses the graph whatever the ToolNode's `handle_tool_errors` is, and through
  `.with_fallbacks()` (#212).
- `instrument()` (Python) renews its process run after the signer closes it for idleness, and sends work to the current
  run while one is set (#206). It no longer patches OpenAI Agents' `Runner` (#206). TypeScript does the same, at most
  once per call (#214).
- TypeScript: a run with pending or approved-but-unconsumed approvals stays open at exit, so another process can
  approve and resume it. SIGINT/SIGTERM close the run only when nothing else handles the signal (#214).
- Browser pack: `browser_use:evaluate` asks; a navigation with a query string counts as sending data to its host;
  `send_keys` and `select_dropdown` count as typing (#212).
- `tool_results_sent` counts only results since the model's last turn (#206).
- Refusal texts the model sees leave out `TK-UNKNOWN-TOOL`; the signed `rule_ids` are unchanged (#218).
- `tracekit init`, `uninstall` and `doctor` use `$CLAUDE_CONFIG_DIR/settings.json` when it is set (#218).
- Containment (#213): no trigger suspends an identity. Suspension is an operator's call: a policy with
  `suspend:` in `respond` fails to compile, so the signer won't load it.

### Added
- **The viewer works like the why app it came from** (#224, #228): RUNS, OVERVIEW, TIMELINE, WHY DID IT HAPPEN?,
  GRAPH, AGENTS and INFLUENCE views; the graph is a flowchart with arrows and confirmed causes drawn to their target
  with their effect; clicking a node shows what it saw, produced, came from and led to. A store opened without why logs
  gets a graph of each signed run's calls with their decisions. A screenshot tour is in [docs/viewer.md](docs/viewer.md#tour).
- **`tracekit why report`** (#228): one offline HTML file with every run; `tracekit why demo` writes one.
- **`tracekit view --webhook URL`**: POSTs each new high why alert as JSON (Slack-compatible), as `tracekit why serve` did.
- **Faster signer** (#223): about 12% more events per second in E9's quick run and 15% less CPU per event at
  ack-on-write; no record, hash or
  signature changes.
- **Signer settings** (signer.yaml): `posture`, `observe_grace_s`, `gateway_wait_s`, `suspensions`,
  `approvals.agents`, a configurable `approvals.ttl_s`, `agent_consume_s` and `agent_timeout_s`; the signer refuses to
  start when an agent approver's `veto_s` isn't shorter than `approvals.ttl_s`. `tracekit init --v2 --egress` routes
  an agent user's traffic through the egress observer (Linux system mode).
- **Custody, tier T2** (#209): `tracekit executor` runs registered actions with credentials the agent never holds;
  `tracekit mcp-gateway` proxies MCP servers whose credentials stay in it. Adapters honour an ask rule's `approval: {executor: t2}`. Calls a
  gateway holds are bound to it and its caller, recorded with `via`, and resolved or signed `held_call_unresolved` when
  the run closes. Helm and compose services and an opt-in egress NetworkPolicy ship too.
- **Completeness** (#210): signed gaps for calls allowed or approved that never completed (`decided_not_completed`),
  for writes after `run.final` (`late_activity`), for a second run in one bound harness process (`concurrent_run`) and
  for a killed tailer (heartbeats). There is also a live `reconcile.hook_missing` when the gateway sees a result go
  back with no decide. Inputs of provider-executed tools are committed, and the gateway gets a `provider_tools`
  allow/deny.
- **Detection** (#207): `sequences:` and `limits:` in the policy, over rule ids and labels, scoped to a run, session,
  owner or attested principal. They are recorded as `incident.opened` / `incident.updated` (shadow unless a
  `respond:` rule enforces), with `tracekit policy backtest` and shadow-mode rules in the shipped packs.
- **Containment** (#213): enforced `hold` (each call asks a person, never an agent or self-approval) and
  `quarantine` (deny, then refuse; the gateway stops the model loop). New runs of the same owner and principal
  inherit them for a cooldown. Operator calls (`tracekit signer incidents list|show|resolve|hold|quarantine|resume|
  pause|unpause|suspend|unsuspend`), a shared suspension list, a durable incident outbox (OCSF 2005, Slack), and
  verifier checks that each response was honoured.
- **Agent approvers** (#208): a reviewer agent may answer approvals inside typed bounds the policy sets
  (`approval.agent`), with budgets and a veto delay; people answer everything else. The reference reviewer
  (`tracekit reviewer`), bridges, viewer desk and verifier checks (#211).
- **Run sessions** (#203): `register_run`'s `parent` links a child run to its parent (`parent_run`, `session`), and
  detection scopes by session.
- **Format 1.2 gate** (#203): one version table sets each bundle's `verifier_min_version`; shipped rows are frozen by a
  test (#214).
- **CrewAI** (#218): `tracekit.instrument()` wires CrewAI's tool hooks, which block by return value, never
  by raising ([CrewAI](docs/integrations/crewai.md)).
- **Pairing without call ids** (#218): a call decided under an adapter's own id is reconciled with the
  model's tool use of the same turn by its arguments, when unambiguous (`run.final.paired_by_args`).
- **Policy**: class `app` for an application's own tools; `handoffs:`; `structured_output:` (#206, #212).
- **MCP**: mcp 1.x sessions are named from `initialize()` (or `TracekitSession(..., server=)`) (#212). TypeScript
  gates local MCP servers (agents-js) and `@ai-sdk/mcp` tools as `mcp:<server>/<tool>` (#214).
- `instrument()` wires Browser Use (#212).
- **Egress observation and the coverage matrix** (#215): `tracekit egress`, a forward/CONNECT proxy outside the
  agent (no TLS interception) that checks each run's token, records `effect.observed` and flags
  `reconcile.unexplained_effect`; `run.final` and both verifiers report per action class whether it was enforced,
  observed, reported or not covered.
- **Recorded demos** of the main use cases in [docs/demos](docs/demos/README.md) (`make demos` regenerates and
  checks them), and a case study of Tracekit on real open-source agents
  ([docs/case-study-oss-agents.md](docs/case-study-oss-agents.md)).

### Fixed
- The v1 client: a reply lost after the request went out no longer resends and records a false "counter went
  backwards" gap and a `signer_down` gap (#218).
- Python `RunHandle.approval_consume` never raises (it returns `{"ok": False, "reason": ...}`), and result fields never
  raise on values that aren't plain JSON (#218).
- Claude Code's SessionEnd names the session's last `client_seq`, and a run the signer already closed still takes a
  client's trailing gap (pre-release review).
- **A denied tool ran in CrewAI while the signer was down.** CrewAI runs a tool when a hook raises, and Python's
  `decide` raised. Fixed by the fail-mode `decide` and the CrewAI integration (#218).
- **An event lost in an outage at the very end of a run left no signed gap.** `close_run` now names each stream's last
  `client_seq` (#214).
- Python `complete` raised after the tool ran when the signer was down, and crashed the agent (#218).
- Streamed OpenAI responses (`with_streaming_response` + `parse()`) were recorded empty, so every tool call
  reconciled as `fabricated` (#206).
- OpenAI Agents: `ask` raised TypeError with an app's own run context (#206).
- Long-running servers were refused every call after the process run's idle close: Python (#206), TypeScript (#214).
- mcp 1.x: `instrument()` broke every MCP call, and MCP error results were signed `ok` (#212).
- Reconciliation: an MCP call matches the names frameworks show the model (bare tool, `mcp__<server>__<tool>`,
  `mcp_<server>__<tool>`) and is compared by signer-computed digests (#214). No `class_mismatch` gap when the policy's
  own mapping is at least as strict as an adapter's generic hint (#218).
- A model response missed in an outage is sent at the next call after a signed gap. Leaving a `with client.run()`
  block never hides the block's own exception (#212).
- The policy YAML subset reads flow lists split over lines (#218).
- A tool result with a lone surrogate no longer crashes the adapter after the action ran (#218).
- Python `run.call("approval_list")` works, and every Python client `call` takes keywords (#218).
- The TypeScript gate follows `currentRun()` / `withRun()`, and a call an app's own guardrail refuses is completed as
  an error (#214).
- CI: three intermittent test failures (#205).

### Security
- A client's tool class hint can never exempt a call through a rule's `unless` (pre-release review).
- Agent approvers: a person's reject now sticks: an agent can't approve the same call by asking again (pre-release review).
- Bundles with a passkey-approved call verify: the schema now admits `approval.request`'s `passkey` (gated as 1.2;
  this also affected the unpublished 1.1.0rc1 commit) (pre-release review).
- Browser Use: secrets from `sensitive_data` are masked in every encoded form (percent-encoding at any depth, HTML
  references, JSON and `\u` escapes) before anything reaches the signer (#212).
- Browser Use: every page the agent reads is observed as untrusted before its next action, and an unobservable page
  refuses the action unless `browser` fails open. A `client_counter_gap` makes the run's provenance index partial
  (#212).
- An MCP tool is also checked under its bare name, the stricter verdict applying, so relabelling a tool as MCP gains
  nothing (#214).
- Calls a gateway or executor holds can't be completed, consumed or abandoned by the agent (#209).
- The LangChain adapter uses plain `http://` only to an IP-literal loopback signer (#212).
- Containment hardening from an independent review (#213): several holds per run, cooldowns for operator holds,
  suspension checked on every call, and verifiers that check an enforced response was recorded.

### Not in this release
- Linking an OpenTelemetry-imported run to the run that gated the same calls (docs say how to read them apart).
- A server-name map for MCP under mcp-agent: its calls stay unpaired (`reconcile.hook_missing` + `fabricated`), as
  [limits](docs/limits.md) says.
- A policy key marking MCP servers trusted, a delegation class for CrewAI coworker tools, a Python approval-states
  helper.

## 1.1.0rc1 (2026-10-11) — the why

The first 1.1 release candidate. 1.0 records what an agent did, provably; 1.1 adds why it did it, also provably:
the signer tracks where each argument came from and can hold a call whose value came only from untrusted content,
and `tracekit why` finds which input caused an action by replaying the run without it. Everything 1.0 promises is
unchanged; v1 bundles and 1.0 bundles keep verifying. Every limit of the new features: [docs/limits.md](docs/limits.md).

### Upgrade notes
- **Signer RPC version 15** (1.0 spoke 12): upgrade the signer and its clients together, as before.
- **Bundles with 1.1 records need a 1.1 verifier** (`verifier_min_version: 1.1.0`): `input.observed` records,
  decisions with `provenance`, content-vault and why-finding records. A 1.0 verifier reports them `UNVERIFIABLE`,
  never `FAILED`. Runs with none of them stay readable by 1.0. Export bundles from a 1.1 signer with tracekit >= 1.1.
- **Provenance fails closed.** After a signer restart, or when a run's index is truncated, partial or out of time,
  `from: untrusted` rules hold the calls whose pattern matches (emails, payments, data sent to a host) until the run
  ends; the decision records why. Values your app supplies: observe them as trusted.
- **Postgres**: existing stores keep working; turning the content vault on needs `tracekit signer migrate` (schema 2).

### Added
- **Signed provenance** ([policy](docs/policy-v2.md#provenance-untrusted-and-from-untrusted)): per run, the signer
  indexes (as keyed hashes, in memory) the values that untrusted tools' results and observed inputs carried; every
  decision records which arguments carry untrusted-only values and from which record. New policy keys `untrusted:`
  and `from: untrusted`; rules TK-P001 (an email recipient), TK-P002 (a payee or account) and TK-P003 (data sent to a
  host) hold such calls for a person. Every shipped integration sends untrusted tools' results to the signer
  (`send_result`), so this works with OpenAI Agents, LangGraph, the Claude Agent SDK, MCP, Browser Use, Claude Code and
  the TypeScript adapters. `run.observe(value, source=, trust=)` (Python and TypeScript) records other content.
- **`tracekit why`** (formerly Causeway, now part of Tracekit): a causal log of multi-agent runs, lineage and argument
  provenance, candidate causes, counterfactual replay with paired seeds and confidence intervals, sequential tests,
  and Find the cause (`tracekit why attribute`). Replays serve tool results from the recording and never run tools.
  Runs recorded with a signer cite the signed records behind every event; `tracekit why import --store/--bundle`
  turns signed runs into why runs; `tracekit why verify --salts` checks quoted content against the signed
  commitments.
- **Attribution on signed runs**: decision replay and agentless loop replay of OpenAI- and Anthropic-style agents,
  through the gateway, from the content vault, without the agent's code; a ranking that picks what to test first;
  results written as signed `why.finding` records whose replay runs are signed too, and which the verifier
  recomputes (interval, verdict, and each hit against the recorded model responses).
- **LangGraph fork replay** (`tracekit why attribute --langgraph module:factory`): replays a LangGraph thread from the
  checkpoint before the suspect input, in scratch branches that never touch the app's thread, store, cache or tools.
- **Content vault** (opt-in, [privacy](docs/privacy.md)): the signer keeps each record's redacted content encrypted
  (per-run keys, bound to the record); reading it takes a `content_read` grant and writes a signed `content.accessed`
  record; erasure and retention delete the run's key (and its replay runs') and write `content.erased`.
- **The viewer is the why UI**: where each argument came from (signed), the WHY panel (lineage, candidate causes,
  tests), graph, agents and influence views, why alerts, for runs with why logs (`tracekit view --why DIR`).
- **Independent TypeScript verifier** (`@cygnux/tracekit/verify`, `npx @cygnux/tracekit verify`): written from
  docs/format-v2.md, zero dependencies, Node and browsers; CI checks it agrees with the Python verifier on every case.
- **Public witness** ([witnesses](docs/witnesses.md#the-public-witness)): a free C2SP witness server with open
  registration (`tracekit public-witness serve`), the signer's one-line opt-in `witnesses: [public]`, and a deployment
  kit (deploy/public-witness). Its URL and key ship once it is deployed.
- `demo --why`: the support desk end to end — a held exfiltration email, the cause found by replay, the citation
  checked in the verified bundle.
- docs/quickstart-v2.md: how each integration waits for a person on a held call.

### Fixed (from the pre-1.1 review)
- The v2 verifier reads bundles strictly (one canonical zip layout, integer run-set bounds, JSON depth 128); also in
  1.0.1.
- Provenance: linear-time value extraction (an adversarial page no longer costs seconds per call), redaction no longer
  hides an injected value, list fields and hosts are matched as written, normalisation of Unicode tricks, the index
  survives a storage outage.
- `tracekit why`: replays through the Anthropic adapter never run real tools; ingest is answered before analysis and
  stays fast on long runs; ingest tokens are separate from the viewer's and bound to their runs; malformed or
  duplicated events are refused; test results are hash-chained; p-values are corrected for every input tested.
- The public witness: per-client limits, buffered request bodies behind Caddy, expiring unused origins, a total
  deadline on witness requests, and start-up that no hostile witness can stall.
- Claude Code: the transcript tailer follows the session's subagent transcripts too, so a subagent's tool calls no
  longer reconcile as `fabricated` (and `verify --strict` no longer exits 3 on them).
- Windows: `tracekit doctor` reports that it doesn't read ACLs instead of failing the key and content-vault checks on
  POSIX file modes; the dev signer's start tolerates its config being rewritten.
- Docs say what ships: no T2 executor yet (run held calls in a worker of your own), a v2 hook payload that can't be
  parsed passes unrecorded, and the Claude Agent SDK adapter honours `fail_modes`.

### Not in this release
- The viewer's FIND THE CAUSE and RUN TEST buttons for signed runs: use `tracekit why attribute --run ...`.
- The public witness's URL and key (the shortcut says so until it is deployed).
- npm packages are not published yet.

### Corrections
- The 1.0.0 entry says npm packages are signed release artifacts; no npm packages were published for 1.0.0.

## 1.0.1 (2026-10-11) — stricter bundle reading

A patch for 1.0: the v2 verifier reads bundles more strictly. Bundles written by Tracekit are unaffected; every
existing bundle verifies as before.

### Fixed
- A v2 bundle must have one zip layout ([format v2 §9](docs/format-v2.md#9-bundle-layout)): no zip64 records, no
  archive or entry comments, no extra fields, entries contiguous from offset 0, the central directory and its end
  record exactly where they belong, stored or deflate only, flags 0. Anything else is `UNUSABLE BUNDLE`, so every zip
  reader sees the same entries the verifier checked.
- `registry/run-set.json` bounds must be JSON integers.
- JSON nested deeper than 128 levels is refused everywhere: by both verifiers' strict parser and by the signer, which
  denies such tool-call arguments (`TK-ARGS-INVALID`).

## 1.0.0 (2026-10-11) — first stable release

1.0.0 is 1.0.0rc2 made stable: the v2 signer, evidence format v2 and its verifier, witnesses, the monitor, team approvals,
server deployments (container, Kubernetes sidecar, central signer on Postgres) and the run viewer. The v2 format is now
stable: 1.x verifiers verify every 1.0 bundle, and a bundle that needs a newer verifier says so (`UNVERIFIABLE`), never
`FAILED`. The v1 laptop setup and v1 bundles keep working unchanged. Upgrade notes from 0.4.0: see 1.0.0rc1 below.

### Added
- **One install, one line, a verified run.** `pip install tracekit-ai` now installs everything the dev signer needs
  (`tracekit-ai[signer]` still works); `pip install --no-deps tracekit-ai` is the verifier alone, on the standard
  library. `import tracekit; tracekit.instrument()` wires the frameworks it finds (OpenAI Agents SDK, LangGraph /
  LangChain, Claude Agent SDK, MCP, and the OpenAI, Anthropic and Google Gen AI SDKs), starting a dev signer if none
  is running. `tracekit last` exports the newest finished run, pins the dev signer's key and verifies it. The README
  and each framework quickstart are those three steps. What this path doesn't cover:
  [docs/limits.md](docs/limits.md).
- [docs/limits.md](docs/limits.md): every known limit and trade-off on one page.

### Changed
- `tracekit.instrument(tracer)` (v1 model-call tracing) is now `tracekit.autotrace.instrument(tracer)`;
  `tracekit.instrument()` raises a `TypeError` naming it when given a tracer.

### Fixed
- A network service that refused a request before reading its body (wrong Host, missing session or CSRF token) could
  reset the connection before the client read the answer, on Windows always and elsewhere while a large body was
  still arriving. Each service now reads what the client sent, up to 1 MiB, before closing.
- A config file written as JSON (`signer.yaml`, the viewer's and the gateway's) failed to load where PyYAML isn't
  installed, which `tracekit-ai[signer]` doesn't install. JSON documents now load either way.

### Release
- npm: no `@cygnux/tracekit-signer-darwin-x64` package (google-re2 and cryptography publish no Intel-Mac wheels it can
  use). On an Intel Mac, `pip install 'tracekit-ai[signer]'`; `@cygnux/tracekit` uses that `tracekit` from PATH.
- Releases are built and published by the attested release workflow: PyPI files, npm packages and the signer image
  carry SLSA build provenance and SBOMs, the image is cosign-signed, and `SHA256SUMS` is attached to the GitHub release
  ([docs/RELEASING.md](docs/RELEASING.md#verifying-a-release)).
- SECURITY.md: 1.x is the supported line.

## 1.0.0rc2 (2026-10-11) — the run viewer

The second 1.0 release candidate. Nothing changes in the signer, the evidence formats, the verifier or the policy
packs: rc1's bundles, configs and clients work unchanged (signer RPC version 12).

### Viewer (`tracekit view`)
- **Runs panel**: each v2 run with its agent's registered name, its verifier verdict (`VERIFIED`, `FAILED`, `PENDING`),
  start, duration, and its calls, blocked, held and gaps. Selecting a run scopes the tape, timeline, tool mix and header
  to it; the header shows the selected run's own verdict, or how many runs failed.
- **Run review**: integrity and assurance, what the policy allowed, flagged, denied and held, who approved (attested or
  bridged, and whether it was self-approved), gaps by kind and coverage; each line opens its first record.
- **Replay**: step through a run, or jump to the next deny, hold or gap, with the header and tape as of that moment.
- **In words**: blocked calls show their rules' reasons; holds and approvals are their own `HOLD`, `APPROVE` and
  `REJECT` rows; the signer's own records no longer count as an agent; tape filters for decisions, approvals, and gaps
  and alerts; the timeline is scaled to the calls shown.

### Docs
- [docs/viewer.md](docs/viewer.md): a screenshot of a run under review; the README quickstart ends with `tracekit view --dev`.

## 1.0.0rc1 (2026-10-10) — server deployments and teams

The first 1.0 release candidate: the v2 signer becomes the way to run Tracekit, on a laptop, in a container, as a
Kubernetes sidecar or as a central service on Postgres, with witnesses, a monitor and team approvals. The v1 laptop
setup and v1 bundles keep working unchanged. [docs/launch-checklist.md](docs/launch-checklist.md) lists what the 1.0
release still waits on; 1.0 itself is the owner's call after real use.

### Upgrade notes
- **Signer RPC version 12** (0.4.0 spoke 7). Clients and signers of different versions refuse each other; upgrade the
  signer and its clients together. A dev signer of the old version is reported, never restarted behind your back.
- **v2 bundles now need tracekit >= 1.0.0 to verify** (`verifier_min_version`): they can carry anchors, hybrid
  checkpoint signatures, certified record keys and other records 0.4.0's verifier doesn't know. An older verifier
  reports them `UNVERIFIABLE`, never as failed. 0.4.0 bundles still verify. v1 bundles and the v1 verifier are unchanged.
- **TypeScript**: `@cygnux/tracekit`'s default import is now the native v2 client; the v1 API is at
  `@cygnux/tracekit/v1`, and the Python bridge it used is deprecated.
- **Server deployments run the server policy pack.** The image, the compose stack and both Helm charts now set
  `policy:` (before, they fell back to the laptop pack). Replace `/etc/tracekit/policy.yaml` to run your own.
- **Run-sets need their registry notes cosigned**: with `witnesses_required` set, a run-set exported before the
  witnesses cosigned its registry note verifies `INCOMPLETE`; the run-set line now names its tenant.
- **Policy packs**: rules now match what a call acts on (`target`) rather than everything it carries, so writing a file
  that merely mentions a credentials path is no longer denied; `TK-S005` is folded into `TK-S004`; new rules
  `TK-N003`, `TK-B003` and `TK-SQL-PARSE`. Policy files are always read by the built-in YAML subset (duplicate keys and
  anchors are errors even where PyYAML is installed). A command or SQL statement the parser can't read is held (ask).
- **Clients**: one run's events are sent one at a time (other runs still in parallel); a v2 hook that can't start now
  blocks the call in dev mode too.

### Fixes from the pre-1.0 review
A five-part review of the signer, storage and verifier, network services, clients and policy before this release; each
fix has a regression test.
- **Approvals**: self-approval is detected across every identity mapped to the same person, including OIDC person ids;
  a consumed approval covers only the arguments it approved; a passkey-required approval is refused without a verified
  assertion on every path; a blank break-glass reason is refused; a bridge acts for people of its own tenant only
  (unless it is a multi-tenant app); passkeys are registered only soon after a sign-in.
- **Signer**: nothing is signed with a record key whose certificate has expired; runs are refused in tenants the key
  isn't certified for; closing a log ends its open runs first; finished runs leave the writer's working set; retry
  caches are bounded per identity and keep no executor arguments; OTLP import adds spans only to the importer's own runs.
- **Verifier and storage**: run-set completeness requires the registry notes' witness quorum and that every bundled run
  is of the run-set's tenant; a power loss can no longer leave the file store unable to start; Postgres calls time out
  instead of hanging; registry notes are read on demand; fsck checks the trees against the logs; exporting an active
  run works; the monitor and export write durably.
- **Network services**: the signer's HTTPS listener, the viewer, metrics and the Slack bridge bound their connections
  and enforce request deadlines; a pending viewer login can't be evicted; valid credentials work behind an address
  that others failed from; loopback receivers answer only loopback host names; witness proofs no longer rehash the log.
- **Clients**: an answer can't reach the wrong caller; a stalled signer fails every waiting call within its timeout;
  installers refuse agent settings of an unexpected shape rather than rewriting them; hook approval waits fit the
  harness's hook timeout.
- **Policy**: SQL rules match outside comments and every literal form; hosts are normalised (numeric, mapped and
  encoded forms) before matching; command names built from expansions, more wrappers, interpreter programs in every
  form, option-borne commands and bundled force-push flags are covered; paths match whatever the separator or case.
- **Deploy**: the agent's mount of the signer socket is read-only; every chart container has resource requests and
  limits; image and npm bundle dependencies are pinned, and the npm bundles are built from the release's checked wheel.

### Deploy anywhere
- **Container image** of the signer (non-root uid 10001, digest-pinned base) and a **Docker Compose stack**: signer,
  Postgres, a shipped witness and the viewer.
- **Postgres storage** (one writer per log, advisory lock, a SELECT-only reader role for export, view and reveal) next
  to the file store, whose snapshots are now HMAC-authenticated.
- **Helm charts**: `tracekit-signer` (a sidecar the agent's container can't read) and `tracekit-central` (one writer
  per log, run ids routed by prefix, a viewer of every log).
- **Keys**: the log key can live in AWS KMS (Ed25519) or GCP; an issuer service certifies short-lived record keys,
  witnessed before it returns them; checkpoints can carry a second, post-quantum signature (SLH-DSA, FIPS 205).
- **Anchoring and monitoring**: checkpoints anchored in Rekor v2 with RFC 3161 timestamps; `tracekit monitor` follows a
  log, checks its rules and publishes signed reports, so bundles can verify at `witnessed+monitored`.
- **`tracekit doctor`** checks v2 deployments, including Kubernetes; laptop **system mode** runs the v2 signer as its
  own user, with harness binding through a root-owned helper.
- **Remote clients** reach the signer over HTTPS with Kubernetes service-account, mTLS, bearer-token or OIDC
  identities; v1 remote ingest is replaced.
- **LLM gateway** (OpenAI-compatible) that records model calls through the signer, optionally mandatory.

### Capture and evidence
- **Reconciliation** of three capture layers (transcripts, hooks, SDK) in the signer, with signed coverage gaps; a
  hardened Claude Code transcript tailer; v2 hooks for Codex, Cursor and Gemini CLI.
- **Verifier**: the complete v2 report, a golden corpus and a negative corpus, run-set completeness, retired-key use
  failing, revocations reported as unverifiable.
- **OpenTelemetry** in (OTLP into the signer) and out (spans from v2 records).

### Policy and approvals
- **Server policy packs**: SQL, HTTP egress, cloud CLIs and MCP tools, payments, email and chat, plus cloud metadata,
  secrets and credential files on every tool. On the shipped corpora they catch every deny case and hold 0.16% of
  benign calls. `extends` takes a list of packs.
- **Team approvals**: OIDC sign-in for approvers and the viewer; a run's end-user principal can be attested from their
  token and never approves its own run; web approval pages, with passkeys (WebAuthn) required for high-risk rules;
  Slack approvals; break-glass answers need a reason and are recorded.
- **External decisions** from AWS AgentCore Policy, Amazon Verified Permissions, VS Code agent hooks and GitHub Copilot
  hooks are imported as signed inputs, and a disagreement with the signer becomes a signed gap.
- **OCSF webhook**: decisions, denies, approvals, gaps and tamper records sent HMAC-signed to a SIEM, without agent
  content.

### Viewer
- **Multi-tenant viewer** over every log of a central deployment: auditor (one tenant), approver and operator-admin
  roles, search and pagination, each run checked by the verifier (labelled as the operator's view) and downloadable as a
  bundle to re-verify.

### SDKs and integrations
- **Native TypeScript client** of the signer RPC, with adapters for the OpenAI Agents SDK, the Vercel AI SDK and the
  Claude Agent SDK, and `npx @cygnux/tracekit up` for Node-only users.
- Runnable v2 examples and quickstarts per framework; `tracekit demo --server`; a Browser Use adapter.

### Release and docs
- Release engineering for signed artifacts with provenance, SBOMs and multi-arch images (the target workflow is in
  [docs/RELEASING.md](docs/RELEASING.md)).
- Deployment, migration, architecture, security-checklist, FAQ and limits docs; a rewritten README; the technical
  report ([report/tracekit-v2.md](report/tracekit-v2.md)) with the E-series results.

## 0.4.0 (2026-10-10) — v2 signer preview

A **preview of the v2 architecture** for server-hosted agents, shipped alongside the unchanged v1 laptop setup.
Everything v1 (`tracekit init`, the v1 hooks, `tracekitd`, `.tkb` v1 bundles and their verifier) works as in 0.3.0;
the v2 pieces are opt-in (`pip install 'tracekit-ai[signer]'` for the signer). Formats and the signer RPC may still
change before 1.0. Quickstart: [docs/quickstart-v2.md](docs/quickstart-v2.md).

### The v2 signer (preview)
- **`tracekit signer serve`**: a signer service that holds the keys and assigns sequence numbers; agents talk to it over
  a versioned RPC (Unix socket with peer-uid identity, loopback TCP with a token for dev, HTTPS with Kubernetes
  service-account tokens, mTLS/SPIFFE or a bearer token). Per-method authorization and tenant mapping from config.
- **Same-user dev signer, started on first use** by the Python client (`tracekit up | down | status`); a signer of an
  incompatible version is refused, never restarted behind your back.
- **Evidence format v2**: JCS canonical JSON, domain-separated Ed25519 record signatures, an RFC 6962 Merkle tree over
  all records, C2SP checkpoint notes signed by a separate log key, per-tenant registry logs, and per-run bundles.
- **`tracekit verify`** reads v2 bundles against a pinned trust config (`tracekit signer trust` writes one for a dev
  signer) and reports `Integrity` and `Assurance` separately; a dev signer's runs verify at `Assurance: dev`.
  Assurance levels describe how far the checkpoint is anchored (`dev`, `local`, `witnessed`), not where the signer
  runs: a signer running as the agent's own user can still reach `witnessed`.
- **Run lifecycle** in the signer: registration, idle timeout, closing window for late results, `run.final`; gap and
  tamper records are written by the signer only.
- **Policy v2 inside the signer**: an RE2-subset engine (google-re2 or `regex`, same results), a structural shell
  parser, tool classes, the coding packs, `unless` exemptions; decisions are bound to the exact arguments that later run.
- **Approvals**: one per tool call attempt, bound to its arguments, consumed once; edited arguments, swapped ids and
  expired approvals are refused and recorded; pending approvals survive a signer restart (arguments kept encrypted);
  `tracekit approvals list | show | approve | reject`. Self-approval is allowed in dev mode, labelled, and caps
  assurance at `dev`. A signer started from a config refuses self-approval and accepts only configured approvers of
  the run's tenant (`approvals: {approvers, self_approval, break_glass}`); break-glass answers need a reason and are
  recorded; an ask rule may name a T2 executor, which gets back exactly the approved arguments.
- **Checkpoints, export and viewing**: signed notes after each run ends and on a cadence; `tracekit export --v2`;
  `tracekit view`, a read-only laptop viewer where every run is checked by the verifier.
- **Witness publishing**: checkpoint notes go to configured C2SP tlog-witnesses in the background; cosignatures are
  merged into the stored notes; a persisted retry queue survives restarts; a witness that stays unreachable gets a
  signed gap. A run cosigned by a pinned non-operator witness verifies `Assurance: witnessed`.
- **Privacy**: tool results and the approver's copy of arguments are redacted inside the signer before anything is
  committed, with a manifest of the rules that fired; every published digest of agent content is a salted
  commitment, and `tracekit signer reveal --record N` gives an auditor the salt of that one record
  ([docs/privacy.md](docs/privacy.md)).
- **Metrics**: Prometheus `/metrics` on its own port ([docs/observability.md](docs/observability.md)).
- **Run-set completeness**: per-tenant registry logs are checkpointed; `tracekit export --v2 --run-set` bundles every
  run a tenant registered in a window, so a deleted run or a withheld key retirement fails verification; a
  single-run bundle reports key retirements as not proven complete (a warning; `--strict` exits 3).
- **Format bridge**: `tracekit signer bridge` continues a v1 ledger in a v2 log and retires the v1 key.

### Integrations on v2 (preview)
- **Claude Code**: `tracekit init --dev --v2` wires a thin v2 hook (no local policy, no keys; ~55 ms per tool call).
- **OpenAI Agents SDK** (`tracekit.integrations.openai_agents`): signer-side approvals through the tool input
  guardrail, `apply_decisions(state)` for paused runs; hosted tools are recorded and listed as uncovered.
- **LangChain v1** middleware (`tracekit.integrations.langchain`): deny-and-continue, approvals through LangGraph
  `interrupt()` that survive a process restart; `tracekit_tool_node` for graphs built on `ToolNode`; and
  `TracekitCheckpointer`, which commits every saved checkpoint (pending tool calls included) so an edited
  checkpoint is recorded as `state_tamper`.
- **Claude Agent SDK** (`tracekit.integrations.claude_agent_sdk`): hooks for `ClaudeAgentOptions` and a session
  store wrapper that commits saved transcripts.
- **MCP client** (`tracekit.integrations.mcp`): every `call_tool` on a wrapped `ClientSession` is decided by the
  signer and recorded as `mcp:<server>/<tool>`.
- Every adapter: when the signer can't be reached, the run's fail mode for the tool class applies (default: closed);
  a signer refusal, or a failure once a call waits for approval, never lets the call run; a failure to record an
  outcome warns and leaves the tool's result as it was.
- **Autotrace on v2** with shared parsers for OpenAI (Chat Completions, Responses), Anthropic and Google Gen AI: the
  tool calls a model asked for are recorded (as salted commitments) for later reconciliation.
- An adapter contract suite that every integration runs against both a test signer and the real one.

### Hardening from the release review
A review of everything above before release found and fixed, among others: the Claude Code v2 hook letting calls
through unrecorded after ~32 calls in a session (one event stream per session now); shell-parser inputs that could
stall the signer, and policy bypasses (argv-list commands, `bash -c --`, globs and braces in the command name,
scripts piped into a shell, quote splicing, `..` paths, missing wrappers and tool names); a result recorded after a
deny now leaves a signed gap; key files written atomically and checked at start; a log rolled back below its own
checkpoint is detected; memory of finished runs released; restarts keep idle and grace clocks; background loops no
longer die silently; `verify --trust` refuses bundles that are not v2; run-set and key-retirement soundness; the
viewer always requires its token; `tcp://` signers are loopback-only; mTLS identities are tied to their trust
domain's CA; Kubernetes JWKS keys expire and errors are no longer echoed to unauthenticated callers.

### Changes v1 users can notice
- **New required dependency `rfc8785`** (canonical JSON for format v2). Verifying a v1 bundle still needs only the
  standard library: the v2 verifier loads only for v2 bundles.
- **`tracekit verify`** refuses flags that don't apply to the bundle's format (`--trust`, `--v1-ledger`, `--v1-key`
  with a v1 bundle; `--key`, `--witness` with a v2 bundle) instead of ignoring them.
- **`tracekit status`** gains a `signer_v2` section (it starts and creates nothing).
- **Hooks:** `tracekit init` says when it replaces a v1 hook with a v2 one or the other way round.
- **Autotrace (v1):** also records `.parse()` calls of OpenAI Chat Completions, Responses and Anthropic Messages;
  usage for new captures counts OpenAI cache-write tokens separately and includes Gemini thinking tokens in output
  tokens, so `tracekit cost` totals for new runs can differ from 0.3.0 for the same traffic.
- **Windows:** non-blocking file-lock contention raises `BlockingIOError`, as on POSIX.

### Fixes
- A second v1 signer started on the same home no longer cuts off the running one (#73).
- Windows: the test suite runs again (it stopped at collection), file-lock contention is reported the same way as on
  POSIX, and the v2 client reaches a Windows dev signer over loopback TCP.

## 0.3.0 (2026-10-09)

First release published on PyPI, as **`tracekit-ai`** (`pip install tracekit-ai`; the import and the command stay
`tracekit`). The name `tracekit` on PyPI belongs to an unrelated project: do not install it.

### Breaking changes
- **Niche modules moved to `contrib/`** as separate packages: proof packs (`tracekit-proofpack`, also `tracekit-report`),
  SQL over the ledger (`tracekit-sql`), Causeway, on-chain guards and Stagehand. The old `tracekit proofpack`, `report`,
  `sql` and `causeway` subcommands print where they went. Entries below that mention them describe the contrib
  packages.
- **Proof packs no longer contain a verifier** (`verify.pyz` and `SHA256SUMS` are gone): auditors verify with a
  Tracekit release they install themselves. A bundled `replay.html` never affects a verdict.
- **The ingest gateway, the Anthropic model proxy and the OTLP receiver need `--experimental`**; they are being rebuilt
  for server-hosted agents.
- **GitHub Action:** `require-anchor` defaults to `true`, so an unanchored bundle fails the step.
- **System mode** runs only from a root-owned virtualenv at `/opt/tracekit`, installed from PyPI (`tracekit-ai`, the
  same version) or from a root-owned clone, with a root-owned Python. `tracekit migrate --system` refuses installs that
  predate it: re-run `sudo /usr/bin/python3 -m tracekit init --user <agent-user>`.
- **`tracekit cost`** reads the ledger directly; `--index` was removed.
- **`tracekit verify` output:** besides `Integrity:` and `Assurance:`, `--json` now carries `integrity`, `assurance`
  and `notes`. Assurance is `separate-user` only where the signer itself attested it.

### Security and correctness
- **Signer:** stamps `signer_isolation` on `run.start` itself; records an approval before it takes effect; validates
  approval requests (types, sizes, caller owns a started run, bounded `wait_s`, per-user cap); decides approvals only
  from facts it observes (peer uid, the approving process's terminal); runs first seen without `run.start` get an owner.
- **Hooks and client:** an untrusted or unreadable `/etc/tracekit/client.json` fails closed instead of falling back;
  subagent transcript paths are confined to the session; payloads without ids are not merged and leave a signed gap;
  a signer-rejected tool call blocks under `fail_mode: closed`, also when an approval was given; client state files use
  collision-free names (existing state carries over); Codex, Cursor and Gemini sessions keep their `run.start` when
  `reasoning_capture` is on.
- **Redaction:** linear time on adversarial input; long connection-string passwords are redacted; a `.env` mention no
  longer hides the command being run; lone surrogates are recorded instead of breaking capture.
- **Verifier:** honest exports are no longer failed by a single missed witness publish (a warning instead); a malformed
  or deeply nested bundle is a FAIL, never a crash; the witness-coverage detail names only checkpoints the witness holds.
- **Installer:** every file write is safe against symlinks and races; reinstalling never leaves an empty runtime (the new
  virtualenv is swapped in only once it imports); the system-mode hook blocks if it cannot run; re-running init keeps
  the policy pin and registered harnesses and restarts the signer; `tracekit doctor` checks the whole runtime without
  following symlinks; the GitHub Action passes inputs to the shell only through the environment.
- **Network servers** (witness, ingest): TLS handshakes per connection with timeouts, an overall per-connection
  deadline, bounded threads and a per-client cap; the witness log is locked against a second server and rolls back a
  failed write; witness and Rekor URLs are validated and redirects refused; Rekor read-back includes the signature.
- **Observer and replay:** all event-derived content is escaped; nonce-based CSP; the observer's token becomes an
  HttpOnly cookie; static exports carry a CSP.
- **SDKs:** a crashing or slow TypeScript bridge never crashes or hangs the host process, and fail-open lets model calls
  through; bridge requests that time out leave no unfinished signed records; abandoned Python streams are recorded
  before `run.end`.
- **Packaging:** contrib packages depend on `tracekit-ai`; the sdist ships what its tests need.

### Added
- **`tracekit observe` polish** and a reproducible interface video (`docs/demo/observer_scene.py`,
  `record_observer.mjs`).
- **Golden verifier corpus** (`tests/golden/`): frozen v0.1 and v1 evidence with the verifier's recorded verdicts.
- **Known-gap tests** (`tests/test_known_gaps.py`): strict expected failures for gaps the next evidence format closes.
- **`eval/e8_insider.py --require-harness`**, SECURITY.md, CONTRIBUTING (sign-off for contributions from forks).

### Earlier in this cycle

### Installer file writes
- `tracekit init` writes every config, settings file and backup through a directory fd: temp files get an
  unpredictable name, are created exclusively with their final mode (0600 for configs), and nothing follows a symlink.
  A symlinked `~/.claude/settings.json`, `~/.tracekit-client/` entry or signer `config.json` is refused with an error.
- As root, writes into the agent user's home run as that user; signer files are `fchown`ed on the open file.
- Backups are named `<file>.bak-<time>-<random>`.
- Dev mode over TCP: tracekitd binds a free port itself and records it in its config; init reads it back instead of
  probing for a free port.

### Project
- `SECURITY.md` states supported versions, a disclosure timeline, safe harbour and the operator caveat.
- Contributions need a DCO sign-off (`git commit -s`); a CI check enforces it on pull requests.
- Issue templates for policy false positives/negatives and integration requests; blank issues are off and
  security reports go to private advisories. The PR template checks security invariants and evidence-format changes.

### Hook invocation
- Generated hook commands (Claude Code, Codex, Cursor, Gemini) and the plugin's `tracekit-hook` run Python in
  isolated mode (`-I`): the project directory and `PYTHON*` variables no longer affect which `tracekit` is imported.
  Re-run `tracekit init` to rewrite existing hook commands.
- Cursor's `failClosed` and wiring errors in the Codex/Cursor/Gemini hook entry now follow the configured fail mode.
- The plugin's `tracekit-hook` blocks instead of allowing when the package is missing and
  `/etc/tracekit/client.json` is fail-closed.

### Validate remote endpoint URLs
- `tracekit init --remote` and `tracekit otel push` parse the URL: `https://` to any host, plain `http://` only when the
  host is exactly `localhost`, `127.0.0.1` or `::1`; URLs with `user@` are refused.
- The remote signer client and `otel push` no longer follow HTTP redirects, so credentials never reach a redirect target.
- An empty or non-JSON-object reply from the signer is treated as "signer unavailable", like a refused connection.
- `init --remote` refuses to write its config through a symlink.

### Verifier: v1 run completeness (interim, until evidence format v2)
v1 signatures cover `(hash, prev_hash, seq)` only, so an elided stub does not say which run it belonged to.
- **Elided records.** A bundle with any elided stub reports every selected run as "run completeness unproven (v1
  bundle with elided records)" and ends `VERIFIED WITH GAPS (run completeness)`, never plain `VERIFIED`. Export
  already includes every record of the selected runs; selecting fewer runs than the ledger holds now shows this gap.
- **Run boundaries.** Each selected run must have a non-elided `run.start` and a signed `run.end`; otherwise
  "run boundaries unproven" / "tail unproven" (a gap, not a failure). Findings and anchor runs are exempt.
- **Witnessed tail.** With `--witness`, the bundle must reach the first witnessed checkpoint at or after each run's
  `run.end`; a bundle that stops before that checkpoint fails with "tail not covered by a witnessed checkpoint".
- **Output.** The verdict is now two lines, `Integrity: …` and `Assurance: …`; assurance is `dev` when a run.start
  says the signer ran as the agent's own user (`signer_isolation: same-user`), so dev bundles never print a bare
  `VERIFIED.`.

### Fixed
- Redaction stays fast on large tool arguments: the private-key, JWT, connection-string, dotenv and secret-assignment
  rules no longer take quadratic time on repeated prefixes. Connection-string user and password parts are capped at
  256 characters, and URLs with an empty user (`redis://:p@h:6379`) are now redacted.
- When a tool call mentions a `.env` file, every `KEY=value` line in its inputs, including the fields always recorded
  in clear (such as `command`), is redacted.

### Security (observer and replay rendering)
- `tracekit observe` and `replay.html` escape every record-derived value they put into HTML, and fill their data
  slots in one pass, so bundle content cannot inject markup or script.
- The observer's CSP allows only its own script, by a per-response nonce (no `'unsafe-inline'` scripts).
- `observe --bundle` refuses a bundle that fails verification (non-zero exit) instead of showing it.
- With `TRACEKIT_OBSERVE_TOKEN`, open `/?token=…` once: the token is exchanged for an HttpOnly, SameSite=Strict
  cookie and the browser is redirected to a URL without it. API calls take the cookie or `Authorization: Bearer`,
  no longer `?token=`. A `--host 0.0.0.0` observer now answers on its LAN address for authorized requests.

### Security (0.3: harness binding, closing fabricated runs)
After 0.2.1, any process running as the agent's user could still drive the real hook with a complete, well-formed
run that never happened, and it verified as `VERIFIED` (E8.6). The signer now checks *which program* sent each event,
from the kernel's view of the sender's process tree, not from anything the agent can write.
- **Registered harnesses.** `sudo tracekit init --harness [NAME=]PATH` (repeatable; default: the agent's CLI on
  root's PATH) registers the agent program. It must be root-owned with no group/world-writable file or directory
  above it, so the agent cannot replace it. An npm-installed CLI registers as its interpreter plus its script.
- **Binding.** A hook `run.start` is accepted only from a process descending from a registered harness binary,
  matched by executable (`/proc/<pid>/exe`), not by name. The signer records the harness instance (pid + kernel start
  time) in the signed `run.start` (`data.harness`, never accepted from the client), and every later hook or
  transcript event of that run must come from the same instance. Anything else is refused and recorded against the
  targeted run, so a fabricated run, or a detached helper writing into a live run, ends `VERIFIED WITH GAPS`.
- **Fabricated runs from inside the session** are still possible (the agent's own tool call can run the hook with a
  new session id). A second open run in the same harness instance is recorded as a `concurrent_run` capture gap.
- **Verifier.** A new `harness attribution` check names the attested harness, or warns that a system-mode run has no
  binding and its hook events could have come from any process running as the agent's user.
- **Signer privilege.** Reading another user's `/proc/<pid>/exe` needs `CAP_SYS_PTRACE`; the systemd unit grants it
  only when a harness is registered (`AmbientCapabilities`, `CapabilityBoundingSet`).
- **Modes.** `harness_binding: enforce` (default with a registered harness in system mode), `record` (gaps instead
  of refusals), or `off` (default with no harness, and in dev mode). The proxy and SDK sources are not bound.
- **Upgrading:** `sudo tracekit migrate --system --harness /usr/local/bin/claude`, then restart `tracekitd`.
- **Eval.** E8 gains E8.6 (fabricated run outside the harness), E8.7 (fabricated run inside a live session) and E8.8
  (a detached helper writing into a live run). Upstream 0.2.1 verifies all three as clean `VERIFIED`; with binding,
  all eight E8 cases are caught. CI runs E8 with a registered harness and gates on all eight.
- **Still open:** fabricated *events inside the real run*, sent by the agent's own tool calls through the same
  harness instance, are only caught by the proxy cross-check (`proxy_missing`). Closing that needs OS-level capture
  (planned for 0.4).

### Security (0.2.1 hotfix: insider attacks on the capture path)
Four attacks on a Linux system-mode install made hidden or fabricated activity verify as a clean `VERIFIED`. None
broke the signature, chain or witness; they all went around what feeds the ledger. Found by a black-box audit with
real separate OS users; reproduced as eval E8 (`eval/e8_insider.py`, now a required CI job).
- **Signer redirect (E8.1, E8.2).** The hooks took the signer address from the agent-writable
  `~/.tracekit-client/config.json` or `TRACEKIT_SOCKET`, so an agent could send tool calls to a decoy signer and
  switch back; restoring its counter files hid the gap. System mode now reads a root-owned
  `/etc/tracekit/client.json` (trusted only if root-owned and not group/world-writable) and ignores both.
- **Cross-user injection (E8.3).** Appends after `run.start` were not checked against the run's owner, and the
  socket is world-writable, so any local user could write events into another user's run, recorded as
  `source: hook`. The signer now refuses events from a uid other than the run owner's (the signer's own uid, used by
  the proxy, still passes) and records each refusal against the targeted run; ownership survives a restart.
- **Fail-open by default (E8.4).** A tool call ran unrecorded while the signer was down. System mode now fails
  closed unless the root-owned config sets `fail_mode: open`.
- **Policy swap (E8.5).** `TRACEKIT_POLICY` is ignored in system mode. `tracekit init` also pins the effective
  policy hash in the signer config; a run or decision under any other policy is a `policy_mismatch` capture gap.
- **Verdict.** `verify` and proof packs say `VERIFIED WITH GAPS (...)` instead of `VERIFIED` when capture gaps or
  refused writes exist. Single-run exports now keep refused-write `error` events, which were elided before.
- **Label.** The `hook` capture source now reads "reported by a hook process (any process running as the agent's
  user can send these)" instead of "observed at the harness hook".
- **Upgrading:** `sudo tracekit migrate --system [--fail-mode open|closed]`, then restart `tracekitd`. Dev mode is
  unchanged.
- **Still open:** an agent can send a fully fabricated, well-formed run through the real hook path (E8.6). It needs
  harness binding (planned for 0.3); with the proxy on it surfaces as `proxy_missing`.

### Added
- **LangGraph node tracing, Browser Use and Stagehand hooks** (#6): `TracekitCallbackHandler(tracer, nodes=True)` records
  each graph node as a policy-checked `node:<name>` step; `tracekit.adapters.browser` gates and records Browser Use
  actions and Stagehand `act`/`extract`/`observe`/`goto` (Python), `instrumentStagehand` in the TypeScript SDK. Runnable
  examples for every adapter in `examples/` (and `sdk/typescript/examples/`), run in CI.
- **`tracekit demo --agent codex|cursor|gemini`** (#7): the scripted demo sent as that agent's own hook payloads; a
  guarantee matrix per capture path in the README.
- **Observer over bundles, with cost** (#9): `tracekit observe --bundle run.tkb` (verified first; live view or
  `--export`), `--prices prices.json` adds cost per model call, agent and session.
- **`tracekit.init()`** (#5) as the one-line entry point (same as `tracekit_sdk.init()`), with an offline example for
  OpenAI, Anthropic and Gemini (`examples/model_calls.py`).
- **PGS end to end on a local chain** (#15): `contrib/onchain/pgs_onchain_demo.py` drives Proof-Gated Signing's guard and
  wallet on a Hardhat chain; blocked transactions are checked on-chain to be unsigned (nonce unchanged), a drift attack
  reverts on its post-conditions. Fixed: transaction summaries now keep the target of PGS-style call dicts.
- **Jaeger example** (#13): `examples/otel_jaeger_check.py` matches every span Jaeger holds to a signed record of a
  verified bundle (run against Jaeger 2.22).
- **Key attestation in bundles** (#16): `--key-attestation FILE` with an external signer; the document's hash is signed
  into checkpoints, exports carry the document, `verify` reports it (Tracekit checks identity, not vendor contents).
- **Auditor walkthrough** (#12), now in contrib/proofpack/README.md.
- **E7: SQL at a million events** (#8, now `contrib/query/e7_sql_scale.py`): every typical query under 1 s on 2 vCPUs; rollup columns are copied out of the
  JSON at index time (index format 4, rebuilt automatically) and inserts are batched.
- **TypeScript SDK** (`sdk/typescript`, `@cygnux/tracekit`): policy-gated `tool()`, OpenAI and Anthropic instrumentation
  (streaming included), Vercel AI SDK middleware; runs on Tracekit's Python engine through `python -m tracekit.bridge`.
- **OTLP/gRPC ingest**: `tracekit otel serve --grpc-port 4317` (optional `grpcio`), same receiver and guarantees as HTTP.
- **The signer refuses findings whose evidence does not match the ledger** (missing record, wrong hash, none cited), in
  addition to the check `tracekit verify` makes offline.
- **Token usage and cost** (#9). Optional `usage` on `model.exchange` responses (input, output, cache read, cache write,
  reasoning tokens), normalised from the Anthropic proxy, the OpenAI / Anthropic / Gemini SDKs and OpenTelemetry
  (GenAI semconv, OpenLLMetry, OpenInference, Vercel AI SDK). Exported as `gen_ai.usage.*`, queryable in SQL, shown in
  the observer. `tracekit cost` totals per run or model; cost only with a user-supplied price table (none built in).
  The schema change is additive (optional field); bundles that use it need this verifier.
- **Coding-agent hooks** (#7): `tracekit init --dev --agent codex|cursor|gemini` on the Claude Code hook pipeline (policy
  gate, approvals, signing, transcript hashing), with tool names mapped onto the policy vocabulary.
- **Adapters** (#6): MCP client sessions (`tracekit.adapters.mcp`) and Vercel AI SDK telemetry spans.
- **Proof packs** (#12, now `contrib/proofpack`: `tracekit-proofpack` / `tracekit-report`): bundle, readable report with every check, findings,
  coverage and an evidence-to-control map (EU AI Act Art. 12, SOC 2 CC7.2, ISO/IEC 42001 A.6.2.8). (It also shipped `verify.pyz`, a
  bundled verifier; removed in 0.3.0.)
- **Witness service** (#17): `tracekit witness init|token|serve`, an append-only RFC 6962 Merkle log of checkpoints with
  signed tree heads, per-signer tokens, fork refusal and conflict log; `https://` witness specs check inclusion and
  consistency proofs against a pinned witness key.
- **External signers** (#16): keep the signing key in a TPM, HSM, enclave or KMS through a long-lived helper process;
  signatures verified before use; key assurance signed into checkpoints and reported by `verify` ("signing key").
- **Causeway integration** (#14, now `contrib/causeway`): `tracekit causeway anchor|verify|import-tests|export`.
- **Guarded onchain transactions** (#15, now `contrib/onchain`): `guarded_tx` records a transaction guard's verdict
  (Proof-Gated Signing's `Guard.check` interface) before signing and never signs a blocked transaction; detectors
  TK-X006 to TK-X008.
- **Signed findings** (#10) and **say-vs-do detectors** (#11). `tracekit analyze` runs deterministic detectors (claims vs
  executed commands, requests vs executions, risky actions left out of the agent's account, secrets in output,
  retrospective policy violations) and signs each finding as a `review` event in `findings:<run>`, citing records by seq
  and hash. Bundles carry findings with their run; `tracekit verify` adds "findings cite intact evidence" and fails on
  missing or altered evidence. Findings appear in the live observer. E6 (`eval/e6_findings.py`) measures the detectors
  on 2,000 synthetic sessions, including held-out paraphrases they miss.
- **SQL over the ledger** (#8, now `contrib/query`: `tracekit-sql`). `tracekit sql` with views `runs`, `tool_calls`, `model_exchanges`, `findings`, `gaps`,
  backed by a stdlib SQLite index that reads only the ledger's new tail, checks hash links, and rebuilds itself if the
  ledger was rewritten. Read-only connection, time budget, table/JSON/CSV output, and `--mcp` for coding agents.
- **OTLP push with auth** (#13). `tracekit otel push --endpoint URL --header K=V [--all|--run R|--follow]` sends signed
  runs to Jaeger, Tempo or any OTLP/HTTP backend, once per run; `export --otel-header` and
  `OTEL_EXPORTER_OTLP_HEADERS` are honoured. An explicit endpoint path is used as given.
- **One-line SDK auto-instrumentation** (#5). `tracekit_sdk.init()` patches the installed OpenAI (chat completions,
  Responses), Anthropic (messages.create, messages.stream) and Google Gen AI (generate_content, generate_content_stream)
  SDKs, sync and async, streaming included. Each call is a signed request event written before the call is sent and a
  response event with model, finish reason, requested tool calls, error, status, latency and time to first chunk.
  Streams are recorded when exhausted, closed or garbage collected (abandoned streams are marked). Recording failures
  never affect the call; `fail_mode: closed` refuses a call that cannot be recorded before it reaches the provider.
  `Tracer.tool(..., tool_use_id=...)` links an execution to the model request that asked for it. The remote gateway
  accepts `model.exchange` as SDK evidence.
- **OpenTelemetry ingest** (#4). `tracekit otel serve` receives OTLP/HTTP traces (protobuf or JSON, gzip or deflate)
  on loopback, and the ingest gateway serves the same endpoint at `/v1/traces` with TLS and per-client tokens.
  GenAI semantic-convention spans, OpenLLMetry and OpenInference spans become signed `model.exchange`, `tool.call`,
  `policy.decision` and `tool.result` events, one run per trace. Policy is evaluated retrospectively: a call a deny or
  ask rule would have stopped is recorded as `flag` with the would-be decision. Exporter retries never duplicate
  evidence, a signer outage returns 503 so the exporter keeps the batch, and a rejected event is reported as an
  OTLP partial success. The protobuf decoder is built in, so the receiver adds no dependencies. See `docs/otel.md`.
- **OTLP export carries evidence links.** Every exported span has `tracekit.entry_hash`, the hash of the signed
  ledger entry it came from. Runs ingested from OpenTelemetry export with their original trace and span ids, and
  model spans report their real provider instead of always `anthropic`.

### Changed
- SDK tool calls made without a model id now get `tk_` ids (were `call_`, which collides with OpenAI call ids).
- `tracekit analyze`, `otel` and `sql` parse their own options (a leading `--option` used to be rejected).

### Fixed
- **TK-D010** denied `cp .env /tmp/x` as "writing to a credentials file"; it now matches credentials files only as the
  destination of `cp`/`mv`/`install`. Default policy version `2026.10-1`.
- The coverage report called every model exchange "at the proxy, cross-checked against hooks"; application-reported
  exchanges are now listed separately, and only proxy exchanges are cross-checked against hooks by the signer.
- `test_rate_limit` was timing-dependent and failed on slow machines; the bucket no longer refills during the test.

## 0.2.0rc1

First release candidate of v0.2: the signed evidence-bundle core, live observer and custom-agent SDK.
This entry lists the fixes from the production-hardening review on top of the v0.2 development branch.

### Added
- Evaluations E2 (overhead), E4 (seeded faults against a real bundle) and E5 (opt-in real Claude Code runs) ported to
  v0.2, with `make eval-agents`; results in `docs/evaluation.md`. `eval/_stack.py` is the shared throwaway-signer helper.

### Fixed
- **The browser verifier could show a valid run as TAMPERED.** Python and JavaScript write some numbers differently
  (`1e-05` against `0.00001`, `1.5e+20` against `150000000000000000000`) and JavaScript cannot hold integers above
  2**53, so any run containing such a value hashed differently in `replay.html` and the observer than in Python.
  Canonical JSON now writes numbers the way JavaScript does, and integers beyond 2**53 are recorded as strings.
  `tests/test_parity.py` runs the real JavaScript from both pages under Node against Python (skipped without Node).
- **Windows: stopping the signer.** `os.kill(pid, 0)` was used as a liveness probe, but on Windows signal 0 is a Ctrl+C
  event sent to the console process group, which can interrupt the caller. Liveness is now asked of the kernel, and
  the signer is asked for a final checkpoint before it is terminated (Windows has no catchable SIGTERM).
- **CI could hang for hours.** Jobs now have a 25 minute timeout, tests run verbosely, and a test stuck for 4 minutes
  dumps every thread's stack, so a hang fails with a diagnosis.
- **Bursts of concurrent writers lost events.** The signer's accept queue was Python's default of 5, so eight or more
  writers connecting at once got `EAGAIN` and, being fail-open, dropped events. The queue is 256 and the client retries
  a full-queue connect. Found by the new E2 evaluation; covered by `BurstOfWriters`.
- **A write to a path containing a NUL byte was not flagged on some Python and OS combinations.** The
  out-of-scope check relied on `realpath` raising; it now treats an embedded NUL as out of scope explicitly.
- **Tests assumed Linux.** Approvals used GNU `script -c` and `SO_PEERCRED`; they now use a stdlib `pty` helper
  and `peercred.has_peer_credentials()`. The full suite passes natively on macOS 26 (arm64, Python 3.9.6).
- **A retrying client could flood the ledger with `error` events** (47,947 records from one invalid event).
  Rejections are now recorded for the first 10 repeats per run and message, then once per power of ten.
- **Trusted-key files whose raw 32-byte key began or ended with a whitespace byte were mis-stripped**
  and rejected (a roughly 5% flaky failure). Raw keys are no longer stripped.
- **TK-D004 (`rm -rf /`) had super-linear regex behaviour** on adversarial input; it is rewritten linearly.
- **`tracekit init` crashed on a normal install.** `_hook_command()` built its command inside the
  `except` branch, so `tracekit init --dev` raised `UnboundLocalError` and wrote no hooks.
- **The observer replay showed `CHAIN ✗ TAMPERED` for every v0.2 run.** The browser re-hashed the
  translated display records instead of the raw ledger records. Replays now embed the raw records and
  verify the real hash chain; a one-byte edit still turns the badge red.
- **Canonical JSON could differ between Python and the browser** (`2.0` vs `2`, key order for
  characters outside the BMP), which could make a valid bundle look broken in `replay.html`.
- **The verifier could crash on a malformed bundle.** It now reports a failed check instead, rejects
  duplicate zip members and zip bombs, flags files the manifest does not list, cross-checks the
  manifest range, and no longer lets the (unsigned) manifest narrow which runs get checked.
- **Git witness retries failed** with "nothing to commit" after a partial publish, and `git init -b`
  needs git 2.28+. Publishing is idempotent and works with older git.
- **A lone UTF-16 surrogate, `NaN` or deeply nested JSON in an agent's output** could make the signer
  drop the event or a redaction recurse without bound. Events are sanitised before signing.
- **The SDK could raise inside the agent** on sets, bytes, datetimes or `NaN` in tool arguments or
  results. Values are coerced; `Tracer` is now a context manager that always records `run.end`.
- **Hook** no longer crashes on a non-object `tool_input` or malformed transcript lines, creates its
  state directory if missing, and hashes the transcript in a stream instead of reading it twice into memory.
- **Policy** validation rejects non-numeric `checkpoint_every` / `approval_timeout_s` and non-boolean
  flags; evaluation no longer fails on odd inputs or a path containing a NUL byte.
- **Settings files**: Tracekit refuses to touch a Claude Code settings file it cannot parse, writes
  atomically, and makes no new backup when nothing changes.
- **Dev setup** is idempotent (re-running `init --dev` no longer kills a healthy signer), and a stale
  pidfile can no longer cause an unrelated process to be signalled.
- **`tracekit uninstall --project`** no longer stops the shared dev signer.
- **Observer server**: Host-header allow-list against DNS rebinding, constant-time token check,
  Content-Security-Policy and other security headers, cached verification, resilient ledger tail,
  friendly errors for a busy port or a missing ledger.
- **Observer UI**: no third-party font request (the replay is now fully offline), real error states and
  automatic retry in live mode, phone layout, `<noscript>` note.
- **CLI**: `--version`, clear one-line errors instead of tracebacks (`TRACEKIT_DEBUG=1` restores them),
  approval ids may be abbreviated to a unique prefix, bad numeric options are rejected, `export --run`
  and `--since` are honoured.
- **Signer** takes a final checkpoint on Ctrl-C as well as SIGTERM, and tightens a group- or
  world-readable key file.

### Added
- Claude Code plugin and marketplace manifest (`plugin/`, `.claude-plugin/`), with `/tracekit-status`, `/tracekit-verify`, `/tracekit-pending`.
- Adapters: `tracekit.adapters.traced` (any function) and `tracekit.adapters.langchain` (LangChain / LangGraph), `tracekit[langchain]` extra.
- Remote ingestion: `tracekit ingest token|serve`, `tracekit init --remote`; token-authenticated, TLS, rate-limited, events recorded as namespaced `sdk` runs.
- Rekor witness (experimental): RFC 6962 inclusion proofs, signed-entry-timestamp check against a pinned key, `rekord` entries.
- macOS: `LOCAL_PEERCRED` caller attestation, `ps`-based process checks, and an experimental launchd system mode (`--experimental-macos`). `docs/portability.md`.
- `docs/sample/` (a real bundle, a tampered copy, the key), `docs/evaluation.md`, design-partner kit, review packet, `paper/v0.2-update-draft.md`.
- Default policy: TK-D010 (shell writes to credential files) and TK-D011 (sending key and cloud-credential files), and wider TK-D002 (pipes to python/perl/ruby/node, download-then-run) and TK-D004 (quoted `$HOME`, split flags).
- `tracekit init --no-hooks` now also applies to system mode.
- `action.yml`: a composite GitHub Action that runs `tracekit verify` on a bundle.
- `Makefile` (`make check`, `make eval`, `make demo`), `CONTRIBUTING.md`, issue and PR templates,
  a tag-driven release workflow with PyPI trusted publishing (`docs/RELEASING.md`).

### Changed
- The v0.1 prototype was removed (root scripts, `legacy/`, its tests, demo script and sample output, and the
  v0.1 experiment code). `tracekit migrate` still converts v0.1 ledgers. `tracekit_sdk.Tracer` is now the
  v0.2 signed SDK only; the unauthenticated `endpoint=` ingest mode is gone. The duplicate root `schema/` was removed.
- E1 (integrity) and E3 (policy gate) evaluations were rewritten for v0.2; E2/E4/E5 and the paper figure
  generators were v0.1-only and were removed (the paper in `paper/` describes v0.1).
- Observer: the live feed is bounded (`TRACEKIT_OBSERVE_MAX_RECORDS`, default 50000); `/api/snapshot` now returns
  `{next, dropped, records}`.
- Policy: regexes with a repeat of a repeat are rejected at load; each match has a 0.5 s budget (a timeout counts as
  a match); subjects are matched in overlapping 16 KiB windows so padding cannot push a command out of view, and a subject over 256 KiB is treated as matching (fail safe). Default rules no longer deny `.env.example`-style files or the word
  `sudo` inside `grep`/`echo` arguments (E3 benign false positives 3/40 to 0/40).
- An unreachable OTLP collector no longer aborts `tracekit export --otel-endpoint`; the bundle is still written.
- Exports (`tracekit export`, `tracekit observe --export`) are written atomically.
- Version is single-sourced from `tracekit/__init__.py`; packaging metadata, classifiers and sdist
  manifest added; CI workflow added.
