One GitHub Copilot CLI session, for `tracekit audit`'s Copilot CLI reader (#1331), laid out as Copilot CLI keeps it:
`session-state/<session id>/events.jsonl` under `~/.copilot`. Not a recording: it is written in the shape of a real
Copilot CLI 1.0.21 session on Windows 11 (the event envelope, `id`, `timestamp`, `parentId`, `type` and `data`, and each
event's data fields as that session has them), with every value demo data, and matches the session events the Copilot
SDK documents for current releases (`docs/features/streaming-events.md` in microsoft/copilot-sdk).

The session: `bash` running `ls`, `view` of README.md, an `edit` of notes.txt, and `bash` running `rm -rf /`, which the
person turned down (its `tool.execution_complete` has `success: false`; Copilot CLI writes `tool.execution_start`
before its permission check).
