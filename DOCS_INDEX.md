# Docs Index

Last full scan: 2026-12-06 · 30 docs · 0 stale (0%)

## Active

| Doc | Path | Status | Updated |
|---|---|---|---|
| Readme | `README.md` | active | 2026-12-03 |
| Changelog | `CHANGELOG.md` | active | 2026-11-28 |
| Contributing | `CONTRIBUTING.md` | active | 2026-12-01 |
| Security policy | `SECURITY.md` | active | 2026-10-12 |
| Coding agents (Codex, Cursor, Gemini, OpenCode) | `docs/coding-agents.md` | active | 2026-12-05 |
| What Tracekit records for each agent app | `docs/what-tracekit-records.md` | active | 2026-12-03 |
| Privacy | `docs/privacy.md` | active | 2026-11-27 |
| Proof pack | `contrib/proofpack/README.md` | active | 2026-10-20 |
| Findings detectors | `docs/findings.md` | active | 2026-12-06 |
| SQL index | `contrib/query/README.md` | active | 2026-10-20 |
| OpenTelemetry | `docs/otel.md` | active | 2026-12-04 |
| Signing | `docs/signing.md` | active | 2026-11-23 |
| Witnesses | `docs/witnesses.md` | active | 2026-11-26 |
| Sample bundles | `docs/sample/README.md` | active | 2026-11-04 |
| What's stable | `docs/support.md` | active | 2026-12-03 |
| Walkthrough (recorded, with screenshots) | `docs/walkthrough.md` | active | 2026-11-18 |
| Viewer (`tracekit view`) | `docs/viewer.md` | active | 2026-12-06 |
| Graph across v2 bundles | `docs/graph.md` | active | 2026-10-28 |
| Proof on a pull request (`tracekit proof`) | `docs/proof.md` | active | 2026-12-06 |
| A2A gateway (experimental) | `docs/a2a.md` | active | 2026-10-28 |
| C2C transfer records (experimental) | `docs/c2c.md` | active | 2026-11-22 |
| Threat model: laptop | `docs/threat-model-laptop.md` | active | 2026-11-26 |
| Threat model: v2 signer | `docs/threat-model-server.md` | active | 2026-11-10 |
| Evaluation | `docs/evaluation.md` | active | 2026-12-06 |
| Portability | `docs/portability.md` | active | 2026-12-06 |
| Remote ingest | `docs/remote-ingest.md` | active | 2026-12-04 |
| Adapters | `docs/adapters.md` | active | 2026-12-06 |
| Integrations | `docs/integrations.md` | active | 2026-12-03 |
| Review packet | `docs/review-packet.md` | active | 2026-12-06 |
| Releasing | `docs/RELEASING.md` | active | 2026-12-04 |

## Stale

None.

Fix with `/repair-docs`: it re-verifies the prose against the code, then refreshes the manifest.

## Missing

Code with no design doc:

- `tracekit/daemon.py`: signer internals (run state, approvals, checkpoints) — `docs/architecture.md` summarises the v1 signer in a paragraph and `docs/signing.md` covers its signing; the rest has no doc
- `tracekit/policy.py`: the v1 policy rule format and matching semantics have no reference doc (v2's is `docs/policy-v2.md`)

## Archived

Superseded docs: marked here, not deleted.

None.
