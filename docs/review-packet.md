# Threat-model review packet

For an outside reviewer. The goal is to find where Tracekit's claims are wrong or overstated, not to approve it.
[Issue #1](https://github.com/Cygnux-Labs/Tracekit/issues/1) tracks the review.

## What to read, in order

1. `README.md`: the claims as a user reads them, and the "Limits" section.
2. `docs/threat-model-laptop.md`: attackers A1-A4 and the bundle exporter, trust roots, invariants, the claim-to-invariant table,
   and harness binding. `docs/threat-model-server.md`: the v2 signer's adversaries S1-S6 and invariants I0-I10.
3. `docs/signing.md`, `docs/witnesses.md`, `docs/privacy.md`, `docs/remote-ingest.md`, `docs/format-v2.md`.
4. Code: `tracekit/daemon.py` (the v1 signer), `tracekit/ledger.py`, `tracekit/bundle.py` (the v1 verifier),
   `tracekit/policy.py`, `tracekit/hook.py`, `tracekit/ingest.py`, `tracekit/rekor.py`; for v2,
   `tracekit/signer/service.py` and `tracekit/signer/pipeline.py` (the signer), `tracekit/verify/v2.py` (the verifier)
   and `tracekit/harness_helper.py` (harness binding).
5. `tests/test_v02.py`, `tests/test_hardening.py`: what is claimed to be tested. `eval/e8_insider.py`: insider attacks
   against a real system-mode signer, run by CI on every pull request. `tests/kit/`: the v2 conformance kit.

## The claims to attack

| # | Claim | Where to look |
|---|---|---|
| 1 | In system mode a user who is not the signer's user cannot write, rewrite or delete ledger records | `ledger.py` ownership, `install.py init_system`, threat model A1/A3 |
| 2 | Records are hash-chained and signed, so edits, deletions, reordering and forgery are detected | `core.event_hash`, `ledger.make_record`, `bundle._verify` |
| 3 | An off-host witness detects truncation and a full re-sign by a key holder | `witness.py`, `bundle._verify` step 4, eval E1 |
| 4 | Tool calls matching a deny rule never execute (hook mode) | `hook.py`, `policy.py`, fail modes |
| 5 | Held calls cannot be approved from inside the agent's own session | `daemon._self_approval_reason` |
| 6 | The verifier reports what it could not check (unanchored, coverage gaps) instead of passing | `bundle.Report`, `coverage.py` |
| 7 | The canonical JSON in Python and in the replay page agree | `core.canon`, `replay.py`, `ui/terminal.html` |
| 8 | A remote SDK client cannot forge hook/proxy/transcript evidence or write into another run | `ingest.sanitize`, daemon source rules |
| 9 | Redaction keeps secrets out of recorded content under the default settings | `privacy.py`, `docs/privacy.md` |
| 10 | With a registered harness (`init --harness`, Linux system mode), a run started or an event written by a process outside that harness instance is refused and recorded | `harness_helper.py`, threat model "Harness binding", eval E8.6 and E8.8 |
| 11 | v2: the agent's process holds no signing key, chain head or sequence number, and gaps are signed, never silent | `signer/pipeline.py`, `signer/service.py`, server threat model I1 and I6 |
| 12 | v2: a bundle verifies offline against its trust file, and a verifier built from format v2 alone reaches the same verdicts on the conformance kit's cases | `verify/v2.py`, `tests/kit/run_kit.py`, `docs/format-v2.md` |

## Questions we most want answered

- What can an attacker at each of A1-A3 (laptop) or S1-S5 (v2 signer) do that the threat models say they cannot?
- Which claim fails if the signer's user and the agent's user share a group, a container or a sudo rule?
- Is any verdict wording stronger than what was checked?
- What in the replay page or bundle format could mislead a non-expert reading it?
- Are the policy rules worth keeping as a default, given the evasions listed in `docs/evaluation.md`?

## Known limits you do not need to rediscover

[Known limits](limits.md), the README's "The promise, and its limits" and the threat model's "Open problems": faked command output, actions
inside subprocesses, activity after the last hook, host compromise (A4), unsigned manifest, witness independence,
host clocks. macOS system mode and the Rekor witness are experimental and not validated on real services.

## How to report

Privately, per `SECURITY.md`. A short written finding with the claim number, the scenario and a reproduction
(a bundle or a command sequence) is ideal.
