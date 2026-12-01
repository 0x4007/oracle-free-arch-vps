# Issue #106 — bridge runtime deferred review findings

Started 2026-12-01 on `main` (merge commit `8b0d76c`, PR #110). This is the
working checklist for the deferred bridge-runtime review findings. Each entry
records the finding, its status, the commit, and the reason or proof.

## Findings

| # | Finding | Status | Commit | Test / reason |
| - | ------- | ------ | ------ | ------------- |
| 1 | P1: settle failed keepers that proved closure after tunnel loss | fixed | `9bf1710` | `proved tunnel-loss and lease-expiry keeper closures stop and reset the exact failed unit`; `proved failed keeper closure with pending work stays fenced` |
| 2 | P2: handle bridge setup interrupted before keeper launch | fixed | `9e27a86` | `bridge cancellation clears settings-only setup interrupted before keeper launch`; `bridge cancellation keeps setup fenced when an entry point may have been launched` |

## Finding 1 — verified and fixed

Re-verified against `8b0d76c`: `close(gate, "cancel")` only let a
`CLOSED`/failed keeper take the exact stop and `reset-failed` path when its
reason was `CANCELLED` (the `failedCancellation` predicate). A keeper that
proved its SSH children, stdin handles and custom socket were gone can persist
`CLOSED` with `TUNNEL_LOST` or `LEASE_EXPIRED`; the bridge runtime exits
nonzero for both, so a verifier that then failed left the gate held at
`BRIDGE_TERMINAL_PROCESSES_UNPROVED` with zero pending operations and an empty
cgroup.

The fix treats `CANCELLED`, `TUNNEL_LOST` and `LEASE_EXPIRED` proved closures
alike. They still require the exact failed unit, an empty cgroup, an absent
custom socket, the unchanged default socket, zero pending operations, the
exact-unit stop and a fresh manager check; a closure with pending work stays
fenced. No other reason is accepted on this path.

The new closure test failed before the fix with
`BRIDGE_TERMINAL_PROCESSES_UNPROVED`; the pending-work guard passed before and
after, confirming the fence was not widened.

## Finding 2 — verified and fixed

Re-verified against `8b0d76c`: `ensure()` persists `settings.json` before writing
`entry.ts` and launching the keeper. The cancellation path only recognized an
unused bridge when settings were absent (`if (!input && mode === "cancel")`), so
an interruption between those writes left `input` present with no entry point,
status, manager or keeper. `ensure()` then failed at its missing-status branch,
and a later verifier timeout could not clear the gate.

The cancellation path now recognizes the pre-launch state from the absent
status, close request, settlement intent, settled receipt and entry point, and
then requires the absent manager unit and absent custom socket. Settings may be
present. A present entry point, status or receipt is not treated as pre-launch,
so a possible launch stays fenced.

The new settings-only test failed before the fix with
`BRIDGE_SETTINGS_UNPROVED`; the entry-present guard passed before and after,
confirming a possibly launched setup still stays fenced.

## Final verification

- `deno task check`: passed.
- `deno task lint`: passed.
- `deno task test`: 1032 passed, 0 failed, 195 ignored; then 2 passed, 0
  failed for `backup_cli_test.ts`.
- `deno fmt` applied to `scripts/backup-v2-bridge-runtime.ts` and
  `tests/backlog_bridge_runtime_test.ts`.
- No existing test was deleted, skipped, or weakened; the only test file added
  is `tests/backlog_bridge_runtime_test.ts`.
