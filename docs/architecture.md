# Architecture

PatchPilot has four executable surfaces:

- `apps/web`: Next.js dashboard and API route handlers.
- `packages/core`: scanner, risk, inventory, audit, approval, validation, integration, and plugin services.
- `apps/worker`: local inline worker entrypoint for scan-all. Redis/BullMQ is available as an opt-in Docker-backed queue/scheduler path.
- `apps/mcp`: stdio MCP server exposing PatchPilot tools.

State is stored in a local JSON file by `JsonDatabase` by default. An opt-in Postgres write-through/hydration path is available for local durable verification without changing API or MCP tool behavior.

The JSON adapter writes a complete snapshot to a private file in the same
directory, flushes it, and replaces the previous snapshot. Readers see the
prior or subsequent file. If the local file is unreadable or invalid, callers
report an error and preserve it for recovery. A missing file initializes an
empty instance. Use one writer process with JSON mode. Atomic replacement does
not coordinate concurrent read-modify-write operations across processes.
On Windows a short sharing conflict is retried. A sustained lock leaves the
previous snapshot intact and surfaces the write error.

With the opt-in Postgres mirror, a process sends saved snapshots in their local
commit order. Each commit includes a revision in both copies. Hydration waits
for queued writes from that process. Across restarts it also checks that Postgres
has the saved local revision before replacing the file. If the revision differs
or the remote row is missing, startup and `pnpm db:hydrate` stop and keep the
local copy. Unreadable local state also stops hydration. A valid hydrated file
retains its acknowledged revision without writing the snapshot back to
Postgres. The next process can still detect an older remote restore. Older
snapshots with no revision still support hydration. Upgrade all processes that
can access the same file together.

If snapshots diverge, stop the writer and preserve both copies. Review the saved
state and audit receipts to identify any unapplied local changes before choosing
a recovery source. To recover from Postgres after making that choice, move the
local file to an operator-owned backup location and run `pnpm db:hydrate`, then
check the restored inventory and receipts before resuming work. The architecture
supports one writer. The mirror cannot recover pending changes if the only local
copy is lost before they reach Postgres.

The worker waits for its queued Postgres mirror writes on a graceful stop and
reports an error if its last snapshot did not commit. A lost idle connection
is logged, and the next store operation can reconnect. Abrupt termination
still relies on the local revision check at the next startup.

Data flow:

1. Add project.
2. Validate GitHub credentials or local path allowlist.
3. Detect package manager and stack.
4. Scan npm direct dependencies through OSV API.
5. Enrich CVEs with EPSS and CISA KEV.
6. Score risk and store findings.
7. Render dashboard, threat radar, and blast radius from persisted records.
8. Remediation creates a real Codex job only when Codex is available; otherwise records `codex_not_executed`.
9. Approval callbacks require signed, unexpired HMAC tokens.
10. State-changing actions produce audit receipts.
