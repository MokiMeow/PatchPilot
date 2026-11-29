import { closePostgresStore, closeQueue, JsonDatabase, PatchPilotError, PatchPilotService, getSettings, hydrateFromPostgres, integrationHealth, postgresStatus, queueEnabled, queueStatus, redact, runWatchCycle, scheduleWatchCycle, startQueueWorker, watchStatus } from "@patchpilot/core";

const db = new JsonDatabase();
const service = new PatchPilotService(db);
let worker: Awaited<ReturnType<typeof startQueueWorker>> | undefined;

async function drain(): Promise<void> {
  try {
    await worker?.close();
  } finally {
    await Promise.all([closeQueue(), closePostgresStore()]);
  }
}

async function main() {
  // Hydrate the local working copy from Postgres (durable system of record) when enabled.
  const hydrated = await hydrateFromPostgres(db);
  const redisMode = queueEnabled();
  const queue = await queueStatus();
  if (redisMode && !queue.counts) throw new PatchPilotError("queue_unavailable", queue.message, {}, 503);

  console.log(JSON.stringify({
    service: "patchpilot-worker",
    mode: redisMode ? "redis-queue" : "local-inline",
    hydratedFromPostgres: hydrated,
    postgres: await postgresStatus(),
    queue,
    message: redisMode
      ? "Redis durable queue selected."
      : "Local inline mode is ready. API-triggered scans execute through the shared service.",
    integrations: integrationHealth()
  }, null, 2));

  if (process.argv.includes("--scan-all")) {
    const report = await service.scanAll();
    await drain();
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (redisMode) {
    worker = await startQueueWorker({
      scan: (projectId) => service.scanProject(projectId),
      scanAll: () => service.scanAll(),
      remediate: (findingId) => service.startGuardedRemediation(findingId),
      watchCycle: () => runWatchCycle({ db, scanAll: () => service.scanAll() })
    });
    const settings = getSettings(db);
    if (settings.watch.enabled) {
      await scheduleWatchCycle(settings.watch.intervalMinutes);
      console.log(JSON.stringify({ watch: "scheduled (durable)", status: watchStatus(db) }));
    }
    console.log(JSON.stringify({ worker: "started", note: "Press Ctrl+C to stop." }));
    let stopping = false;
    const shutdown = () => {
      if (stopping) return;
      stopping = true;
      void drain().then(() => process.exit(0), fail);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  } else {
    await drain();
  }
}

function fail(error: unknown): never {
  console.error(JSON.stringify({ ok: false, error: redact(error instanceof Error ? error.message : String(error)) }, null, 2));
  process.exit(1);
}

main().catch(async (error) => {
  await drain().catch(() => undefined);
  fail(error);
});
