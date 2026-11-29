import { on } from "node:events";
import { loadDotenvFile, safeJson } from "./live-utils.ts";

loadDotenvFile();
// Default to the docker-compose Redis if not already configured.
process.env.PATCHPILOT_QUEUE_MODE ||= "redis";
process.env.REDIS_URL ||= "redis://localhost:6379";

// Round-trips a job through the real Redis/BullMQ queue: start a worker, enqueue
// a ping, wait for it to be processed, then close. Proves durable queue plumbing.
async function main() {
  const core = await import("../packages/core/src/index.ts");
  if (!core.queueEnabled()) {
    console.log(safeJson({ ok: false, message: "queue not enabled" }));
    process.exit(1);
  }
  const worker = await core.startQueueWorker({
    scan: async () => undefined,
    scanAll: async () => undefined,
    remediate: async () => undefined,
    watchCycle: async () => undefined
  });
  const completed = on(worker, "completed", { signal: AbortSignal.timeout(15_000) });
  try {
    const jobId = await core.enqueue({ type: "ping" });
    if (!jobId) throw new Error("Redis did not return a job ID.");
    for await (const [job, result] of completed) {
      if (job.id !== jobId) continue;
      if (result?.ok !== true) throw new Error("The Redis ping worker returned an unexpected result.");
      break;
    }
    const status = await core.queueStatus();
    if (!status.counts) throw new Error(status.message);
    console.log(safeJson({ ok: true, jobId, status, note: "The worker completed the exact ping job." }));
  } finally {
    await completed.return?.();
    try {
      await worker.close();
    } finally {
      await core.closeQueue();
    }
  }
}

main().catch((error) => {
  console.error(safeJson({ ok: false, error: error instanceof Error ? error.message : String(error) }));
  process.exit(1);
});
