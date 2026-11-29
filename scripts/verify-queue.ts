import { on } from "node:events";
import { closeQueue, enqueue, queueStatus, startQueueWorker } from "../packages/core/src/queue.ts";

// Default to the docker-compose Redis if not already configured.
process.env.PATCHPILOT_QUEUE_MODE ||= "redis";
process.env.REDIS_URL ||= "redis://localhost:6379";

let stage = "queue setup";

async function main() {
  const signal = AbortSignal.timeout(30_000);
  const deadline = new Promise<never>((_resolve, reject) => {
    signal.addEventListener("abort", () => reject(new Error("Redis verification deadline exceeded.")), { once: true });
  });
  let worker: Awaited<ReturnType<typeof startQueueWorker>> | undefined;
  let completed: ReturnType<typeof on> | undefined;
  let succeeded = false;
  let report;
  try {
    stage = "producer readiness";
    const ready = await Promise.race([queueStatus(), deadline]);
    if (!ready.counts) throw new Error(ready.message);
    stage = "worker readiness";
    worker = await startQueueWorker({
      scan: async () => undefined,
      scanAll: async () => undefined,
      remediate: async () => undefined,
      watchCycle: async () => undefined
    });
    await Promise.race([worker.waitUntilReady(), deadline]);
    completed = on(worker, "completed", { signal });
    stage = "ping enqueue";
    const jobId = await Promise.race([enqueue({ type: "ping" }), deadline]);
    if (!jobId) throw new Error("Redis did not return a job ID.");
    stage = "ping completion";
    for await (const [job, result] of completed) {
      if (job.id !== jobId) continue;
      if (result?.ok !== true) throw new Error("The Redis ping worker returned an unexpected result.");
      break;
    }
    stage = "queue status";
    const status = await Promise.race([queueStatus(), deadline]);
    if (!status.counts) throw new Error(status.message);
    report = { ok: true, jobId, status, note: "The worker completed the exact ping job." };
    succeeded = true;
  } finally {
    if (succeeded) stage = "shutdown";
    await completed?.return?.();
    try {
      await worker?.close(!succeeded);
    } finally {
      await closeQueue();
    }
  }
  console.log(JSON.stringify(report, null, 2));
}

main().catch(() => {
  console.error(JSON.stringify({ ok: false, error: `Redis verification failed during ${stage}.` }));
  process.exitCode = 1;
});
