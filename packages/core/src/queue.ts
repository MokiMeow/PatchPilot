import type { Queue as RedisQueue, RedisOptions } from "bullmq";
import { getEnv } from "./env";
import { PatchPilotError } from "./errors";

/**
 * Durable job queue + scheduler backed by Redis/BullMQ (opt-in). Enabled only
 * when PATCHPILOT_QUEUE_MODE=redis AND REDIS_URL is set; otherwise PatchPilot
 * uses its existing inline execution (default), so tests/demos are unaffected.
 *
 * The queue survives process restarts (jobs + repeatable watch schedule live in
 * Redis), which is the durable-scheduler the file-only inline mode lacked.
 */
export const QUEUE_NAME = "patchpilot";

export type QueueJob =
  | { type: "ping" }
  | { type: "scan"; projectId: string }
  | { type: "scan-all" }
  | { type: "remediate"; findingId: string }
  | { type: "watch-cycle" };

export function queueEnabled(): boolean {
  return getEnv("PATCHPILOT_QUEUE_MODE") === "redis" && Boolean(getEnv("REDIS_URL"));
}

function connection(): RedisOptions {
  try {
    const url = new URL(getEnv("REDIS_URL") ?? "");
    if ((url.protocol === "redis:" || url.protocol === "rediss:") &&
        url.hostname && url.port !== "0" && !url.search && !url.hash &&
        /^(?:\/\d*)?$/.test(url.pathname) &&
        (!url.pathname.slice(1) || Number.isSafeInteger(Number(url.pathname.slice(1))))) {
      // ioredis decodes URL credentials when it connects. Catch malformed
      // escapes here so parser diagnostics never contain the configured URL.
      decodeURIComponent(url.username);
      decodeURIComponent(url.password);
      return { url: url.href, connectTimeout: 5_000 };
    }
  } catch {
    // The configured URL may include credentials.
  }
  throw new PatchPilotError("queue_url_invalid", "REDIS_URL must be a redis:// or rediss:// URL with an optional database number and no query or fragment.", {}, 400);
}

// bullmq is imported lazily so the dependency never loads on the default path.
async function bull() {
  return import("bullmq");
}

let queueInstance: RedisQueue<QueueJob> | undefined;

async function getQueue() {
  if (queueInstance) return queueInstance;
  const { Queue } = await bull();
  if (queueInstance) return queueInstance;
  const queue = new Queue<QueueJob>(QUEUE_NAME, { connection: connection() });
  queue.on("error", () => console.warn("[patchpilot] Redis queue connection failed."));
  queueInstance = queue;
  return queue;
}

export async function closeQueue(): Promise<void> {
  const queue = queueInstance;
  queueInstance = undefined;
  await queue?.close();
}

export async function enqueue(job: QueueJob): Promise<string | undefined> {
  if (!queueEnabled()) throw new Error("Queue mode is not enabled (set PATCHPILOT_QUEUE_MODE=redis + REDIS_URL).");
  const queue = await getQueue();
  const added = await queue.add(job.type, job, { removeOnComplete: 100, removeOnFail: 100 });
  return added.id;
}

/** Schedules a durable repeatable watch cycle (survives restarts). */
export async function scheduleWatchCycle(intervalMinutes: number): Promise<void> {
  const queue = await getQueue();
  await queue.add("watch-cycle", { type: "watch-cycle" }, { repeat: { every: Math.max(1, intervalMinutes) * 60_000 }, jobId: "watch-cycle" });
}

export async function queueStatus(): Promise<{ enabled: boolean; counts?: Record<string, number>; message: string }> {
  if (!queueEnabled()) return { enabled: false, message: "Inline mode (set PATCHPILOT_QUEUE_MODE=redis + REDIS_URL for the durable queue)." };
  try {
    const queue = await getQueue();
    return { enabled: true, counts: await queue.getJobCounts(), message: "Redis queue reachable." };
  } catch (error) {
    return {
      enabled: true,
      message: error instanceof PatchPilotError ? error.message : "Redis queue unavailable. Check the connection."
    };
  }
}

export interface QueueProcessors {
  scan: (projectId: string) => Promise<unknown>;
  scanAll: () => Promise<unknown>;
  remediate: (findingId: string) => Promise<unknown>;
  watchCycle: () => Promise<unknown>;
}

/**
 * Starts a BullMQ worker that processes jobs via the provided service callbacks.
 * Returns the worker (call .close() to stop). No-op-safe: throws clearly if the
 * queue is not enabled.
 */
export async function startQueueWorker(processors: QueueProcessors) {
  if (!queueEnabled()) throw new Error("Queue mode is not enabled.");
  const { Worker } = await bull();
  const worker = new Worker<QueueJob>(
    QUEUE_NAME,
    async (job: { name: string; data: QueueJob }) => {
      const data = job.data;
      switch (data.type) {
        case "ping": return { ok: true };
        case "scan": return processors.scan(data.projectId);
        case "scan-all": return processors.scanAll();
        case "remediate": return processors.remediate(data.findingId);
        case "watch-cycle": return processors.watchCycle();
        default: return { ignored: true };
      }
    },
    { connection: connection() }
  );
  worker.on("error", () => console.warn("[patchpilot] Redis worker connection failed."));
  return worker;
}
