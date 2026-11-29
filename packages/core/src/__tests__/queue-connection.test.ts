import { afterEach, expect, it, vi } from "vitest";

const redis = vi.hoisted(() => ({
  queue: vi.fn(),
  worker: vi.fn(),
  event: vi.fn(),
  counts: vi.fn(async () => ({ completed: 1 })),
  close: vi.fn(async () => undefined),
}));

vi.mock("bullmq", () => ({
  Queue: class {
    constructor(name: string, options: unknown) { redis.queue(name, options); }
    on = redis.event;
    close = redis.close;
    getJobCounts = redis.counts;
  },
  Worker: class {
    constructor(name: string, _handler: unknown, options: unknown) { redis.worker(name, options); }
    on = redis.event;
    close = redis.close;
  },
}));

import { closeQueue, queueStatus, startQueueWorker } from "../queue";

afterEach(async () => {
  await closeQueue();
  vi.unstubAllEnvs();
  vi.clearAllMocks();
});

it("passes the full configured Redis URL to one producer and the worker", async () => {
  const url = "rediss://fixture-user:fixture%40value@example.invalid:6380/7";
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", url);
  const processors = { scan: vi.fn(), scanAll: vi.fn(), remediate: vi.fn(), watchCycle: vi.fn() };

  expect(await Promise.all([queueStatus(), queueStatus()])).toEqual([
    expect.objectContaining({ enabled: true, counts: { completed: 1 } }),
    expect.objectContaining({ enabled: true, counts: { completed: 1 } }),
  ]);
  expect(redis.queue).toHaveBeenCalledExactlyOnceWith("patchpilot", {
    connection: { url, connectTimeout: 5_000 },
  });
  const worker = await startQueueWorker(processors);
  expect(redis.worker).toHaveBeenCalledExactlyOnceWith("patchpilot", {
    connection: { url, connectTimeout: 5_000 },
  });
  await worker.close();
});

it.each([
  "https://fixture-user:fixture-value@example.invalid:6380/7",
  "redis://fixture-user:%ZZ@example.invalid:6380/7",
  "redis://example.invalid/invalid-db",
  "redis://example.invalid/1?db=2",
  "redis://example.invalid/1#fragment",
])("rejects unsupported Redis configuration without exposing input", async (url) => {
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", url);
  const result = await queueStatus();
  expect(result).toMatchObject({ enabled: true, message: expect.stringContaining("REDIS_URL") });
  expect(result.message).not.toContain(url);
  expect(redis.queue).not.toHaveBeenCalled();
});

it("omits raw client errors from queue diagnostics", async () => {
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", "redis://127.0.0.1:6380");
  redis.counts.mockRejectedValueOnce(new Error("Unsafe client error detail"));
  expect(await queueStatus()).toEqual({ enabled: true, message: "Redis queue unavailable. Check the connection." });
});
