import { afterEach, expect, it, vi } from "vitest";

const redis = vi.hoisted(() => ({
  queue: vi.fn(),
  worker: vi.fn(),
  event: vi.fn(),
  counts: vi.fn(async () => ({ completed: 1 })),
  ready: vi.fn(async () => undefined),
  close: vi.fn(async () => undefined),
}));

vi.mock("../env", () => ({ getEnv: (name: string) => process.env[name] || undefined }));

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
    waitUntilReady = redis.ready;
  },
}));

import { closeQueue, queueEnabled, queueStatus, startQueueWorker } from "../queue";

const processors = { scan: vi.fn(), scanAll: vi.fn(), remediate: vi.fn(), watchCycle: vi.fn() };

afterEach(async () => {
  await closeQueue();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.clearAllMocks();
});

it("passes the full configured Redis URL to one producer and the worker", async () => {
  const url = "rediss://fixture-user:fixture%40value@example.invalid:6380/7";
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", url);
  expect(await Promise.all([queueStatus(), queueStatus()])).toEqual([
    expect.objectContaining({ enabled: true, counts: { completed: 1 } }),
    expect.objectContaining({ enabled: true, counts: { completed: 1 } }),
  ]);
  expect(redis.queue).toHaveBeenCalledExactlyOnceWith("patchpilot", {
    connection: { url, connectTimeout: 5_000, commandTimeout: 10_000 },
  });
  const worker = await startQueueWorker(processors);
  expect(redis.worker).toHaveBeenCalledExactlyOnceWith("patchpilot", {
    connection: { url, connectTimeout: 5_000 },
  });
  expect(redis.ready).toHaveBeenCalledTimes(1);
  await worker.close();
});

it("keeps the unset mode inline and reports a missing URL for explicit Redis", async () => {
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", undefined);
  vi.stubEnv("REDIS_URL", "redis://127.0.0.1:6380");
  expect(queueEnabled()).toBe(false);
  expect(await queueStatus()).toMatchObject({ enabled: false });

  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", undefined);
  expect(queueEnabled()).toBe(true);
  expect(await queueStatus()).toEqual({ enabled: true, message: "Redis queue mode requires REDIS_URL." });
  await expect(startQueueWorker(processors)).rejects.toMatchObject({ code: "queue_url_missing" });
  expect(redis.queue).not.toHaveBeenCalled();
  expect(redis.worker).not.toHaveBeenCalled();
});

it("bounds a stalled producer check and lets the same producer recover", async () => {
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", "redis://127.0.0.1:6380");
  await queueStatus();
  vi.useFakeTimers();
  redis.counts.mockImplementationOnce(() => new Promise<never>(() => {}));
  const stalled = queueStatus();
  await vi.advanceTimersByTimeAsync(10_000);
  expect(await stalled).toEqual({ enabled: true, message: "Redis queue readiness timed out. Check the connection." });
  expect(await queueStatus()).toMatchObject({ enabled: true, counts: { completed: 1 } });
  expect(redis.queue).toHaveBeenCalledTimes(1);
});

it("force closes an unready worker and reports a bounded startup failure", async () => {
  vi.stubEnv("PATCHPILOT_QUEUE_MODE", "redis");
  vi.stubEnv("REDIS_URL", "redis://127.0.0.1:6380");
  vi.useFakeTimers();
  redis.ready.mockImplementationOnce(() => new Promise<never>(() => {}));
  const rejected = expect(startQueueWorker(processors)).rejects.toMatchObject({ code: "queue_readiness_timeout" });
  await vi.advanceTimersByTimeAsync(10_000);
  await rejected;
  expect(redis.close).toHaveBeenCalledExactlyOnceWith(true);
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
