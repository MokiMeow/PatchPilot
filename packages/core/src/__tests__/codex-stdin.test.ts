import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough, Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCodexPrompt } from "../codex";

vi.mock("node:child_process", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:child_process")>(),
  spawn: vi.fn(),
  spawnSync: vi.fn(),
}));

describe("Codex input delivery", () => {
  afterEach(() => {
    vi.resetAllMocks();
    vi.unstubAllEnvs();
  });

  it.each([
    { code: "EPIPE", exitStatus: 7, resultStatus: 7, reportsWriteError: false, closesFirst: false },
    { code: "EPIPE", exitStatus: 0, resultStatus: 1, reportsWriteError: true, closesFirst: true },
    { code: "EIO", exitStatus: 7, resultStatus: 7, reportsWriteError: true, closesFirst: false },
  ])("handles stdin $code and child exit $exitStatus", async ({ code, exitStatus, resultStatus, reportsWriteError, closesFirst }) => {
    vi.stubEnv("CODEX_BIN", process.execPath);
    vi.stubEnv("CODEX_ENABLED", "true");
    vi.mocked(spawnSync).mockReturnValue({ status: 0, stdout: "--sandbox", stderr: "" } as ReturnType<typeof spawnSync>);

    const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough() });
    const close = () => {
      child.stderr.end("child diagnostic");
      child.emit("close", exitStatus);
    };
    const stdin = new Writable({
      write(_chunk, _encoding, done) {
        const fail = () => done(Object.assign(new Error(`fixture ${code}`), { code }));
        if (closesFirst) {
          close();
          setImmediate(fail);
        } else {
          fail();
          setImmediate(close);
        }
      },
    });
    vi.mocked(spawn).mockReturnValue(Object.assign(child, { stdin }) as unknown as ChildProcess);

    const result = await runCodexPrompt(process.cwd(), "fixture prompt");
    expect(result).toMatchObject({ ok: false, status: resultStatus, timedOut: false });
    expect(result.stderr).toContain("child diagnostic");
    expect(result.stderr.includes(`fixture ${code}`)).toBe(reportsWriteError);
  });
});
