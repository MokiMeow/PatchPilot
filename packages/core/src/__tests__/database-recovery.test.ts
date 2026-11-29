import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { emptyState, JsonDatabase } from "../database";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, renameSync: vi.fn(actual.renameSync) };
});

const roots: string[] = [];
function databaseFixture() {
  const root = mkdtempSync(path.join(tmpdir(), "pp-state-recovery-"));
  roots.push(root);
  vi.stubEnv("PATCHPILOT_PERSIST_POSTGRES", "false");
  const file = path.join(root, "state.json");
  return { root, file, db: new JsonDatabase(file) };
}

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("JSON state recovery", () => {
  it("initializes missing state and fills fields omitted by older snapshots", () => {
    const { db, file } = databaseFixture();
    expect(db.read()).toEqual(emptyState());
    writeFileSync(file, '{"projects":[]}');
    expect(db.read()).toEqual(emptyState());
  });

  it.each(['{"projects":', '{"projects":null}', '[]'])("keeps invalid state intact", (stored) => {
    const { db, file } = databaseFixture();
    writeFileSync(file, stored, "utf8");
    const mutator = vi.fn();
    expect(() => db.update(mutator)).toThrow(expect.objectContaining({ code: "database_invalid" }));
    expect(mutator).not.toHaveBeenCalled();
    expect(readFileSync(file, "utf8")).toBe(stored);
  });

  it("preserves the prior snapshot and removes staging files when replacement fails", () => {
    const { db, file, root } = databaseFixture();
    db.write(emptyState());
    const original = readFileSync(file, "utf8");
    vi.mocked(renameSync).mockImplementationOnce(() => { throw new Error("fixture rename failure"); });
    expect(() => db.update((state) => { state.settings = { scannerToggles: { fixture: true } }; })).toThrow("fixture rename failure");
    expect(readFileSync(file, "utf8")).toBe(original);
    expect(readdirSync(root)).toEqual(["state.json"]);
  });

  it.skipIf(process.platform !== "win32")("retries a transient Windows sharing error", () => {
    const { db } = databaseFixture();
    db.write(emptyState());
    vi.mocked(renameSync).mockImplementationOnce(() => {
      throw Object.assign(new Error("fixture sharing violation"), { code: "EPERM" });
    });
    db.update((state) => { state.settings = { scannerToggles: { fixture: true } }; });
    expect(db.read().settings?.scannerToggles).toEqual({ fixture: true });
  });

  it("keeps snapshots complete while another process reads during writes", async () => {
    const { db, file, root } = databaseFixture();
    const donePath = path.join(root, "done");
    const writeSnapshot = (marker: string) => db.write({
      ...emptyState(),
      jobEvents: [{
        id: marker, jobId: "fixture", jobType: "scan", type: "fixture", level: "info",
        message: marker.repeat(131072), createdAt: "2026-11-29T00:00:00.000Z"
      }],
    });
    writeSnapshot("A");
    const child = spawn(process.execPath, ["-e", `
      const fs = require("node:fs");
      const [file, done] = process.argv.slice(1);
      const pause = new Int32Array(new SharedArrayBuffer(4));
      process.stdout.write("ready\\n");
      const started = Date.now();
      do {
        const [event] = JSON.parse(fs.readFileSync(file, "utf8")).jobEvents;
        if (event.message !== event.id.repeat(131072)) process.exit(2);
        if (Date.now() - started > 10000) process.exit(3);
        Atomics.wait(pause, 0, 0, 4);
      } while (!fs.existsSync(done));
    `, file, donePath], { stdio: ["ignore", "pipe", "pipe"] });
    const stopped = new Promise<number | null>((resolve, reject) => {
      child.on("error", reject);
      child.on("close", resolve);
    });
    try {
      for await (const message of child.stdout) {
        expect(message.toString()).toContain("ready");
        for (let index = 0; index < 12; index += 1) writeSnapshot(index % 2 === 0 ? "B" : "A");
        writeFileSync(donePath, "");
      }
      expect(await stopped).toBe(0);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
  }, 20000);
});
