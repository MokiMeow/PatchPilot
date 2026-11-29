import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const driver = vi.hoisted(() => ({ query: vi.fn(), on: vi.fn(), end: vi.fn() }));
vi.mock("pg", () => ({
  Pool: class {
    query = driver.query;
    on = driver.on;
    end = driver.end;
  },
}));
vi.mock("../env", () => ({
  getEnv: (name: string) => new Map([["PATCHPILOT_PERSIST_POSTGRES", "true"], ["DATABASE_URL", "fixture"]]).get(name),
}));

const roots: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

beforeEach(() => {
  vi.resetModules();
  driver.query.mockReset();
  driver.on.mockReset();
  driver.end.mockReset().mockResolvedValue(undefined);
});

describe("Postgres mirror ordering", () => {
  it("waits for queued snapshots during hydration reads", async () => {
    const { emptyState } = await import("../database");
    const { loadStateFromPostgres, saveStateToPostgres } = await import("../postgresStore");
    const snapshots: string[] = [];
    let release!: () => void;
    let entered!: () => void;
    const firstStarted = new Promise<void>((resolve) => { entered = resolve; });
    const proceed = new Promise<void>((resolve) => { release = resolve; });
    let stored: unknown;
    driver.query.mockImplementation(async (sql: string, values?: [string]) => {
      if (sql.startsWith("INSERT") && values) {
        const document = JSON.parse(values[0]);
        const marker = Object.keys(document.settings.scannerToggles)[0]!;
        snapshots.push(marker);
        if (marker === "first") { entered(); await proceed; }
        stored = document;
      }
      return { rows: sql.startsWith("SELECT") ? [{ doc: stored }] : [] };
    });
    const snapshot = (marker: string) => ({ ...emptyState(), settings: { scannerToggles: { [marker]: true } } });
    const first = saveStateToPostgres(snapshot("first"));
    await firstStarted;
    const second = saveStateToPostgres(snapshot("second"));
    const loaded = loadStateFromPostgres();
    expect(snapshots).toEqual(["first"]);
    release();
    await Promise.all([first, second]);
    expect((await loaded)?.settings?.scannerToggles).toEqual({ second: true });
    expect(snapshots).toEqual(["first", "second"]);
  });

  it("does not reuse a failed initialization and blocks reads of stale state", async () => {
    const { emptyState } = await import("../database");
    const { loadStateFromPostgres, saveStateToPostgres } = await import("../postgresStore");
    driver.query.mockRejectedValueOnce(new Error("fixture unavailable")).mockResolvedValue({ rows: [] });
    await expect(saveStateToPostgres(emptyState())).rejects.toThrow("fixture unavailable");
    await expect(loadStateFromPostgres()).rejects.toThrow("fixture unavailable");
    expect(driver.end).toHaveBeenCalledOnce();
    await expect(saveStateToPostgres(emptyState())).resolves.toBeUndefined();
    expect(driver.query.mock.calls.filter(([sql]) => sql.startsWith("CREATE TABLE"))).toHaveLength(2);
  });

  it("keeps an unmirrored local commit across restart and accepts its acknowledged revision", async () => {
    const root = mkdtempSync(join(tmpdir(), "pp-mirror-restart-"));
    roots.push(root);
    const file = join(root, "state.json");
    const { emptyState, hydrateFromPostgres, JsonDatabase } = await import("../database");
    let remote: unknown = emptyState();
    let intended: unknown;
    driver.query.mockImplementation(async (sql: string, values?: [string]) => {
      if (sql.startsWith("INSERT") && values) {
        intended = JSON.parse(values[0]);
        throw new Error("fixture commit failed");
      }
      return { rows: sql.startsWith("SELECT") && remote ? [{ doc: remote }] : [] };
    });
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const db = new JsonDatabase(file);
    db.update((state) => { state.settings = { scannerToggles: { local: true } }; });
    await expect(hydrateFromPostgres(db)).rejects.toThrow("fixture commit failed");
    const committed = readFileSync(file, "utf8");

    vi.resetModules();
    const restarted = await import("../database");
    const restartedDb = new restarted.JsonDatabase(file);
    for (const stale of [remote, undefined]) {
      remote = stale;
      await expect(restarted.hydrateFromPostgres(restartedDb)).rejects.toMatchObject({ code: "database_mirror_diverged" });
      expect(readFileSync(file, "utf8")).toBe(committed);
    }
    expect(restartedDb.read().settings?.scannerToggles).toEqual({ local: true });

    remote = intended;
    await expect(restarted.hydrateFromPostgres(restartedDb)).resolves.toBe(true);
    expect(restartedDb.read()).toEqual(db.read());
    expect(readFileSync(file, "utf8")).not.toContain("_patchpilotMirrorRevision");
    expect(driver.query.mock.calls.filter(([sql]) => sql.startsWith("INSERT"))).toHaveLength(1);
  });

  it("handles idle pool errors and drains a queued write before closing", async () => {
    const { emptyState } = await import("../database");
    const { closePostgresStore, saveStateToPostgres } = await import("../postgresStore");
    let release!: () => void;
    let entered!: () => void;
    const started = new Promise<void>((resolve) => { entered = resolve; });
    const writeAllowed = new Promise<void>((resolve) => { release = resolve; });
    driver.query.mockImplementation(async (sql: string) => {
      if (sql.startsWith("INSERT")) { entered(); await writeAllowed; }
      return { rows: [] };
    });
    const reported = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const saving = saveStateToPostgres(emptyState());
    await started;
    const handler = driver.on.mock.calls.find(([event]) => event === "error")?.[1];
    expect(typeof handler).toBe("function");
    handler(new Error("fixture idle disconnect"));
    expect(reported).toHaveBeenCalledWith(expect.stringContaining("fixture idle disconnect"));

    const closing = closePostgresStore();
    expect(closePostgresStore()).toBe(closing);
    expect(driver.end).not.toHaveBeenCalled();
    release();
    await Promise.all([saving, closing]);
    expect(driver.end).toHaveBeenCalledOnce();
  });
});
