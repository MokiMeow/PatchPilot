import { beforeEach, describe, expect, it, vi } from "vitest";

const driver = vi.hoisted(() => ({ query: vi.fn(), end: vi.fn() }));
vi.mock("pg", () => ({
  Pool: class {
    query = driver.query;
    end = driver.end;
  },
}));

beforeEach(() => {
  vi.resetModules();
  driver.query.mockReset();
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
});
