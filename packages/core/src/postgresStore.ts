import { getEnv } from "./env";
import { redact } from "./redaction";
import type { PatchPilotState } from "./types";

export interface MirroredSnapshot extends PatchPilotState {
  _patchpilotMirrorRevision?: string;
}

/**
 * Postgres durable persistence (opt-in). PatchPilot's store is synchronous and
 * file-backed. Postgres receives committed snapshots in a single JSONB
 * document, which can hydrate a local file on startup. Enabled only when
 * PATCHPILOT_PERSIST_POSTGRES=true AND DATABASE_URL is set, so the default
 * file-only path (and all tests/demos) are unaffected.
 */
export function postgresEnabled(): boolean {
  return getEnv("PATCHPILOT_PERSIST_POSTGRES") === "true" && Boolean(getEnv("DATABASE_URL"));
}

// pg is imported lazily so the dependency is never loaded on the default path.
type PgPool = {
  query: (text: string, params?: unknown[]) => Promise<{ rows: Array<{ doc: MirroredSnapshot }> }>;
  on: (event: "error", handler: (error: Error) => void) => void;
  end: () => Promise<void>;
};
let poolPromise: Promise<PgPool> | undefined;
let writeQueue = Promise.resolve();
let latestWrite: Promise<void> | undefined;
let closing: Promise<void> | undefined;

async function getPool(): Promise<PgPool> {
  if (!poolPromise) {
    const pending = (async () => {
      const { Pool } = await import("pg");
      const pool = new Pool({ connectionString: getEnv("DATABASE_URL"), max: 4, connectionTimeoutMillis: 5000 }) as unknown as PgPool;
      pool.on("error", (error) => {
        // The driver removes the failed idle client. The next query can
        // establish a new connection instead of ending the local process.
        console.error(`[patchpilot] postgres idle connection failed: ${redact(error.message)}`);
      });
      try {
        await pool.query("CREATE TABLE IF NOT EXISTS patchpilot_state (id INT PRIMARY KEY, doc JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())");
        return pool;
      } catch (error) {
        await pool.end().catch(() => undefined);
        throw error;
      }
    })();
    poolPromise = pending;
    void pending.catch(() => {
      if (poolPromise === pending) poolPromise = undefined;
    });
  }
  return poolPromise;
}

export async function saveStateToPostgres(state: MirroredSnapshot): Promise<void> {
  const snapshot = JSON.stringify(state);
  const save = writeQueue.then(async () => {
    const pool = await getPool();
    await pool.query(
      "INSERT INTO patchpilot_state (id, doc, updated_at) VALUES (1, $1, now()) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()",
      [snapshot]
    );
  });
  latestWrite = save;
  writeQueue = save.catch(() => undefined);
  await save;
}

export async function loadStateFromPostgres(): Promise<MirroredSnapshot | undefined> {
  await latestWrite;
  const pool = await getPool();
  const result = await pool.query("SELECT doc FROM patchpilot_state WHERE id = 1");
  return result.rows[0]?.doc;
}

/** Close after the caller has stopped issuing local writes. */
export function closePostgresStore(): Promise<void> {
  if (closing) return closing;
  const pending = (async () => {
    const [write] = await Promise.allSettled([latestWrite]);
    const active = poolPromise;
    poolPromise = undefined;
    const pool = await active?.catch(() => undefined);
    const [end] = await Promise.allSettled([pool?.end()]);
    if (write.status === "rejected") throw write.reason;
    if (end.status === "rejected") throw end.reason;
  })();
  closing = pending;
  const reset = () => { if (closing === pending) closing = undefined; };
  void pending.then(reset, reset);
  return pending;
}

export async function postgresStatus(): Promise<{ ok: boolean; hasState: boolean; message: string }> {
  if (!postgresEnabled()) return { ok: false, hasState: false, message: "Postgres persistence disabled (set PATCHPILOT_PERSIST_POSTGRES=true + DATABASE_URL)." };
  try {
    const state = await loadStateFromPostgres();
    return { ok: true, hasState: state !== undefined, message: "Postgres reachable; schema ready." };
  } catch (error) {
    return { ok: false, hasState: false, message: `Postgres error: ${redact(error instanceof Error ? error.message : String(error))}` };
  }
}

/** Best-effort async mirror used as a write hook. Never throws into the caller. */
export function mirrorStateToPostgres(state: MirroredSnapshot): void {
  if (!postgresEnabled()) return;
  void saveStateToPostgres(state).catch((error) => {
    // Durability is best-effort from the synchronous write path.
    console.error(`[patchpilot] postgres mirror failed: ${redact(error instanceof Error ? error.message : String(error))}`);
  });
}
