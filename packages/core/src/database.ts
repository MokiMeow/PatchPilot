import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { nanoid } from "nanoid";
import { dataFilePath } from "./env";
import { PatchPilotError } from "./errors";
import { loadStateFromPostgres, mirrorStateToPostgres, postgresEnabled, type MirroredSnapshot } from "./postgresStore";
import type { PatchPilotState } from "./types";

export const emptyState = (): PatchPilotState => ({
  projects: [],
  scanJobs: [],
  vulnerabilities: [],
  findings: [],
  riskSignals: [],
  remediationJobs: [],
  jobEvents: [],
  validationRuns: [],
  pullRequests: [],
  approvals: [],
  auditReceipts: [],
  agentFindings: [],
  settings: {},
  watchRuns: [],
  watchAlerts: [],
  providerConsents: [],
  scannerFindings: []
});

const renameDelay = new Int32Array(new SharedArrayBuffer(4));

function replaceSnapshot(source: string, destination: string): void {
  for (let delay = 4; ; delay *= 2) {
    try {
      renameSync(source, destination);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (process.platform !== "win32" || delay > 32 ||
          (code !== "EPERM" && code !== "EACCES" && code !== "EBUSY")) throw error;
      // A reader can briefly deny replacement on Windows. Keep this bounded
      // because this adapter exposes synchronous writes.
      Atomics.wait(renameDelay, 0, 0, delay);
    }
  }
}

function normalizeState(state: unknown): PatchPilotState {
  const defaults = emptyState();
  if (typeof state !== "object" || state === null || Array.isArray(state)) {
    throw new PatchPilotError("database_invalid", "The PatchPilot state must be a JSON object.", {}, 500);
  }
  const fields = state as Record<string, unknown>;
  for (const [name, expected] of Object.entries(defaults)) {
    const value = fields[name];
    if (value === undefined) continue;
    const compatible = Array.isArray(expected)
      ? Array.isArray(value)
      : typeof value === "object" && value !== null && !Array.isArray(value);
    if (!compatible) {
      throw new PatchPilotError("database_invalid", `The PatchPilot state field ${name} has an invalid type.`, {}, 500);
    }
  }
  return { ...defaults, ...state } as PatchPilotState;
}

export class JsonDatabase {
  constructor(private filePath = dataFilePath()) {}

  read(): PatchPilotState {
    const { _patchpilotMirrorRevision: _revision, ...state } = this.readSnapshot();
    return state;
  }

  private readSnapshot(): MirroredSnapshot {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return emptyState();
      throw new PatchPilotError("database_unreadable", "Could not read the PatchPilot state file.", {}, 500);
    }
    let state: unknown;
    try {
      state = JSON.parse(raw);
    } catch {
      throw new PatchPilotError("database_invalid", "The PatchPilot state file contains invalid JSON.", {}, 500);
    }
    const snapshot: MirroredSnapshot = normalizeState(state);
    if (snapshot._patchpilotMirrorRevision !== undefined &&
        (typeof snapshot._patchpilotMirrorRevision !== "string" || !snapshot._patchpilotMirrorRevision)) {
      throw new PatchPilotError("database_invalid", "The PatchPilot mirror revision has an invalid format.", {}, 500);
    }
    return snapshot;
  }

  write(state: PatchPilotState): PatchPilotState {
    const enabled = postgresEnabled();
    const { _patchpilotMirrorRevision: _revision, ...stored } = normalizeState(state) as MirroredSnapshot;
    const snapshot = enabled || this.readSnapshot()._patchpilotMirrorRevision
      ? { ...stored, _patchpilotMirrorRevision: nanoid() }
      : stored;
    // Commit the revision in the same replacement as the state. The remote
    // copy must carry that exact revision before it can replace local data.
    this.persistSnapshot(snapshot);
    if (enabled) mirrorStateToPostgres(snapshot);
    return stored;
  }

  restoreFromMirror(input: MirroredSnapshot | undefined): boolean {
    const localRevision = this.readSnapshot()._patchpilotMirrorRevision;
    if (localRevision && input?._patchpilotMirrorRevision !== localRevision) {
      throw new PatchPilotError(
        "database_mirror_diverged",
        "Postgres does not contain the saved local revision. Local state was kept. Reconcile the snapshots before starting a writer.",
        {},
        409
      );
    }
    if (!input) return false;
    const { _patchpilotMirrorRevision: _revision, ...state } = normalizeState(input) as MirroredSnapshot;
    this.persistSnapshot(state);
    return true;
  }

  private persistSnapshot(state: MirroredSnapshot): void {
    const serialized = JSON.stringify(state, null, 2);
    mkdirSync(path.dirname(this.filePath), { recursive: true });
    const temporaryPath = `${this.filePath}.${nanoid(10)}.tmp`;
    let created = false;
    try {
      const fd = openSync(temporaryPath, "wx", 0o600);
      created = true;
      try {
        writeFileSync(fd, serialized, "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      replaceSnapshot(temporaryPath, this.filePath);
    } catch (error) {
      if (created) {
        try { rmSync(temporaryPath, { force: true }); } catch { /* Preserve the original write error. */ }
      }
      throw error;
    }
  }

  update(mutator: (state: PatchPilotState) => void): PatchPilotState {
    const state = this.read();
    mutator(state);
    return this.write(state);
  }
}

/**
 * Hydrates the local file store from Postgres (durable system of record) when
 * Postgres persistence is enabled and has a stored document. Returns true when
 * the local file was (re)written from Postgres.
 */
export async function hydrateFromPostgres(db = new JsonDatabase()): Promise<boolean> {
  if (!postgresEnabled()) return false;
  return db.restoreFromMirror(await loadStateFromPostgres());
}

export function id(prefix: string): string {
  return `${prefix}_${nanoid(10)}`;
}

export function now(): string {
  return new Date().toISOString();
}
