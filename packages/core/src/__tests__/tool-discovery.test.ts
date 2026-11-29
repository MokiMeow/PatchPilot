import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { commandExists, integrationHealth } from "../env";
import { osvScannerAvailable } from "../osv";

const windows = process.platform === "win32";
const executable = windows ? "local-tool.cmd" : "local-tool";
let root: string;

beforeEach(() => {
  root = mkdtempSync(path.join(os.tmpdir(), "patchpilot tool discovery "));
  vi.stubEnv("PATH", root);
  if (windows) vi.stubEnv("PATHEXT", ".EXE;.CMD");
});

afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

it("finds executable files through PATH and by explicit path", () => {
  const file = path.join(root, executable);
  writeFileSync(file, "", { mode: 0o755 });
  expect(commandExists("local-tool")).toBe(true);
  expect(commandExists(file)).toBe(true);
  expect(commandExists(path.join(root, "missing-tool"))).toBe(false);
});

it("rejects directories even when their name matches an executable", () => {
  const directory = path.join(root, executable);
  mkdirSync(directory);
  expect(commandExists("local-tool")).toBe(false);
  expect(commandExists(directory)).toBe(false);
});

it.skipIf(windows)("rejects regular files without execute permission", () => {
  const file = path.join(root, executable);
  writeFileSync(file, "");
  chmodSync(file, 0o644);
  expect(commandExists("local-tool")).toBe(false);
  expect(commandExists(file)).toBe(false);
});

it("reports the configured scanner path and its disabled state consistently", () => {
  const file = path.join(root, executable);
  writeFileSync(file, "", { mode: 0o755 });
  vi.stubEnv("PATCHPILOT_SCANNER_OSV_SCANNER_PATH", file);
  vi.stubEnv("PATCHPILOT_DISABLE_OSV_SCANNER", "false");
  const readHealth = () => integrationHealth().find(({ name }) => name === "OSV-Scanner CLI");

  expect(osvScannerAvailable()).toBe(true);
  expect(readHealth()?.status).toBe("available");
  vi.stubEnv("PATCHPILOT_DISABLE_OSV_SCANNER", "true");
  expect(osvScannerAvailable()).toBe(false);
  expect(readHealth()).toMatchObject({ status: "not_configured", message: expect.stringContaining("disabled") });
});
