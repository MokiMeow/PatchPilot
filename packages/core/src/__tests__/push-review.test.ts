import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { emptyState, JsonDatabase } from "../database";
import { commitAll, initBaselineRepo, pushBranch, readPushRevision, runGit } from "../gitOps";
import { PatchPilotService } from "../services";

vi.mock("../gitOps", async (importOriginal) => ({
  ...await importOriginal<typeof import("../gitOps")>(),
  pushBranch: vi.fn(),
}));

const roots: string[] = [];
function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "pp-push-review-"));
  roots.push(root);
  const workspace = path.join(root, "workspace");
  mkdirSync(workspace);
  const file = path.join(workspace, "package.json");
  writeFileSync(file, '{"name":"baseline"}\n');
  initBaselineRepo(workspace);
  writeFileSync(file, '{"name":"fixture"}\n');
  commitAll(workspace, "Validated change");
  const review = readPushRevision(workspace);
  const db = new JsonDatabase(path.join(root, "db.json"));
  const createdAt = new Date().toISOString();
  db.write({
    ...emptyState(),
    projects: [{ id: "proj", name: "fixture", sourceType: "github", githubOwner: "fixture", githubRepo: "repo", isPathAllowlisted: false, packageManager: "npm", deploymentProvider: "none", productionExposed: false, createdAt, updatedAt: createdAt }],
    remediationJobs: [{ id: "rem", findingId: "find", projectId: "proj", status: "push_pending", agent: "deterministic-npm", branchName: "fix", workspacePath: workspace, pushRevision: review, changedFiles: ["package.json"], createdAt }],
  });
  vi.stubEnv("PATCHPILOT_RETAIN_WORKSPACES", "false");
  return { db, file, review, root, workspace };
}

afterEach(() => {
  vi.resetAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("revision-bound push approval", () => {
  it("refuses a later local commit and keeps the prepared workspace for review", async () => {
    const { db, file, workspace } = fixture();
    writeFileSync(file, '{"name":"changed-after-review"}\n');
    commitAll(workspace, "Change after validation");
    await expect(new PatchPilotService(db).confirmPush("rem")).rejects.toMatchObject({ code: "push_review_stale" });
    expect(pushBranch).not.toHaveBeenCalled();
    expect(existsSync(workspace)).toBe(true);
    expect(db.read().remediationJobs[0]?.status).toBe("push_pending");
  });

  it("requires fresh validation for an older job with no recorded revision", async () => {
    const { db } = fixture();
    db.update((state) => { delete state.remediationJobs[0]!.pushRevision; });
    await expect(new PatchPilotService(db).confirmPush("rem")).rejects.toMatchObject({ code: "push_review_missing" });
    expect(pushBranch).not.toHaveBeenCalled();
  });

  it("rebuilds a missing workspace only from the original parent and reviewed tree", async () => {
    const { db, review, root, workspace } = fixture();
    runGit(["branch", "original-base", review.parent], workspace);
    const patchPath = path.join(root, "reviewed.patch");
    writeFileSync(patchPath, runGit(["diff", "--binary", review.parent, review.commit], workspace).stdout);
    db.update((state) => {
      Object.assign(state.projects[0]!, { repoUrl: workspace });
      Object.assign(state.remediationJobs[0]!, { workspacePath: undefined, baseBranch: "original-base", patchPath });
    });
    vi.stubEnv("PATCHPILOT_WORKSPACE_DIR", path.join(root, "restore"));
    vi.stubEnv("GIT_AUTHOR_NAME", "Test Fixture");
    vi.stubEnv("GIT_AUTHOR_EMAIL", "fixture@example.invalid");
    vi.stubEnv("GIT_COMMITTER_NAME", "Test Fixture");
    vi.stubEnv("GIT_COMMITTER_EMAIL", "fixture@example.invalid");
    vi.stubEnv("GITHUB_TOKEN", "fixture-only");
    let restoredHead = "";
    vi.mocked(pushBranch).mockImplementation((restoredWorkspace, _branch, commit) => {
      expect(readPushRevision(restoredWorkspace)).toMatchObject({ parent: review.parent, tree: review.tree, commit });
      restoredHead = commit;
    });
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      number: 4, html_url: "https://github.com/fixture/repo/pull/4", head: { sha: restoredHead },
    })));
    await expect(new PatchPilotService(db).confirmPush("rem")).resolves.toMatchObject({ status: "pr_open" });
    expect(pushBranch).toHaveBeenCalledOnce();
  });

  it.each([true, false])("pushes the exact approved object and grants merge eligibility only for a matching head (%s)", async (matches) => {
    const { db, review, workspace } = fixture();
    vi.stubEnv("GITHUB_TOKEN", "fixture-only");
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({
      number: 4,
      html_url: "https://github.com/fixture/repo/pull/4",
      head: { sha: matches ? review.commit : "b".repeat(40) },
    })));
    const result = new PatchPilotService(db).confirmPush("rem");
    if (matches) {
      await expect(result).resolves.toMatchObject({ status: "pr_open" });
    } else {
      await expect(result).rejects.toMatchObject({ code: "github_pr_head_changed" });
    }
    expect(pushBranch).toHaveBeenCalledExactlyOnceWith(workspace, "fix", review.commit, "fixture", "repo");
    const state = db.read();
    expect(state.remediationJobs[0]?.status).toBe("pr_open");
    expect(state.pullRequests[0]?.headSha).toBe(matches ? review.commit : undefined);
  });
});
