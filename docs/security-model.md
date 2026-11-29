# Security Model

Secure defaults:

- No auto-merge.
- No production deploy.
- No fake safe states after scanner failure.
- No local scanning outside `PATCHPILOT_LOCAL_ROOTS`.
- No raw secret logging.
- No Telegram approval without HMAC and chat allowlist.
- No Telegram webhook callback accepted with a wrong `X-Telegram-Bot-Api-Secret-Token` and when no webhook secret is configured.
- No Codex execution when the CLI is missing, disabled, lacks sandbox flags, or exceeds timeout.
- No validation install lifecycle scripts unless `PATCHPILOT_ALLOW_VALIDATION_SCRIPTS=true`.

Controls implemented:

- Path realpath allowlist checks.
- Redaction for common token formats and high-entropy values.
- Signed approval callback tokens with expiration.
- Safe child process environment for validation commands.
- Safe npm validation install mode using `--ignore-scripts` by default.
- Validation artifacts such as `node_modules/`, build outputs, logs, and temporary workspace files are ignored, cleaned, and blocked from PR/patch commits.
- Secret-file denial before Codex workspace creation.
- Codex `--sandbox workspace-write`, ephemeral execution, and timeout enforcement.
- GitHub remote token scrubbing after clone/push.
- Workspace cleanup unless `PATCHPILOT_RETAIN_WORKSPACES=true`.
- Agent Supply-Chain Shield for `.env`, private keys, risky Codex config, MCP/package scripts, and risky GitHub Actions.
- Audit receipt hash chain.

Controls implemented/config-gated:

- Signed plugin registry with HMAC verification when `PATCHPILOT_PLUGIN_SIGNING_SECRET` is set.
- GitHub draft PR rollback by closing the PR and deleting the PatchPilot branch.
- Secret-manager file indirection through `PATCHPILOT_SECRETS_FILE`.

Controls planned:

- Docker/container worker isolation.
- Postgres row-level/multi-user controls.
- GitHub App scoped installation tokens.

## Deployment boundary

Run validation/remediation only on trusted repositories in an isolated worker.
A disposable directory and `--ignore-scripts` on installation do not sandbox
explicit repository test/build commands. The default JSON store is single-process
state, not a transactional multi-user database. Keep the service on loopback or
behind authenticated ingress; configure the dashboard token before remote access.
Do not use the hosted demo as a production approval service.

Workspace copying rejects symbolic links rather than reading targets outside the
approved source. Import collection skips symlinks and reports unknown reachability
when inspection is incomplete. A missing literal import is never a safety proof.

## Remediation patch provenance

Local and GitHub remediation receipts record the SHA-256 of the generated patch
inside the attestation statement. With the producer's HMAC key configured,
`verifyAttestedPatch(statement, signature, patchBytes)` verifies the statement
and the exact bytes of the original patch. Older statements remain verifiable
with `verifyAttestation`. Unsigned statements provide a checksum only. The
digest identifies the patch artifact and does not establish which commit was
eventually pushed or merged.

## Pull request merge approval

Before asking for push approval, PatchPilot records the validated commit, its
tree and its parent. The original workspace must still hold that commit. If
the workspace is missing, PatchPilot can rebuild the same tree on the same
parent from its saved patch. The push uses the verified commit ID as its
source so a later local branch change cannot replace it.

If GitHub opens a PR with another head, PatchPilot records the PR for review
and withholds merge approval. Older push-ready jobs need fresh validation
before they can be pushed.

When PatchPilot opens a pull request, it records the head commit GitHub returns
and shows it in the Telegram merge prompt. A merge sends that exact commit SHA
as a precondition to GitHub. If the head has changed, review the updated pull
request on GitHub. Older PatchPilot records may lack a head SHA and require
review and merge on GitHub too.

PatchPilot records the merge only after GitHub confirms it. When GitHub declines
the merge, PatchPilot keeps the job open. This precondition binds the review to
the PR head. GitHub's base-branch and merge policies still apply.
