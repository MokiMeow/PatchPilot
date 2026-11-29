# Environment Reference

Every environment variable PatchPilot actually reads, grouped by feature. All
values in `.env.example` are placeholders, **never commit a real `.env`**
(`.gitignore` excludes it). Secrets are marked 🔒; safe-to-share placeholders are
marked 🟢.

> Naming note: the implemented LLM provider keys are PatchPilot-prefixed and
> shared across OpenAI-compatible providers. OpenRouter and the generic
> OpenAI-compatible provider use `PATCHPILOT_LLM_API_KEY` + `PATCHPILOT_LLM_BASE_URL`;
> Ollama uses `PATCHPILOT_LLM_BASE_URL` (default `http://localhost:11434/v1`) +
> `PATCHPILOT_AGENT_MODEL`. Anthropic and Grok have dedicated keys. There are no
> `OPENROUTER_API_KEY` / `OLLAMA_BASE_URL` style keys, those names are not read.

## Core app
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `PATCHPILOT_DATA_FILE` | 🟢 | `.patchpilot/patchpilot.db.json` | Local JSON state store | Uses default path |
| `PATCHPILOT_LOG_DIR` | 🟢 | `.patchpilot/logs` | Validation/command logs | Uses default path |
| `PATCHPILOT_WORKSPACE_DIR` | 🟢 | `.patchpilot/workspaces` | Disposable remediation workspaces | Uses default path |
| `APP_PUBLIC_URL` | 🟢 | `http://localhost:3000` | OpenRouter `HTTP-Referer` header | Uses a default referer |
| `NODE_ENV` | 🟢 | `development` | Runtime mode | development |

## GitHub
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `GITHUB_TOKEN` | 🔒 |, | Repo validation, scan clone, draft PR create/close, branch delete | GitHub features error honestly (`not_configured`) |
| `PATCHPILOT_TEST_REPO` | 🟢 |, | Safe demo repo for live verification (must contain `patchpilot-test/-demo`) | Live GitHub scripts refuse to run |

## Local folders
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `PATCHPILOT_LOCAL_ROOTS` | 🟢 |, | Allowlisted roots for local folder scanning | Local projects can't be added (path rejected) |
| `PATCHPILOT_APPLY_LOCAL_PATCH_ON_APPROVAL` | 🟢 | `false` | Apply local patch to the folder on approval | Patch is created but not applied |

## Telegram
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `TELEGRAM_BOT_TOKEN` | 🔒 |, | Sending approval/consent/watch messages | Telegram send disabled (dashboard-only) |
| `TELEGRAM_CHAT_ID` / `TELEGRAM_ALLOWED_CHAT_IDS` | 🔒 |, | Allowlisted chat(s) | No recipient; sends skipped, webhook taps rejected |
| `TELEGRAM_WEBHOOK_SECRET` | 🔒 |, | Authenticates the inbound webhook (`X-Telegram-Bot-Api-Secret-Token`) | Webhook callbacks are rejected (HTTP 503) |
| `APPROVAL_SIGNING_SECRET` / `APPROVAL_HMAC_SECRET` | 🔒 |, | HMAC for legacy signed approval tokens | Token approvals can't be signed/verified |

## Codex
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `CODEX_BIN` | 🟢 | `codex` | Codex CLI binary/path | Resolves `codex` on PATH |
| `CODEX_ENABLED` | 🟢 | `true` | Toggle Codex provider | `false` → Codex reported unavailable |
| `CODEX_SANDBOX_MODE` | 🟢 | `workspace-write` | Documented sandbox mode | workspace-write enforced via flags |
| `CODEX_TIMEOUT_MS` | 🟢 | `300000` | Codex exec timeout | 10 min default; `verify:codex-live` floors at 300000 |

## Provider layer (BYO model)
| Key | Secret | Default | Feature | If missing |
|---|---|---|---|---|
| `PATCHPILOT_AGENT_PROVIDER` | 🟢 | `codex` | Selected remediation provider | Defaults to codex |
| `PATCHPILOT_AGENT_MODEL` | 🟢 | per-provider | Model id for the active LLM provider | Provider default model |
| `PATCHPILOT_LLM_BASE_URL` | 🟢 | provider default | Base URL for openrouter/openai-compatible/ollama | openai-compatible requires it; others have defaults |
| `PATCHPILOT_LLM_API_KEY` | 🔒 |, | Key for openrouter/openai-compatible (and fallback for grok/anthropic) | Those providers report `not_configured` (no network call) |
| `PATCHPILOT_LLM_TIMEOUT_MS` | 🟢 | `120000` | LLM request timeout | 120s |
| `PATCHPILOT_LLM_ALLOW_DIRECT_PATCH` | 🟢 | `false` | Reserved switch (PatchPilot still applies changes itself) | false |
| `PATCHPILOT_ANTHROPIC_API_KEY` | 🔒 | (falls back to `PATCHPILOT_LLM_API_KEY`) | Anthropic Claude provider | `not_configured` |
| `PATCHPILOT_ANTHROPIC_BASE_URL` | 🟢 | `https://api.anthropic.com` | Anthropic endpoint | default |
| `PATCHPILOT_ANTHROPIC_VERSION` | 🟢 | `2023-06-01` | Anthropic API version header | default |
| `PATCHPILOT_GROK_API_KEY` | 🔒 | (falls back to `PATCHPILOT_LLM_API_KEY`) | Grok/xAI provider | `not_configured` |
| `PATCHPILOT_GROK_BASE_URL` | 🟢 | `https://api.x.ai/v1` | Grok endpoint | default |

## Provider failover ladder
| Key | Secret | Default | Feature |
|---|---|---|---|
| `PATCHPILOT_PROVIDER_FAILOVER_MODE` | 🟢 | `ask` | `ask`/`automatic`/`disabled` |
| `PATCHPILOT_PROVIDER_CHAIN` | 🟢 | `codex,openrouter,anthropic,grok,openai-compatible,ollama,deterministic` | Ordered chain |
| `PATCHPILOT_ALLOW_CLOUD_MODEL_FAILOVER` | 🟢 | `true` | Cloud→cloud auto-failover |
| `PATCHPILOT_ALLOW_LOCAL_MODEL_FAILOVER` | 🟢 | `false` | Use local model without consent |
| `PATCHPILOT_REQUIRE_CONSENT_FOR_LOWER_TRUST_PROVIDER` | 🟢 | `true` | Consent before local/deterministic in ask mode |
| `PATCHPILOT_FAST_FAILOVER` | 🟢 | `true` | Fast-failover behaviour |
| `PATCHPILOT_PROVIDER_CHAIN_MAX_ATTEMPTS` | 🟢 | `3` | Max provider attempts |
| `PATCHPILOT_PROVIDER_READINESS_TIMEOUT_MS` | 🟢 | `3000` | Readiness probe timeout |
| `PATCHPILOT_PROVIDER_ATTEMPT_TIMEOUT_MS` | 🟢 | `30000` | Per-attempt timeout |
| `PATCHPILOT_PROVIDER_READINESS_CACHE_TTL_MS` | 🟢 | `600000` | Readiness cache TTL |

## Watch mode
| Key | Secret | Default | Feature |
|---|---|---|---|
| `PATCHPILOT_WATCH_ENABLED` | 🟢 | `false` | Continuous watch loop (off by default) |
| `PATCHPILOT_WATCH_INTERVAL_MINUTES` | 🟢 | `60` | Scan interval |
| `PATCHPILOT_WATCH_TELEGRAM_ALERTS` | 🟢 | `true` | Telegram alerts on new findings |
| `PATCHPILOT_QUIET_HOURS` | 🟢 |, | e.g. `23:00-07:00`; suppresses non-critical alerts |

## Scanners
`PATCHPILOT_SCANNER_<TOOL>_ENABLED` (toggle) and `_PATH` (binary) for `OSV`,
`GITLEAKS`, `SEMGREP`, `TRIVY`, `SYFT`. Plus `PATCHPILOT_SCANNER_TIMEOUT_MS`
(default `120000`), `PATCHPILOT_MALICIOUS_PACKAGES_DIR` (OpenSSF data dir →
enables "malicious" labels), `PATCHPILOT_LICENSE_POLICY_PATH` (allowed/review/
blocked policy). Missing tool → `tool_missing` with install hint (never fake).
SBOM (Syft) is `disabled` by default.

## Vulnerability intelligence
`OSV_API_URL` (default OSV querybatch), `NVD_API_URL`/`NVD_API_KEY`,
`GHSA_API_URL`, `EPSS_API_URL`, `CISA_KEV_URL`. All best-effort enrichment;
missing/erroring sources are recorded separately from "not found".

## Deployment / Vercel (optional)
`VERCEL_TOKEN` 🔒, `VERCEL_TEAM_ID`, `VERCEL_OIDC_TOKEN` 🔒, `AI_GATEWAY_API_KEY` 🔒,
`AI_GATEWAY_MODEL`. Local `.vercel/project.json` mapping works without a token.

## OpenAI SDK / OpenClaw / MCP / SBOM
`OPENAI_API_KEY` 🔒 + `OPENAI_MODEL` (plan-only adapter), `OPENCLAW_BIN` +
`OPENCLAW_ENABLED` (optional bridge), `PATCHPILOT_MCP_ENABLED`, `SYFT_BIN`,
`CYCLONEDX_NPM_BIN`.

## Safety posture
`PATCHPILOT_ALLOW_AUTO_MERGE=false`, `PATCHPILOT_ALLOW_PROD_DEPLOY=false`
(documented posture, PatchPilot never merges/deploys regardless),
`PATCHPILOT_RETAIN_WORKSPACES=false`, `PATCHPILOT_COMMAND_TIMEOUT_MS=120000`,
`PATCHPILOT_ALLOW_VALIDATION_SCRIPTS=false` (npm lifecycle scripts ignored during
validation unless explicitly enabled).

## Test/advanced flags
`PATCHPILOT_DISABLE_OSV_SCANNER` (force the OSV API path),
`PATCHPILOT_SMOKE_BASE_URL` (smoke target), `PATCHPILOT_QUEUE_MODE`/
`PATCHPILOT_WORKER_MODE` (`local` inline mode).

Set `PATCHPILOT_QUEUE_MODE=redis` and `REDIS_URL` to enable the durable queue.
The producer and worker use the same endpoint, authentication, TLS scheme,
and optional logical database. Accepted URLs start with `redis://` or
`rediss://` and can include an ACL username, a URL-encoded password, a port
and a numeric database path. Query and fragment options are rejected.
The worker exits with an error if Redis mode is selected and no valid URL
is configured, or if the producer or worker cannot become ready within its
ten-second check. Without an explicit mode, the worker uses inline mode.
Once started, the Redis worker retains its normal reconnect behavior.
Use `pnpm verify:queue` against a disposable queue to confirm completion
of a specific ping.

From a clean review checkout with Node.js 24 and pnpm 10.33.0, run the
following PowerShell commands after starting a disposable Redis or Valkey
instance on loopback port 6379. This example assumes the instance accepts
local connections without credentials. For ACL authentication, set its
matching `REDIS_URL` instead.

```powershell
pnpm install --frozen-lockfile --ignore-scripts
$env:PATCHPILOT_QUEUE_MODE = 'redis'
$env:REDIS_URL = 'redis://127.0.0.1:6379/7'
pnpm verify:queue
```

Expected output includes `ok: true`, the job ID, and the queue counts for
that logical database. Run this against a disposable instance because the
smoke check adds a ping job.

Scanner health and scan selection use `PATCHPILOT_SCANNER_OSV_SCANNER_PATH`
when set. Health checks look for an executable file without running it.
