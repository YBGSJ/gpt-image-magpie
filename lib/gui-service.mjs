/**
 * Magpie GPTFree GUI backend.
 *
 * Page CSP forbids fetch(); the entry page navigates its own sandboxed
 * frame to this plugin-owned loopback service.  The service serves its
 * own UI and only accepts API calls bearing a one-page random capability.
 *
 * Magpie web tunnels this service under its per-page URL token. Desktop
 * Magpie uses 127.0.0.1; neither path uses plugins.json for secrets.
 */
import { createServer } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { basename, join, dirname } from "node:path";
import {
  parseAccounts, safeAccountName, validateProxyUrl, MAX_BYTES,
} from "./credentials.mjs";
import { runBatch } from "./importer.mjs";
import { refreshPoolAccount, probeAccountImageQuota, invalidateRotationCache as resetRotationCache, renewAccount } from "./codex-pool.mjs";
import { workerPythonStatus } from "./dsh-http-auth.mjs";
import { planRenewals, renewDueAccounts, tokenExpiryMs } from "./token-renewal.mjs";
import { createBackup, inspectBackup, restoreBackup } from "./pool-backup.mjs";
import { listBackups, rotateBackup } from "./pool-autobackup.mjs";
import { createAlertDispatcher, evaluateAlerts, sendWebhook, validateWebhookUrl } from "./pool-alerts.mjs";
import {
  createInMemoryStatsStore,
  defaultStatsFile,
  readPoolStats,
  removeAccountStats,
  isAccountQuarantined,
  sanitizeStatsMessage,
  summarizePoolStats,
  usageTrend,
} from "./pool-stats.mjs";
import { listPool, poolDir, removePool, upsertPool, upsertPoolBatch } from "./pool-vault.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { createWebOAuthFlow, openExternalUrl } from "./web-oauth.mjs";
import {
  ROTATION_STRATEGIES,
  defaultSettingsFile,
  mergeSettings,
  normalizeSettings,
  readSettings,
  togglePrioritySlot,
  writeSettings,
} from "./pool-settings.mjs";
import { startQuotaSweep, recordEvent } from "./quota-sweep.mjs";

const STRATEGY_LABELS = {
  preferred: {
    name: "首选优先",
    detail: "保持不变：Magpie 里设为首选的账号永远第一个被尝试，其余按轮转跟随。",
  },
  roundRobin: {
    name: "均匀轮转",
    detail: "每次请求从不同账号开始，把并发和额度消耗摊到整个号池。",
  },
  quotaFirst: {
    name: "额度优先",
    detail: "剩余生图额度多的账号优先使用，额度耗尽的自动排到最后。",
  },
};

const LOG_LINE_LIMIT = 500;
function clampLogLimit(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 100;
  return Math.min(Math.trunc(n), LOG_LINE_LIMIT);
}

export const GUI_PORT = 37986;
/**
 * The page capability used to live for one hour, in memory only, so every
 * Magpie plugin-host restart (Magpie reloads community plugins roughly hourly)
 * and every long-lived page turned into "GUI session expired". It now lives for
 * a day and is persisted 0600 next to the encrypted vault, so an open page keeps
 * working across a host restart. The token is only a CSRF capability: requests
 * must still come from Magpie's sandboxed frame (Origin: null) to this exact
 * loopback port, and losing the file merely costs one page reload.
 */
const SESSION_LIFETIME = 24 * 60 * 60 * 1000;
const SESSION_FILE = "gui-sessions.json";
const MAX_SESSIONS = 200;
/** How often the renewal pass runs. Tokens last ~10 days; hourly is plenty. */
const RENEW_INTERVAL_MS = 60 * 60 * 1000;
/** Automatic vault backup cadence. */
const AUTO_BACKUP_INTERVAL_MS = 24 * 60 * 60 * 1000;
const DRAFT_LIFETIME = 15 * 60 * 1000;
const MAX_POST_BYTES = MAX_BYTES + 8192;
const root = join(dirname(fileURLToPath(import.meta.url)), "../gui");

const now = () => Date.now();
function json(response, status, obj) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(obj));
}
function deny(response, status = 403, reason = "Access denied") {
  json(response, status, { error: reason });
}
/**
 * @param allowCors grant `Access-Control-Allow-Origin: null` for this response.
 *   Only the JSON API needs it: the page and its assets are loaded by the
 *   sandboxed frame without CORS, and must not be CORS-readable.
 */
function setHeaders(response, origin, { allowCors = true } = {}) {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  // The page is loaded from Magpie's sandboxed frame, whose opaque origin never
  // matches this loopback origin, so a `same-origin` CORP would block it.
  response.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  if (allowCors && origin === "null") {
    response.setHeader("Access-Control-Allow-Origin", "null");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, X-GPTFree-Session");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Private-Network", "true");
    response.setHeader("Vary", "Origin");
  }
}
async function bodyJSON(request) {
  if (Number(request.headers["content-length"] || 0) > MAX_POST_BYTES)
    throw Object.assign(new Error("TXT 文件超过 1 MiB"), { status: 413 });
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_POST_BYTES)
      throw Object.assign(new Error("TXT 文件超过 1 MiB"), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw Object.assign(new Error("请求 JSON 无效"), { status: 400 });
  }
}
function publicAccount(a, id, idx) {
  return {
    id, line: a.line ?? idx + 1,
    email: safeAccountName(a.email),
    format: a.kind || "standard",
    has2FA: !!a.totp,
    tokenState: a.kind === "access_token" ? a.tokenState : null,
  };
}
function previewOf(parsed) {
  return {
    count: parsed.accounts.length,
    duplicates: parsed.duplicates,
    errors: parsed.errors.slice(0, 100),
    rows: parsed.accounts.map((a, i) => publicAccount(a, "row-" + i, i)),
  };
}

export function createGuiService({
  parse = parseAccounts, batch = runBatch,
  poolRead = listPool, poolWrite = upsertPool, poolRemove = removePool,
  refreshAccount = refreshPoolAccount,
  onPoolChange = null,
  statsFile, statsStore, runWorker,
  clock = now, port = GUI_PORT, bind = "127.0.0.1",
  sessionFile = undefined,
  settingsFile = undefined,
  eventsFile = undefined,
  startSweep = startQuotaSweep,
  /** Background token renewal; `false` disables it (tests, embedders). */
  startRenew = true,
  renewAccountFn = renewAccount,
  probeQuota = probeAccountImageQuota,
  recordPoolEvent = recordEvent,
  invalidateRotationCache = resetRotationCache,
  oauthStart = createWebOAuthFlow,
  openUrl = openExternalUrl,
  readWorkerStatus = workerPythonStatus,
} = {}) {
  const sessions = new Map();
  // Persisting the capability keeps this page usable after Magpie restarts the
  // plugin host. Tests and embedders that inject their own stores stay
  // in-memory, so no file is written for them.
  const resolvedSessionFile = sessionFile === false ? null :
    sessionFile !== undefined ? sessionFile :
    (poolRead === listPool ? join(poolDir(), SESSION_FILE) : null);
  let sessionsLoaded = false;
  let savingSessions = Promise.resolve();
  let poolChange = onPoolChange;
  const accountIds = new Map();
  const idKey = randomBytes(32);
  let activeJob = null;
  let recentJob = null;
  /** Throttle for progressive provider sync during a running import. */
  const PROGRESSIVE_SYNC_MS = 1000;
  let lastProgressiveSync = 0;
  let pendingDraft = null;
  const resolvedStatsTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (poolRead === listPool
      ? { statsFile: defaultStatsFile() }
      : { statsStore: createInMemoryStatsStore() });
  /**
   * Build the account snapshot.
   *
   * `search` is matched against the real address server-side and the result is
   * still masked, so the page can offer "search by email" without ever being
   * given the addresses. Matching in the browser would be impossible: the only
   * email the page holds is `us***@example.com`.
   */
  async function buildAccountsSnapshot({ search = "" } = {}) {
    const rows = await poolRead();
    const stats = await readPoolStats(resolvedStatsTarget);
    const settings = await readSettingsForGui();
    const prioritySet = new Set(settings.rotation.prioritySlots || []);
    const rowByTag = new Map();
    accountIds.clear();
    for (const a of rows) {
      if (typeof a?.email === "string") {
        accountIds.set(who(a.email), a.email);
        rowByTag.set(accountSlotTag(a.email), a);
      }
    }
    const { accounts: rawAccounts, quotaStats } = summarizePoolStats(rows, stats, {
      nowMs: clock(),
      resolveId: who,
    });
    const mapped = rawAccounts.map((a) => {
      const raw = rowByTag.get(a.slotTag);
      const authType = raw?.authType || (raw?.refreshToken && !raw?.password ? "oauth" : "http");
      /**
       * A browser-OAuth record with no password and no refresh token can no
       * longer be renewed at all: it was stored before the vault stopped
       * dropping `refreshToken`, and the rotated token is gone. Such a record
       * cannot be repaired in place — the user has to authorize once more — so
       * flag it rather than letting the account fail silently later.
       */
      const needsReauth = Boolean(raw) && !raw.password && !raw.refreshToken;
      // `a.email` is the MASKED address here, so look the entry up by slot tag —
      // the same key the stats store uses.
      const quarantined = isAccountQuarantined(a.slotTag, stats, { nowMs: clock() });
      return {
        ...a,
        priority: prioritySet.has(a.slotTag),
        authType,
        needsReauth,
        // Surfaced so the row can explain itself instead of silently sinking
        // to the bottom of the rotation.
        quarantined,
        quarantineReason: quarantined
          ? (stats?.accounts?.[a.slotTag]?.quarantineReason || "连续失败，已暂时停用")
          : null,
      };
    });
    // Priority accounts automatically sort to the top of the pool list,
    // preserving relative order within priority and non-priority groups.
    const accounts = [
      ...mapped.filter((a) => a.priority),
      ...mapped.filter((a) => !a.priority),
    ];
    let valid = 0;
    let needsRenew = 0;
    let priorityCount = 0;
    for (const a of accounts) {
      if (a.tokenState === "unexpired_unverified") valid++;
      else needsRenew++;
      if (a.priority) priorityCount++;
    }
    const needle = String(search || "").trim().toLowerCase();
    const filtered = needle
      ? accounts.filter((a) => {
          const tag = a.slotTag || "";
          const raw = rowByTag.get(tag);
          const full = typeof raw?.email === "string" ? raw.email.toLowerCase() : "";
          return full.includes(needle)
            || tag.toLowerCase().includes(needle)
            || String(a.slotLabel || "").toLowerCase().includes(needle);
        })
      : accounts;

    return {
      total: accounts.length,
      matched: filtered.length,
      priorityCount,
      sweepRunning: Boolean(sweepController?.isRunning?.()),
      summary: { total: accounts.length, valid, needsRenew },
      quotaStats,
      accounts: filtered,
      // Computed from the same stats read above, so the trend costs no extra
      // disk access and cannot disagree with the numbers beside it.
      trend: usageTrend(stats, {
        days: 7,
        now: new Date(clock()),
        quotaTotal: quotaStats?.totalQuota ?? null,
      }),
    };
  }
  /**
   * Reload the page capabilities written by a previous host process. Only the
   * opaque token and its expiry are stored: no draft, job, account or secret.
   * A missing/corrupt file is not an error; the page just opens a new session.
   */
  async function loadSessions() {
    if (sessionsLoaded || !resolvedSessionFile) {
      sessionsLoaded = true;
      return;
    }
    sessionsLoaded = true;
    let parsed;
    try { parsed = JSON.parse(await readFile(resolvedSessionFile, "utf8")); }
    catch { return; }
    const entries = Array.isArray(parsed?.sessions) ? parsed.sessions : [];
    const t = clock();
    for (const entry of entries) {
      const id = typeof entry?.id === "string" && /^[0-9a-f]{64}$/.test(entry.id) ? entry.id : "";
      const expires = Number(entry?.expires);
      if (!id || !Number.isFinite(expires) || expires <= t || sessions.has(id)) continue;
      sessions.set(id, { expires, draft: null, job: null });
    }
  }
  function persistSessions() {
    if (!resolvedSessionFile) return Promise.resolve();
    // Serialize writes: several requests may open or refresh a session at once.
    const snapshot = JSON.stringify({
      version: 1,
      sessions: [...sessions.entries()]
        .map(([id, s]) => ({ id, expires: s.expires }))
        .sort((a, b) => b.expires - a.expires)
        .slice(0, MAX_SESSIONS),
    }, null, 2);
    const write = async () => {
      const tmp = `${resolvedSessionFile}.${randomBytes(6).toString("hex")}.tmp`;
      try {
        await mkdir(join(resolvedSessionFile, ".."), { recursive: true, mode: 0o700 });
        await writeFile(tmp, snapshot, { mode: 0o600, flag: "wx" });
        await rename(tmp, resolvedSessionFile);
      } catch {
        // An unwritable home only loses cross-restart continuity, never access.
      } finally {
        await rm(tmp, { force: true }).catch(() => {});
      }
    };
    savingSessions = savingSessions.then(write, write);
    return savingSessions;
  }
  function prune() {
    const t = clock();
    if (pendingDraft && pendingDraft.expires <= t) pendingDraft = null;
    let dropped = false;
    for (const [id, s] of sessions) {
      if (s.expires < t) {
        s.job?.controller?.abort();
        sessions.delete(id);
        dropped = true;
      } else if (s.draft && s.draft.expires < t) {
        s.draft = null;
      }
    }
    if (dropped) void persistSessions();
  }
  function stagePendingDraft(source, { filename = "accounts.txt", parsed = null } = {}) {
    let summary = parsed;
    if (!summary) {
      try { summary = parse(source); } catch { summary = { accounts: [], errors: [] }; }
    }
    pendingDraft = {
      source,
      filename: String(filename || "accounts.txt").slice(0, 120),
      validCount: summary?.accounts?.length || 0,
      errorCount: summary?.errors?.length || 0,
      expires: clock() + DRAFT_LIFETIME,
    };
    return pendingDraft;
  }
  function who(email) {
    return createHmac("sha256", idKey).update(email).digest("hex").slice(0, 32);
  }

  // --- settings / sweep / logs -------------------------------------------
  const resolvedSettingsFile = settingsFile === false ? null :
    settingsFile !== undefined ? settingsFile :
    (poolRead === listPool ? defaultSettingsFile() : false);
  const resolvedEventsFile = eventsFile === false ? null :
    eventsFile !== undefined ? eventsFile :
    (poolRead === listPool ? join(poolDir(), "pool-events.jsonl") : false);
  /**
   * Batch vault writer for imports.
   *
   * `runBatch` writes every admitted account to the vault. Doing that one record
   * at a time re-encrypts the whole file each time (O(N) crypto per account,
   * O(N²) per import), so a 1000-account vault took over a second of pure
   * crypto. The batch entry point does one decrypt/encrypt/write for the whole
   * import. It is only used when this service really owns the vault: an injected
   * `poolRead`/`poolWrite` keeps its own single-record semantics.
   */
  const batchWriter = poolWrite === upsertPool && poolRead === listPool ? upsertPoolBatch : null;

  async function readSettingsForGui() {
    return normalizeSettings(await readSettings({ file: resolvedSettingsFile }));
  }
  async function writeSettingsForGui(next) {
    return writeSettings(next, { file: resolvedSettingsFile });
  }

  let sweepController = null;
  let renewRun = null;
  let lastRenewSummary = null;
  let activeOAuth = null;
  function cancelActiveOAuth() {
    if (!activeOAuth) return;
    try { activeOAuth.cancel(); } catch {}
    activeOAuth = null;
  }
  function sweepStatus() {
    return {
      running: Boolean(sweepController?.isRunning?.()),
      scheduled: Boolean(sweepController),
    };
  }

  /** Tail of the JSONL event log, newest last. Never throws. */
  /**
   * Tail of the JSONL event log, newest last. Never throws.
   *
   * The log is capped at 2 MiB, but reading and parsing all of it to show the
   * last 100 lines is wasteful on every refresh: this used to read the whole
   * file, split every line and JSON.parse all of them. Read only the tail
   * bytes that can possibly contain `limit` lines, then parse just those.
   */
  async function readEventLog(limit) {
    if (!resolvedEventsFile) return [];
    // A generous per-line allowance keeps a pathological long line intact while
    // still bounding the read to a fraction of the file.
    const TAIL_BYTES = Math.min(2 * 1024 * 1024, Math.max(64 * 1024, limit * 2048));
    let raw;
    try {
      const handle = await open(resolvedEventsFile, "r");
      try {
        const { size } = await handle.stat();
        const start = Math.max(0, size - TAIL_BYTES);
        const buffer = Buffer.alloc(size - start);
        await handle.read(buffer, 0, buffer.length, start);
        raw = buffer.toString("utf8");
        // A partial first line is not valid JSON; drop it unless we read it all.
        if (start > 0) {
          const firstBreak = raw.indexOf("\n");
          raw = firstBreak >= 0 ? raw.slice(firstBreak + 1) : "";
        }
      } finally {
        await handle.close();
      }
    } catch {
      return [];
    }
    return raw.split("\n")
      .filter((line) => line.trim())
      .slice(-limit)
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean);
  }

  /**
   * Token-expiry summary for the GUI: how many accounts are due, expiring, or
   * already unrenewable. Cheap — it only reads the vault and decodes `exp`.
   */
  async function renewalHealth() {
    let rows;
    try { rows = await poolRead(); } catch { return null; }
    const plan = planRenewals(rows, { nowMs: clock() });
    const soonest = plan.healthy.concat(plan.due)
      .reduce((min, a) => (a.expiresAt && (!min || a.expiresAt < min) ? a.expiresAt : min), null);
    return {
      total: rows.length,
      healthy: plan.healthy.length,
      dueSoon: plan.due.length,
      broken: plan.broken.length,
      brokenAccounts: plan.broken.slice(0, 20).map((b) => ({
        email: safeAccountName(b.email), reason: b.reason,
      })),
      soonestExpiry: soonest ? new Date(soonest).toISOString() : null,
      lastRun: lastRenewSummary
        ? { renewed: lastRenewSummary.renewed, failed: lastRenewSummary.failed, at: new Date(clock()).toISOString() }
        : null,
    };
  }

  const alerts = createAlertDispatcher({
    send: sendWebhook,
    record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
  });

  /**
   * Recompute the active alerts and push them to the webhook.
   *
   * Runs on the same tick as the renewal pass: both need a fresh pool snapshot
   * and neither is worth its own timer.
   */
  async function refreshAlerts() {
    let snap;
    try { snap = await buildAccountsSnapshot(); } catch { return null; }
    const settings = await readSettingsForGui().catch(() => null);
    const active = evaluateAlerts({
      total: snap.total,
      quotaStats: snap.quotaStats,
      accounts: snap.accounts,
      renewal: await renewalHealth().catch(() => null),
      providerConnected: snap.providerConnected ?? null,
    });
    const cfg = settings?.alerts || {};
    const url = cfg.webhookUrl || "";
    await alerts.dispatch(active, { webhookUrl: url, webhookFormat: cfg.webhookFormat || "json" })
      .catch(() => {});
    return active;
  }

  function startSweeper() {
    if (!startSweep) return;
    sweepController = startQuotaSweep({
      readSettings: readSettingsForGui,
      poolRead,
      probe: probeQuota,
      record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
      statsTarget: resolvedStatsTarget,
      isBusy: () => activeJob?.state === "running",
    });
    startRenewer();
  }
  function stopSweeper() {
    sweepController?.stop?.();
    sweepController = null;
    stopRenewer();
  }

  /**
   * Renew tokens before they expire.
   *
   * Tokens last ~10 days and used to be renewed only when a request happened to
   * arrive within two minutes of expiry. An idle pool therefore drifted to
   * expiry and the next request paid a synchronous 6-11 s re-login — or failed
   * outright if the password had changed. Checking hourly, renewing a day
   * ahead, means the pool is always ready.
   *
   * Runs sequentially inside `renewDueAccounts` (parallel logins trip upstream
   * risk control) and never blocks a request: it only touches the vault.
   */
  let renewTimer = null;
  let renewInFlight = null;
  const lastRenewAttempt = new Map();

  function startRenewer() {
    if (!startRenew || renewTimer) return;
    const run = async () => {
      if (renewInFlight) return renewInFlight;
      renewInFlight = (async () => {
        try {
          const summary = await renewDueAccounts({
            read: poolRead,
            renew: renewAccountFn,
            record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
            lastAttempt: lastRenewAttempt,
          });
          lastRenewSummary = summary;
          await refreshAlerts().catch(() => {});
        } catch {
          // A failed renewal pass must never take the service down.
        } finally {
          renewInFlight = null;
        }
      })();
      return renewInFlight;
    };
    renewRun = run;
    // First pass shortly after boot so a freshly started host fixes stale
    // tokens without waiting a full interval.
    const kick = setTimeout(() => { void run(); }, 30_000);
    kick.unref?.();
    renewTimer = setInterval(() => { void run(); }, RENEW_INTERVAL_MS);
    renewTimer.unref?.();
    startAutoBackup();
  }

  /**
   * Keep a rotating copy of the vault.
   *
   * One file copy per day. It is cheap insurance against the vault being
   * damaged or deleted, which would otherwise lose every account with no
   * recovery path.
   */
  let backupTimer = null;
  function startAutoBackup() {
    if (!startRenew || backupTimer) return;
    const run = () => { void rotateBackup({ root: poolDir() }).catch(() => {}); };
    const kick = setTimeout(run, 60_000);
    kick.unref?.();
    backupTimer = setInterval(run, AUTO_BACKUP_INTERVAL_MS);
    backupTimer.unref?.();
  }
  function stopRenewer() {
    if (renewTimer) clearInterval(renewTimer);
    if (backupTimer) clearInterval(backupTimer);
    renewTimer = null;
    backupTimer = null;
    renewRun = null;
  }

  function openSession() {
    prune();
    const id = randomBytes(32).toString("hex");
    const s = { expires: clock() + SESSION_LIFETIME, draft: null, job: null };
    sessions.set(id, s);
    void persistSessions();
    return id;
  }
  function session(request) {
    const id = request.headers["x-gptfree-session"];
    if (typeof id !== "string" || id.length !== 64) return null;
    const s = sessions.get(id);
    if (!s || s.expires <= clock()) return null;
    s.expires = clock() + SESSION_LIFETIME;
    return s;
  }
  const server = createServer(async (req, res) => {
    const origin = req.headers.origin;
    // The import GUI only lives in Magpie's sandboxed plugin frame.
    // Its requests have Origin: null; never trust a regular website.
    const local = "http://127.0.0.1:" + server.address()?.port;
    const allowedOrigin = !origin || origin === "null";
    const uri = new URL(req.url || "/", local);
    const route = uri.pathname;
    // The HTML document carries the page capability, so it must never be
    // readable by another origin. Any website can create a sandboxed frame
    // (opaque origin, so `Origin: null`) and read a CORS-readable response;
    // granting `Access-Control-Allow-Origin: null` on `/ui` therefore handed
    // every visited page a full pool-admin capability. Only the JSON API is a
    // cross-origin endpoint for this page.
    //
    // CORP stays `cross-origin` for every route: the page and its assets are
    // loaded from inside Magpie's sandboxed frame, whose opaque origin never
    // matches this loopback origin, so `same-origin` would block the page.
    const isDocument = route === "/ui";
    setHeaders(res, origin, { allowCors: !isDocument });
    if (req.headers.host !== new URL(local).host) return deny(res, 403, "Invalid local service host");
    if (req.method === "OPTIONS") {
      if (!allowedOrigin) return deny(res);
      if (isDocument) return deny(res, 405, "Method not allowed");
      res.writeHead(204); res.end(); return;
    }
    if (!allowedOrigin) return deny(res);
    if (route === "/ui" && req.method === "GET") {
      // Never expose a provider-login ticket URL: native Providers uses
      // the OS file picker instead of navigating to a browser.
      if (uri.searchParams.has("ticket"))
        return deny(res, 410, "浏览器导入入口已废弃，请在 Magpie 内选择文件");
      // Only a real navigation may load the page. A frame navigation never
      // sends `Origin`; every scripted request (fetch/XHR) does, and refusing
      // those outright means the capability in the HTML can never be read by
      // another origin even if a future change re-enabled CORS here.
      if (origin) return deny(res, 403, "The GPT号池 page must be opened inside Magpie");
      const id = openSession();
      const source = await readFile(join(root, "dashboard.html"), "utf8");
      const html = source.replace("__GPTFREE_SESSION__", id)
        .replace("__GPTFREE_ENTRY_MODE__", "sidebar");
      // A sandboxed page has an opaque origin. Safari/WebKit does not
      // reliably resolve 'self' from one, so explicitly name the loopback
      // server as well. Magpie web expands 'self' to its protected page
      // service proxy URL in its own response policy.
      const local = "http://127.0.0.1:" + server.address().port;
      res.setHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self' " + local + "; " +
        "style-src 'self' " + local + " 'unsafe-inline'; " +
        "connect-src 'self' " + local + "; img-src 'self' " + local + " data:; " +
        "font-src 'self' " + local + "; base-uri 'none'; object-src 'none'; form-action 'none'");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (route === "/assets/app.js" || route === "/assets/style.css") {
      if (req.method !== "GET") return deny(res, 405, "Method not allowed");
      const file = route === "/assets/app.js" ? "app.js" : "style.css";
      res.writeHead(200, {
        "Content-Type": file.endsWith(".js") ?
          "text/javascript; charset=utf-8" : "text/css; charset=utf-8",
      });
      res.end(await readFile(join(root, file)));
      return;
    }
    if (!route.startsWith("/api/")) return deny(res, 404, "Not found");
    await loadSessions();
    const s = session(req);
    // A page open across a plugin-host restart resumes with a fresh session
    // instead of dead-ending on an error banner for the rest of the hour.
    if (!s) return deny(res, 403, "GUI session expired; reopen the plugin page");
    if (req.method === "POST" &&
        (!req.headers["content-type"]?.startsWith("application/json") ||
         origin !== "null"))
      return deny(res, 403, "Secure GUI request required");
    try {
      if (route === "/api/draft" && req.method === "GET") {
        prune();
        if (!pendingDraft || pendingDraft.expires <= clock()) {
          pendingDraft = null;
          return json(res, 200, { hasDraft: false });
        }
        const draft = pendingDraft;
        pendingDraft = null;
        return json(res, 200, {
          hasDraft: true,
          filename: draft.filename,
          text: draft.source,
          validCount: draft.validCount,
          errorCount: draft.errorCount,
        });
      }
      if (route === "/api/sync" && req.method === "POST") {
        if (!poolChange) return json(res, 200, { synced: false, connected: false, count: 0 });
        const updated = await poolChange();
        return json(res, 200, {
          synced: true,
          connected: updated?.connected === true,
          count: Number(updated?.count || 0),
        });
      }
      /**
       * Download a passphrase-encrypted copy of the pool.
       *
       * The vault is bound to this machine's key, so copying `pool.enc.json`
       * elsewhere yields an unreadable file. A backup is re-encrypted under a
       * passphrase the user chooses, which makes it portable and lets it be
       * stored off-machine.
       */
      /** Currently active alerts, for the page banner. */
      if (route === "/api/alerts" && req.method === "GET") {
        const settings = await readSettingsForGui().catch(() => null);
        if (settings?.alerts?.banner === false) return json(res, 200, { active: [], banner: false });
        const active = await refreshAlerts().catch(() => null);
        return json(res, 200, {
          active: active ?? alerts.active,
          banner: true,
          webhookConfigured: Boolean(settings?.alerts?.webhookUrl),
        });
      }
      /** Send a test alert so the webhook can be verified. */
      if (route === "/api/alerts/test" && req.method === "POST") {
        const data = await bodyJSON(req);
        const check = validateWebhookUrl(data?.webhookUrl);
        if (check.error) return deny(res, 400, check.error);
        const result = await sendWebhook(
          { kind: "test", level: "info", title: "测试通知", message: "GPT号池 webhook 配置成功。" },
          { url: check.url, format: data?.webhookFormat || "json" },
        );
        if (!result.ok) return deny(res, 502, `发送失败：${result.error || "HTTP " + result.status}`);
        return json(res, 200, { ok: true, status: result.status });
      }
      if (route === "/api/backup/export" && req.method === "POST") {
        const data = await bodyJSON(req);
        let backup;
        try {
          backup = await createBackup({ passphrase: data?.passphrase, read: poolRead });
        } catch (err) {
          return deny(res, 400, err.message);
        }
        return json(res, 200, {
          filename: `gptfree-pool-${backup.createdAt.slice(0, 10)}.json`,
          count: backup.count,
          backup,
        });
      }
      /** Validate a backup file without decrypting it. */
      if (route === "/api/backup/inspect" && req.method === "POST") {
        const data = await bodyJSON(req);
        const parsed = inspectBackup(data?.backup);
        if (parsed.error) return deny(res, 400, parsed.error);
        return json(res, 200, { ok: true, ...parsed.info });
      }
      /** Restore a backup. `mode` is "merge" (default) or "replace". */
      if (route === "/api/backup/restore" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "导入进行中，请完成后再恢复备份");
        const data = await bodyJSON(req);
        const mode = data?.mode === "replace" ? "replace" : "merge";
        let result;
        try {
          result = await restoreBackup(data?.backup, data?.passphrase, {
            mode,
            read: poolRead,
            saveBatch: (records, opts) => upsertPoolBatch(records, { ...opts, root: poolDir() }),
          });
        } catch (err) {
          return deny(res, 400, err.message);
        }
        // Restored accounts are new to this vault: push them to the host.
        if (poolChange) await poolChange().catch(() => {});
        return json(res, 200, { ok: true, ...result });
      }
      /** Automatic backups already on disk. */
      if (route === "/api/backup/list" && req.method === "GET") {
        return json(res, 200, { backups: await listBackups({ root: poolDir() }) });
      }
      /** Take an automatic backup right now. */
      if (route === "/api/backup/snapshot" && req.method === "POST") {
        const result = await rotateBackup({ root: poolDir() });
        return json(res, 200, { ok: true, ...result });
      }
      if (route === "/api/preview" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "An import is in progress");
        const data = await bodyJSON(req);
        if (typeof data?.text !== "string") return deny(res, 400, "Choose a TXT file");
        const parsed = parse(data.text);
        const summary = previewOf(parsed);
        s.draft = {
          source: data.text,
          expires: clock() + DRAFT_LIFETIME,
          count: parsed.accounts.length,
          invalid: parsed.errors.length,
        };
        s.job = null;
        return json(res, 200, { ...summary, expiresIn: DRAFT_LIFETIME / 1000 });
      }
      if (route === "/api/start" && req.method === "POST") {
        const data = await bodyJSON(req);
        if (!s.draft || s.draft.expires <= clock())
          return deny(res, 410, "Preview expired: select TXT again");
        const skipInvalid = data?.skipInvalid === true;
        if (!s.draft.count || (s.draft.invalid > 0 && !skipInvalid))
          return deny(res, 422, "Fix TXT validation errors before importing");
        if (data?.consent !== true) return deny(res, 403, "Account ownership confirmation required");
        if ((data?.mode ?? "pool") !== "pool")
          return deny(res, 400, "已移除 Codex CLI 导入模式，请使用 GPT号池");
        const proxyCheck = validateProxyUrl(data?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        if (activeJob?.state === "running") return deny(res, 409, "Another import is running");
        const draft = s.draft;
        s.draft = null;
        pendingDraft = null;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          state: "running", mode: "pool", started: clock(),
          total: draft.count, done: 0, added: 0, reused: 0,
          failed: 0, events: [], eventSeq: 0, controller, result: null,
          providerConnected: null, providerCount: null,
        };
        activeJob = job;
        recentJob = job;
        s.job = job;
        lastProgressiveSync = 0;
        // Respond immediately. Account OAuth and browser work asynchronously.
        queueMicrotask(async () => {
          let syncChain = Promise.resolve();
          try {
            const answer = await batch({
              file: "gui-upload",
              read: async () => draft.source,
              mode: job.mode,
              consent: true,
              skipInvalid,
              proxy: proxyCheck.proxy,
              signal: controller.signal,
              ...(batchWriter ? { savePool: upsertPool, savePoolBatch: batchWriter } : {}),
              ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
              ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
              onProgress: (event) => {
                if (job.state !== "running" || controller.signal.aborted) return;
                if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
                if (event.state === "added" || event.state === "token_reused") {
                  job.added++;
                  // Sync progressively so the Providers list fills in while the
                  // batch runs, but throttle it: one sync per account made an
                  // import of N accounts issue N provider syncs, each re-reading
                  // the whole vault. Once per second is still visibly live.
                  if (draft.count > 1 && job.added > 1 && poolChange &&
                      clock() - lastProgressiveSync >= PROGRESSIVE_SYNC_MS) {
                    lastProgressiveSync = clock();
                    syncChain = syncChain.then(() => poolChange()).catch(() => {});
                  }
                }
                if (event.state === "token_reused") job.reused++;
                if (event.state === "failed") job.failed++;
                job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
                if (job.events.length > 250) job.events.shift();
              },
            });
            await syncChain;
            job.result = {
              total: answer.total,
              added: answer.added, reused: answer.reused,
              failed: answer.failed?.length || 0,
              duplicates: answer.duplicates || 0,
              invalid: answer.invalid?.length || 0,
            };
            job.added = answer.added;
            job.reused = answer.reused;
            job.failed = answer.failed?.length || 0;
            // Successful pool imports must automatically connect all pooled
            // accounts in Magpie Providers.
            if (job.mode === "pool" && answer.added > 0 && poolChange) {
              try {
                const updated = await poolChange();
                job.providerConnected = updated?.connected === true;
                job.providerCount = Number(updated?.count ?? answer.added);
                if (!job.providerConnected)
                  job.message = "账号已导入，但 Magpie 本地号池暂未连接，请检查本地存储状态";
              } catch {
                job.providerConnected = false;
                job.message = "账号已入池，但 Magpie Provider 状态同步失败；请重新打开插件查看";
              }
            }
            job.state = controller.signal.aborted ? "canceled" : "completed";
          } catch {
            await syncChain;
            if (job.added > 0 && poolChange) {
              try {
                const partial = await poolChange();
                job.providerConnected = partial?.connected === true;
                job.providerCount = Number(partial?.count ?? job.added);
              } catch {}
            }
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ?
              "导入已取消" : "导入进程遇到错误；请检查本机 Magpie 与网络/代理配置";
          } finally {
            if (activeJob === job) activeJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running" });
      }
      if (route === "/api/status" && req.method === "GET") {
        // A new Magpie page session can resume the currently running job.
        // No secrets are in progress events, and the endpoint still requires
        // the page's random capability.
        if (!s.job && activeJob?.state === "running") s.job = activeJob;
        else if (!s.job && recentJob && clock() - recentJob.started < 30 * 60 * 1000)
          s.job = recentJob;
        const job = s.job;
        // Report Python environment preparation even with no job running: the
        // first import waits for it, and an unexplained multi-minute spinner is
        // indistinguishable from a hang.
        const env = typeof readWorkerStatus === "function" ? readWorkerStatus() : null;
        const renew = await renewalHealth();
        if (!job) return json(res, 200, { state: "idle", ...(env ? { env } : {}), renew });
        return json(res, 200, {
          id: job.id, state: job.state, mode: job.mode,
          total: job.total, done: job.done, added: job.added,
          reused: job.reused, failed: job.failed,
          result: job.result, message: job.message || "",
          providerConnected: job.providerConnected, providerCount: job.providerCount ?? null,
          events: job.events,
          ...(env ? { env } : {}),
          renew,
        });
      }
      if (route === "/api/cancel" && req.method === "POST") {
        if (s.job?.state !== "running") return deny(res, 409, "No import in progress");
        s.job.controller.abort();
        return json(res, 200, { cancelRequested: true });
      }
      if (route === "/api/accounts" && req.method === "GET") {
        const url = new URL(req.url, "http://localhost");
        return json(res, 200, await buildAccountsSnapshot({
          search: url.searchParams.get("q") || "",
        }));
      }
      if (route === "/api/stats" && req.method === "GET") {
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: snap.total,
          summary: snap.quotaStats,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
          // `?days=` keeps the payload small for callers that only want a week.
          trend: snap.trend,
        });
      }
      /**
       * Usage trend on its own.
       *
       * Deliberately does NOT build the account snapshot: a chart that polls
       * this endpoint only needs day counters and one quota total, and building
       * the full snapshot for a 300-account pool costs ~5 ms and produces
       * 150 KiB the caller would throw away.
       */
      if (route === "/api/trend" && req.method === "GET") {
        const url = new URL(req.url, "http://localhost");
        const days = Math.max(1, Math.min(90, Number(url.searchParams.get("days")) || 7));
        const stats = await readPoolStats(resolvedStatsTarget).catch(() => null);
        const summary = summarizePoolStats(await poolRead(), stats, { nowMs: clock() });
        return json(res, 200, usageTrend(stats, {
          days,
          now: new Date(clock()),
          quotaTotal: summary.quotaStats?.totalQuota ?? null,
        }));
      }
      if (route === "/api/accounts/refresh" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const rows = await poolRead();
        const rowById = new Map();
        for (const r of rows) {
          const id = who(r.email);
          accountIds.set(id, r.email);
          rowById.set(id, r);
        }
        let targets;
        if (input?.all === true) {
          targets = rows;
        } else if (typeof input?.id === "string" && input.id) {
          const target = rowById.get(input.id);
          if (!target) return deny(res, 404, "Account not found; refresh list");
          targets = [target];
        } else {
          return deny(res, 400, "请指定要检测刷新的账号");
        }
        const results = [];
        let valid = 0, renewed = 0, failed = 0, quotaChecked = 0, quotaFailed = 0, quotaSkipped = 0;
        const quotaOnly = input?.quotaOnly === true;
        // `forceRenew` re-authenticates the account (password + login endpoints,
        // subject to risk control). `forceQuota` only bypasses the freshness
        // guard below so a read-only quota probe runs again. They are separate
        // on purpose: asking for fresh quota numbers must not trigger a login.
        const refreshOpts = {
          proxy: proxyCheck.proxy,
          forceRenew: input?.forceRenew === true,
        };
        if (refreshAccount === refreshPoolAccount) {
          refreshOpts.includeQuota = true;
          refreshOpts.quotaOnly = quotaOnly;
          if (resolvedStatsTarget.statsStore) refreshOpts.statsStore = resolvedStatsTarget.statsStore;
          if (resolvedStatsTarget.statsFile !== undefined) refreshOpts.statsFile = resolvedStatsTarget.statsFile;
          if (runWorker) refreshOpts.runWorker = runWorker;
        }
        // Refreshing used to run with no overall bound: a 1000-account pool meant
        // one HTTP request that could run for hours, the GUI spun forever with no
        // progress, and the browser gave up long before the server did.
        //
        // The fix is a deadline, NOT parallelism. These calls carry the pooled
        // access tokens to chatgpt.com, so firing several at once is exactly the
        // pattern upstream risk control reacts to. Strictly one at a time, with a
        // bound and an honest "skipped" result, keeps the accounts safe.
        const REFRESH_DEADLINE_MS = 120_000;
        const deadline = clock() + REFRESH_DEADLINE_MS;
        /**
         * Skip accounts checked moments ago.
         *
         * A quota probe costs a full worker spawn plus a round trip to
         * chatgpt.com (~2.7 s measured). Clicking "检测全部" twice, or refreshing
         * right after the background sweep ran, used to re-probe every account
         * for an answer that cannot have changed. `force: true` overrides this.
         */
        const FRESH_MS = 60_000;
        const fresh = new Map();
        // Only meaningful on the real quota path: an injected refreshAccount
        // decides for itself what to do.
        if (input?.forceQuota !== true && input?.force !== true && quotaOnly && refreshAccount === refreshPoolAccount) {
          const snap = await readPoolStats(resolvedStatsTarget).catch(() => null);
          for (const row of targets) {
            const checkedAt = snap?.accounts?.[accountSlotTag(row.email)]?.quotaCheckedAt;
            const at = checkedAt ? Date.parse(checkedAt) : NaN;
            if (Number.isFinite(at) && clock() - at < FRESH_MS) fresh.set(row.email, checkedAt);
          }
        }
        const outcomes = new Array(targets.length).fill(null);
        for (const [index, row] of targets.entries()) {
          if (clock() > deadline) break;
          if (fresh.has(row.email)) {
            // Fresh enough: report it as a valid account whose quota was reused.
            // Counting it as `quotaChecked` would inflate the "probed" number,
            // so it is tracked separately as `quotaSkipped`.
            outcomes[index] = { ok: true, status: "valid", renewed: false,
              quotaOk: true, quotaSkipped: true, checkedAt: fresh.get(row.email) };
            continue;
          }
          try {
            outcomes[index] = await refreshAccount(row, refreshOpts);
          } catch (err) {
            outcomes[index] = { ok: false, status: "failed", reason: String(err?.message || err).slice(0, 180) };
          }
        }

        for (const [index, row] of targets.entries()) {
          const outcome = outcomes[index];
          if (!outcome) {
            failed++;
            results.push({
              id: who(row.email),
              email: safeAccountName(row.email),
              ok: false,
              status: "skipped",
              renewed: false,
              tokenState: null,
              reason: "本次检测超出 2 分钟上限，未处理；请分批或减少账号后重试",
            });
            continue;
          }
          if (outcome?.status === "valid") valid++;
          else if (outcome?.status === "renewed") renewed++;
          else failed++;
          if (outcome?.quotaSkipped === true) quotaSkipped++;
          else if (outcome?.quotaOk === true) quotaChecked++;
          else if (outcome?.quotaOk === false) quotaFailed++;
          results.push({
            id: who(row.email),
            email: safeAccountName(row.email),
            ok: outcome?.ok === true,
            status: outcome?.status || "failed",
            renewed: outcome?.renewed === true,
            tokenState: outcome?.tokenState || null,
            reason: outcome?.reason ? String(outcome.reason).slice(0, 180) : "",
            ...(outcome?.quotaOk !== undefined ? { quotaOk: outcome.quotaOk === true } : {}),
            ...(outcome?.imageQuota !== undefined ? { imageQuota: outcome.imageQuota } : {}),
            ...(outcome?.quotaResetAt !== undefined ? { quotaResetAt: outcome.quotaResetAt } : {}),
            ...(outcome?.planType !== undefined ? { planType: outcome.planType } : {}),
            ...(outcome?.quotaError ? { quotaError: sanitizeStatsMessage(outcome.quotaError) } : {}),
          });
        }
        let providerConnected = null;
        if ((renewed > 0 || (valid > 0 && !quotaOnly)) && poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            providerConnected = null;
          }
        }
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: results.length,
          valid, renewed, failed,
          quotaChecked, quotaFailed, quotaSkipped,
          providerConnected,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
          results,
        });
      }
      if (route === "/api/settings" && req.method === "GET") {
        const settings = await readSettingsForGui();
        return json(res, 200, {
          settings,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/settings" && req.method === "POST") {
        const input = await bodyJSON(req);
        const next = mergeSettings(await readSettingsForGui(), input);
        await writeSettingsForGui(next);
        // The rotation cache in codex-pool uses a short TTL; drop it so the
        // very next image request follows the new strategy.
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          saved: true,
          settings: next,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
        });
      }
      if (route === "/api/sweep/run" && req.method === "POST") {
        if (!sweepController) return deny(res, 409, "定时巡检未启动");
        if (sweepController.isRunning()) return deny(res, 409, "巡检正在进行中");
        const summary = await sweepController.runNow();
        const snap = await buildAccountsSnapshot();
        return json(res, 200, { ...summary, quotaStats: snap.quotaStats, accounts: snap.accounts });
      }
      if (route === "/api/logs" && req.method === "GET") {
        const limit = clampLogLimit(uri.searchParams.get("limit"));
        const events = await readEventLog(limit);
        return json(res, 200, { events, limit });
      }
      if (route === "/api/priority" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        if (typeof input?.priority !== "boolean") return deny(res, 400, "缺少 priority 布尔参数");
        const slotTag = accountSlotTag(email);
        const current = await readSettingsForGui();
        const next = togglePrioritySlot(current, slotTag, input.priority);
        await writeSettingsForGui(next);
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          ok: true,
          id: input.id,
          slotTag,
          priority: input.priority,
          prioritySlots: next.rotation.prioritySlots,
          priorityCount: next.rotation.prioritySlots.length,
        });
      }
      if (route === "/api/oauth/start" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = validateProxyUrl(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        cancelActiveOAuth();
        const flow = await oauthStart({
          proxy: proxyCheck.proxy,
          save: poolWrite,
          onComplete: async ({ record, planType } = {}) => {
            if (poolChange) {
              try { await poolChange(); } catch {}
            }
            if (record && typeof probeQuota === "function") {
              try {
                const probe = await probeQuota(record, {
                  proxy: proxyCheck.proxy,
                  ...resolvedStatsTarget,
                  signal: AbortSignal.timeout(12_000),
                });
                if (probe?.ok) {
                  return {
                    imageQuota: typeof probe.imageQuota === "number" ? probe.imageQuota : (probe.rateLimited ? 0 : null),
                    planType: probe.planType || planType || null,
                    quotaChecked: true,
                  };
                }
              } catch {}
            }
            return {};
          },
        });
        activeOAuth = flow;
        return json(res, 200, { active: true, ...flow.status() });
      }
      if (route === "/api/oauth/status" && req.method === "GET") {
        if (!activeOAuth) return json(res, 200, { active: false, state: "idle" });
        const st = activeOAuth.status();
        return json(res, 200, { active: st.state === "waiting" || st.state === "exchanging", ...st });
      }
      if (route === "/api/oauth/open" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有进行中的网页授权会话，请先生成授权链接");
        const st = activeOAuth.status();
        if (st.state !== "waiting") return deny(res, 409, "当前网页授权会话已结束，请重新生成授权链接");
        try {
          openUrl(st.url);
          return json(res, 200, { opened: true });
        } catch (err) {
          return deny(res, 400, err?.message || "无法自动打开浏览器，请复制链接手动打开");
        }
      }
      if (route === "/api/oauth/callback" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有等待回调的网页授权会话，请先生成授权链接");
        const input = await bodyJSON(req);
        const raw = typeof input?.callbackUrl === "string" ? input.callbackUrl : "";
        const result = await activeOAuth.submitCallback(raw);
        return json(res, 200, { active: false, ...result });
      }
      if (route === "/api/oauth/cancel" && req.method === "POST") {
        cancelActiveOAuth();
        return json(res, 200, { active: false, state: "canceled" });
      }
      if (route === "/api/remove" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        const slotTag = accountSlotTag(email);
        await poolRemove(email);
        await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
        const curSettings = await readSettingsForGui();
        if (curSettings.rotation.prioritySlots.includes(slotTag)) {
          await writeSettingsForGui(togglePrioritySlot(curSettings, slotTag, false)).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        accountIds.delete(input.id);
        // Removing the last account must sign out the linked provider too;
        // removing one of several must leave the pool connected.
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        return json(res, 200, { removed: true, providerConnected, connectionError });
      }
      return deny(res, 404, "Not found");
    } catch (err) {
      const status = Number.isInteger(err?.status) ? err.status : 422;
      // Never relay raw upstream/FS exceptions: they may expose credentials.
      const message = err?.status ? err.message :
        route === "/api/preview" ? "TXT 校验失败；请检查文件格式、大小和账号数量" :
        "操作失败；请检查账号池文件权限或本地服务";
      json(res, status, { error: message });
    }
  });
  return {
    server, sessions,
    setOnPoolChange(callback) { poolChange = callback; },
    async stageDraft(file) {
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      stagePendingDraft(source, { filename, parsed });
      return {
        filename,
        count: parsed.accounts.length,
        errors: parsed.errors.length,
        firstError: parsed.errors[0] || null,
      };
    },
    /**
     * Providers -> GPTFree calls an OS-native file dialog, then imports in
     * the plugin host. No web page is opened. The progress is visible in
     * the SAME Magpie sidebar GUI, through /api/status.
     *
     * The sign-in returns on FIRST successful account; the rest can keep
     * importing in the background. The hook never returns a credential.
     */
    async startNativeImport(file, { signal, mode = "pool", skipInvalid = false, onFirstAccount = null } = {}) {
      if (mode !== "pool") throw new Error("Providers 入口仅支持独立 Token 号池");
      if (activeJob?.state === "running") throw new Error("已有批量导入任务正在运行，请在左侧菜单「GPT号池」页面查看进度");
      // Validate before launching any browser or calling upstream.
      let source;
      try { source = await readFile(file, "utf8"); }
      catch { throw new Error("无法读取选中的 TXT 文件"); }
      const parsed = parse(source);
      const filename = basename(file);
      if (parsed.accounts.length === 0 || (parsed.errors.length > 0 && !skipInvalid)) {
        stagePendingDraft(source, { filename, parsed });
        const firstErr = parsed.errors[0];
        const detail = firstErr ? `（第 ${firstErr.line} 行：${firstErr.reason}）` : "";
        throw new Error(
          parsed.errors.length > 0
            ? `账号 TXT 格式不正确，共 ${parsed.errors.length} 行错误${detail}；已自动暂存到左侧菜单「GPT号池」文本框，打开即可编辑或跳过错误行导入`
            : "账号 TXT 格式无效或为空，已预加载到左侧菜单「GPT号池」文本框检查"
        );
      }
      pendingDraft = null;
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) controller.abort();
      const job = {
        id: randomBytes(16).toString("hex"),
        state: "running", mode: "pool", started: clock(),
        total: parsed.accounts.length, done: 0, added: 0,
        reused: 0, failed: 0, events: [], eventSeq: 0,
        controller, result: null, providerConnected: null, providerCount: null,
      };
      activeJob = job;
      recentJob = job;
      let resolveFirst;
      const first = new Promise(resolve => { resolveFirst = resolve; });
      let settled = false;
      const settleFirst = (result) => {
        if (settled) return;
        settled = true;
        resolveFirst(result);
      };
      queueMicrotask(async () => {
        let syncChain = Promise.resolve();
        try {
          const answer = await batch({
            file, mode: "pool", consent: true, skipInvalid,
            signal: controller.signal, read: async () => source,
            ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
            ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
            onProgress: (event) => {
              if (job.state !== "running") return;
              if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
              if (["added", "token_reused"].includes(event.state)) {
                job.added++;
                const slotTag = typeof event.slotTag === "string" ? event.slotTag : "";
                const label = typeof event.accountLabel === "string" ? event.accountLabel :
                  typeof event.email === "string" ? event.email : "";
                if (!settled) {
                  try { onFirstAccount?.({ slotTag, label }); } catch {}
                  // The provider can be signed in now; no second login step.
                  settleFirst({ ok: true, slotTag, label });
                } else if (parsed.accounts.length > 1 && poolChange) {
                  syncChain = syncChain.then(() => poolChange()).catch(() => {});
                }
              }
              if (event.state === "token_reused") job.reused++;
              if (event.state === "failed") job.failed++;
              job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
              if (job.events.length > 250) job.events.shift();
            },
          });
          await syncChain;
          job.result = {
            total: answer.total, added: answer.added, reused: answer.reused,
            failed: answer.failed?.length || 0, duplicates: answer.duplicates || 0,
            invalid: answer.invalid?.length || 0,
          };
          job.added = answer.added;
          job.reused = answer.reused;
          job.failed = answer.failed?.length || 0;
          if (answer.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? answer.added);
            } catch { job.providerConnected = false; }
          }
          settleFirst(answer.added ? { ok: true } : {
            ok: false, error: "没有账号成功入池；请在左侧菜单「GPT号池」页面查看失败原因",
          });
          job.state = controller.signal.aborted ? "canceled" : "completed";
        } catch {
          await syncChain;
          if (job.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? job.added);
            } catch {}
          }
          settleFirst({ ok: false, error: controller.signal.aborted ?
            "批量导入已取消" : "导入失败，请在左侧菜单「GPT号池」页面查看详情" });
          job.state = controller.signal.aborted ? "canceled" : "error";
          job.message = controller.signal.aborted ? "已取消" : "账号导入任务失败";
        } finally {
          signal?.removeEventListener("abort", onAbort);
          source = "";
          if (activeJob === job) activeJob = null;
        }
      });
      return { jobId: job.id, first, cancel: () => controller.abort() };
    },
    async listen() {
      // A non-loopback bind would expose password/TOTP import to the LAN.
      if (bind !== "127.0.0.1") throw new Error("GUI service can only bind 127.0.0.1");
      await new Promise((resolve, reject) => {
        const failed = (e) => { server.off("listening", resolve); reject(e); };
        server.once("error", failed);
        server.once("listening", () => { server.off("error", failed); resolve(); });
        server.listen(port, bind);
      });
      // The sweep only starts once the service is actually serving, so a host
      // restart that fails to bind does not leave a timer behind.
      startSweeper();
      return server.address();
    },
    async close() {
      stopSweeper();
      cancelActiveOAuth();
      for (const s of sessions.values()) s.job?.controller?.abort();
      if (server.listening) {
        await new Promise((resolve) => server.close(resolve));
      }
      await savingSessions.catch(() => {});
    },
    get listening() { return server.listening; },
  };
}

/**
 * A Magpie plugin-host restart starts the new host while the previous one is
 * still shutting down, so the GUI port is briefly held by the old host. A
 * single bind attempt lost that race and left the sidebar page answering
 * "connection refused" (502) until the next restart. Keep retrying a busy
 * port for a bounded window; every caller shares the one attempt in flight.
 */
export const GUI_BIND_RETRY_MS = 30_000;
const GUI_BIND_RETRY_EVERY_MS = 250;

let activeService;
let starting;
export async function startGuiServer({
  port = GUI_PORT, onPoolChange = null,
  retryFor = GUI_BIND_RETRY_MS, retryEvery = GUI_BIND_RETRY_EVERY_MS,
} = {}) {
  if (activeService?.listening) {
    if (onPoolChange) activeService.setOnPoolChange(onPoolChange);
    return activeService;
  }
  if (starting) {
    const service = await starting;
    if (onPoolChange) service.setOnPoolChange(onPoolChange);
    return service;
  }
  starting = (async () => {
    const service = createGuiService({ port, onPoolChange });
    const deadline = Date.now() + retryFor;
    for (;;) {
      try {
        await service.listen();
        activeService = service;
        return service;
      } catch (err) {
        if (err?.code === "EADDRINUSE" && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, retryEvery));
          continue;
        }
        throw new Error("GPT号池 GUI service could not bind to 127.0.0.1:" + port + " (" +
          (err?.code === "EADDRINUSE" ? "port already in use" : "startup failure") + ")");
      }
    }
  })();
  try { return await starting; }
  finally { starting = undefined; }
}
