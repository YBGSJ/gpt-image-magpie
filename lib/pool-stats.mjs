/**
 * Local non-secret quota and image call statistics store.
 *
 * Keyed strictly by `accountSlotTag(email)` (`s<sha256-prefix>`). Never writes raw
 * emails, passwords, TOTP secrets, JWTs, or URLs to disk. Uses serialized atomic
 * writes inside `poolDir()/pool-stats.json` (or an isolated in-memory store).
 */
import { randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { accessTokenState, safeAccountName } from "./credentials.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { poolDir } from "./pool-vault.mjs";

const STATS_FILE = "pool-stats.json";
const FORMAT_VERSION = 1;
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;

/**
 * Fallback cool-down when upstream reports a rate limit without a usable reset
 * time (e.g. the Free-plan cap phrased as "上限将在 23小时 后重置"). Without a
 * `limitedUntil` the account is never considered rate-limited, so it keeps
 * being picked first and every request hits the same dead slot.
 */
const DEFAULT_RATE_LIMIT_COOLDOWN_SEC = 60 * 60;
const MAX_COOLDOWN_SEC = 7 * 24 * 60 * 60;

function cooldownSeconds(retryAfter) {
  const n = Number(retryAfter);
  if (Number.isFinite(n) && n > 0) return Math.min(Math.trunc(n), MAX_COOLDOWN_SEC);
  return DEFAULT_RATE_LIMIT_COOLDOWN_SEC;
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

export function defaultStatsFile() {
  return join(poolDir(), STATS_FILE);
}

export function createEmptyStats() {
  return {
    version: FORMAT_VERSION,
    totals: { successCalls: 0, failCalls: 0 },
    accounts: {},
    /**
     * Per-day usage, keyed `YYYY-MM-DD` (UTC).
     *
     * Only totals were kept before, so the GUI could show "87 calls so far"
     * but not "am I burning faster than yesterday", "how long until the pool
     * runs dry", or "which day did it break". A day is one small object, and
     * old days are trimmed, so this stays bounded.
     */
    daily: {},
  };
}

/** How many days of history to keep. */
export const DAILY_HISTORY_DAYS = 60;

/** `YYYY-MM-DD` for a Date, in UTC so the key is stable across time zones. */
export function dayKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

function normalizeDaily(raw) {
  const out = {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  for (const [day, entry] of Object.entries(raw)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
    if (!entry || typeof entry !== "object") continue;
    out[day] = {
      success: cleanCount(entry.success),
      fail: cleanCount(entry.fail),
      quotaChecked: cleanCount(entry.quotaChecked),
    };
  }
  // Keep the newest DAILY_HISTORY_DAYS entries; keys sort chronologically.
  const days = Object.keys(out).sort();
  while (days.length > DAILY_HISTORY_DAYS) delete out[days.shift()];
  return out;
}

/** Add to one day's counters, creating the entry when absent. */
function bumpDaily(stats, day, field, amount = 1) {
  if (!stats.daily) stats.daily = {};
  const cur = stats.daily[day] || { success: 0, fail: 0, quotaChecked: 0 };
  cur[field] = cleanCount(cur[field]) + amount;
  stats.daily[day] = cur;
}

export function sanitizeStatsMessage(message, limit = 180) {
  const cleaned = String(message || "")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g, "[redacted-token]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[redacted-email]")
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/[\r\n\0\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, limit);
}

function cleanIso(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value.trim());
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function cleanCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
}

function cleanQuota(value) {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : null;
}

function cleanPlanType(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().slice(0, 32);
  return /^[a-zA-Z0-9._ -]+$/.test(trimmed) ? trimmed : null;
}

function normalizeAccountEntry(entry) {
  const src = entry && typeof entry === "object" ? entry : {};
  return {
    imageQuota: cleanQuota(src.imageQuota),
    hasImageLimit: typeof src.hasImageLimit === "boolean" ? src.hasImageLimit : null,
    planType: cleanPlanType(src.planType),
    restoreAt: cleanIso(src.restoreAt),
    limitedUntil: cleanIso(src.limitedUntil),
    quotaCheckedAt: cleanIso(src.quotaCheckedAt),
    quotaError: typeof src.quotaError === "string" && src.quotaError.trim()
      ? sanitizeStatsMessage(src.quotaError)
      : null,
    successCalls: cleanCount(src.successCalls),
    failCalls: cleanCount(src.failCalls),
    lastUsedAt: cleanIso(src.lastUsedAt),
    /**
     * Consecutive hard failures (auth/quota errors, not plain rate limits).
     *
     * One broken account used to be retried on every single request: it kept
     * burning a round trip and delaying the answer for everyone, with nothing in
     * the UI explaining why. Counting consecutive failures lets the pool step
     * over such an account until someone looks at it.
     */
    consecutiveFailures: cleanCount(src.consecutiveFailures),
    /** When the account was quarantined, and why. */
    quarantinedAt: cleanIso(src.quarantinedAt),
    quarantineReason: typeof src.quarantineReason === "string" && src.quarantineReason.trim()
      ? sanitizeStatsMessage(src.quarantineReason)
      : null,
  };
}

/** Consecutive failures before an account is set aside. */
export const QUARANTINE_THRESHOLD = 3;

/** Whether this entry is currently quarantined. */
export function isQuarantined(entry) {
  return Boolean(entry?.quarantinedAt);
}

function normalizeStats(parsed) {
  const base = createEmptyStats();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;
  base.totals = {
    successCalls: cleanCount(parsed.totals?.successCalls),
    failCalls: cleanCount(parsed.totals?.failCalls),
  };
  if (parsed.accounts && typeof parsed.accounts === "object" && !Array.isArray(parsed.accounts)) {
    for (const [slotTag, entry] of Object.entries(parsed.accounts)) {
      if (!SLOT_TAG_RE.test(slotTag)) continue;
      base.accounts[slotTag] = normalizeAccountEntry(entry);
    }
  }
  base.daily = normalizeDaily(parsed.daily);
  return base;
}

function resolveTargetSlot(emailOrTag, explicitTag = "") {
  if (typeof explicitTag === "string" && SLOT_TAG_RE.test(explicitTag)) return explicitTag;
  if (typeof emailOrTag === "string") {
    const trimmed = emailOrTag.trim();
    if (SLOT_TAG_RE.test(trimmed)) return trimmed;
    if (trimmed.includes("@")) return accountSlotTag(trimmed);
  }
  return "";
}

async function readFromDisk(file) {
  try {
    const raw = await readFile(file, "utf8");
    return normalizeStats(JSON.parse(raw));
  } catch {
    return createEmptyStats();
  }
}

async function writeToDisk(file, stats) {
  const dir = dirname(file);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  const payload = JSON.stringify(normalizeStats(stats), null, 2);
  try {
    await writeFile(tmp, payload, { mode: 0o600, flag: "wx" });
    await rename(tmp, file);
    try { await chmod(file, 0o600); } catch {}
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

function resolveStoreTarget({ statsFile, statsStore } = {}) {
  if (statsStore && typeof statsStore === "object") return { memory: statsStore, file: null };
  if (statsFile === false || statsFile === null) return { memory: null, file: null };
  if (typeof statsFile === "string" && statsFile) return { memory: null, file: statsFile };
  return { memory: null, file: defaultStatsFile() };
}

export async function readPoolStats(opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    if (!memory.state) memory.state = createEmptyStats();
    return normalizeStats(memory.state);
  }
  if (!file) return createEmptyStats();
  // A reader must observe every update already applied, so persist first.
  await flushStats(file);
  return exclusive(() => readFromDisk(file));
}

async function updatePoolStats(mutator, opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    // Serialize per store. The mutator is async (it can await), so without this
    // two concurrent updates both read the same snapshot and the second write
    // discards the first — a real lost-update race now that the GUI refreshes
    // several accounts in parallel.
    if (!memory.queue) memory.queue = Promise.resolve();
    const run = memory.queue.then(async () => {
      if (!memory.state) memory.state = createEmptyStats();
      const current = normalizeStats(memory.state);
      const next = (await mutator(current)) || current;
      memory.state = normalizeStats(next);
      return memory.state;
    });
    memory.queue = run.catch(() => {});
    return run;
  }
  if (!file) {
    const current = createEmptyStats();
    return normalizeStats((await mutator(current)) || current);
  }
  return exclusive(async () => {
    /**
     * Cache the parsed state and coalesce writes.
     *
     * Every update used to re-read and re-parse the whole JSON file, then
     * re-serialise and rewrite it — O(N) work per update, so a sweep over N
     * accounts cost O(N²) bytes of parse + stringify + write. Measured on 500
     * accounts: 2.45 ms per update, 1.2 s for one pass.
     *
     * Now the parsed state stays in memory and the file is rewritten at most
     * once per `STATS_FLUSH_MS`, so a burst of N updates costs one write. This
     * module is the only writer of that file and every mutation goes through
     * this serialized queue, so the in-memory copy is authoritative.
     *
     * Durability: this is quota/call diagnostics, not credentials. A crash can
     * lose at most the last `STATS_FLUSH_MS` of counters, and `readPoolStats`
     * flushes first so any reader sees the latest state.
     */
    if (!fileCache.has(file)) {
      fileCache.set(file, await readFromDisk(file));
    }
    const current = fileCache.get(file);
    const next = (await mutator(current)) || current;
    const normalized = normalizeStats(next);
    fileCache.set(file, normalized);
    scheduleFlush(file);
    return normalized;
  });
}

/** Parsed stats keyed by file path. See `updatePoolStats` for why this is safe. */
const fileCache = new Map();
/** Paths whose in-memory state is newer than the file. */
const dirtyFiles = new Set();
const pendingFlushTimers = new Map();
/** How long updates may accumulate before one write. */
const STATS_FLUSH_MS = 750;

function scheduleFlush(file) {
  dirtyFiles.add(file);
  if (pendingFlushTimers.has(file)) return;
  const timer = setTimeout(() => {
    pendingFlushTimers.delete(file);
    void flushStats(file);
  }, STATS_FLUSH_MS);
  timer.unref?.();
  pendingFlushTimers.set(file, timer);
}

/** Write one file's pending state now. Never throws. */
async function flushStats(file) {
  if (!dirtyFiles.has(file)) return;
  const state = fileCache.get(file);
  if (!state) return;
  dirtyFiles.delete(file);
  const timer = pendingFlushTimers.get(file);
  if (timer) {
    clearTimeout(timer);
    pendingFlushTimers.delete(file);
  }
  try {
    await writeToDisk(file, state);
  } catch {
    // A failed diagnostic write must not break a request; retry on the next
    // update by marking it dirty again.
    dirtyFiles.add(file);
  }
}

/** Write every pending file now (used before reads and on shutdown). */
export async function flushPoolStats() {
  await Promise.all([...dirtyFiles].map((file) => flushStats(file).catch(() => {})));
}

/** Drop the cached copy so the next update re-reads from disk. */
export function invalidateStatsCache(file = undefined) {
  if (file === undefined) {
    fileCache.clear();
    dirtyFiles.clear();
    for (const timer of pendingFlushTimers.values()) clearTimeout(timer);
    pendingFlushTimers.clear();
    return;
  }
  fileCache.delete(file);
  dirtyFiles.delete(file);
  const timer = pendingFlushTimers.get(file);
  if (timer) {
    clearTimeout(timer);
    pendingFlushTimers.delete(file);
  }
}

export function createInMemoryStatsStore() {
  return { state: createEmptyStats() };
}

/**
 * Usage trend over the last `days` days, oldest first.
 *
 * Returns a fixed-length series with zero-filled gaps so a chart can plot it
 * without special-casing missing days. `burnPerDay` and `daysRemaining` turn the
 * raw counts into the two questions that actually matter: how fast is the pool
 * being used, and how long will it last.
 */
export function usageTrend(stats, { days = 7, now = new Date(), quotaTotal = null } = {}) {
  const span = Math.max(1, Math.min(90, Math.trunc(Number(days) || 7)));
  const daily = stats?.daily && typeof stats.daily === "object" ? stats.daily : {};
  const series = [];
  let total = 0;
  for (let i = span - 1; i >= 0; i--) {
    const d = new Date(now.getTime() - i * 86400000);
    const key = dayKey(d);
    const entry = daily[key] || { success: 0, fail: 0, quotaChecked: 0 };
    series.push({
      day: key,
      success: cleanCount(entry.success),
      fail: cleanCount(entry.fail),
      quotaChecked: cleanCount(entry.quotaChecked),
    });
    total += cleanCount(entry.success);
  }
  const activeDays = series.filter((d) => d.success > 0).length;
  const burnPerDay = activeDays ? total / activeDays : 0;
  const remaining = typeof quotaTotal === "number" && Number.isFinite(quotaTotal) ? quotaTotal : null;
  return {
    days: span,
    series,
    totalSuccess: total,
    totalFail: series.reduce((n, d) => n + d.fail, 0),
    activeDays,
    burnPerDay: Number(burnPerDay.toFixed(2)),
    quotaTotal: remaining,
    daysRemaining: remaining !== null && burnPerDay > 0
      ? Math.floor(remaining / burnPerDay)
      : null,
  };
}

export async function recordQuotaCheck({
  email = "",
  slotTag = "",
  quota = null,
  restoreAt = null,
  hasImageLimit = null,
  planType = null,
  error = null,
  rateLimited = false,
  retryAfter = null,
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  if (!tag) return null;
  const checkedAt = new Date().toISOString();
  const today = dayKey();
  return updatePoolStats((stats) => {
    bumpDaily(stats, today, "quotaChecked", 1);
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (error && !rateLimited) {
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        quotaCheckedAt: checkedAt,
        quotaError: sanitizeStatsMessage(error) || "额度查询失败",
      });
      return stats;
    }

    if (rateLimited) {
      const retrySec = Number(retryAfter);
      const limitedUntil = Number.isFinite(retrySec) && retrySec > 0
        ? new Date(Date.now() + Math.min(Math.trunc(retrySec), MAX_COOLDOWN_SEC) * 1000).toISOString()
        : cleanIso(restoreAt) || new Date(Date.now() + DEFAULT_RATE_LIMIT_COOLDOWN_SEC * 1000).toISOString();
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        imageQuota: 0,
        limitedUntil,
        restoreAt: cleanIso(restoreAt) || prev.restoreAt,
        planType: planType || prev.planType,
        quotaCheckedAt: checkedAt,
        quotaError: null,
      });
      return stats;
    }

    const numericQuota = cleanQuota(quota);
    const cleanRestore = cleanIso(restoreAt);
    /**
     * `hasImageLimit === false` means upstream reported no image limit at all
     * (an unlimited or not-applicable plan), NOT "zero images left".
     *
     * It used to be stored as `imageQuota: 0` with no reset time, which
     * `isAccountRateLimited` reads as "limited, and never recovering" — so the
     * account was parked permanently and the whole pool looked exhausted even
     * though nothing was actually rate limited. Store "unknown" instead and let
     * the caller try it.
     */
    const unlimited = hasImageLimit === false;
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      imageQuota: unlimited ? null : (numericQuota ?? 0),
      hasImageLimit: typeof hasImageLimit === "boolean" ? hasImageLimit : prev.hasImageLimit,
      planType: planType || prev.planType,
      restoreAt: unlimited ? null : cleanRestore,
      limitedUntil: !unlimited && (numericQuota ?? 0) === 0 ? cleanRestore : null,
      quotaCheckedAt: checkedAt,
      quotaError: null,
    });
    return stats;
  }, opts);
}

export async function recordImageCall({
  email = "",
  slotTag = "",
  success = false,
  count = 1,
  rateLimited = false,
  retryAfter = null,
  error = "",
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  const usedCount = Math.max(1, cleanCount(count) || 1);
  const nowIso = new Date().toISOString();

  const today = dayKey();
  return updatePoolStats((stats) => {
    if (success) {
      stats.totals.successCalls += usedCount;
      bumpDaily(stats, today, "success", usedCount);
    } else {
      stats.totals.failCalls += 1;
      bumpDaily(stats, today, "fail", 1);
    }
    if (!tag) return stats;

    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (success) {
      let nextQuota = prev.imageQuota;
      if (typeof nextQuota === "number") {
        nextQuota = Math.max(0, nextQuota - usedCount);
      }
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        imageQuota: nextQuota,
        quotaError: null,
        successCalls: prev.successCalls + usedCount,
        lastUsedAt: nowIso,
        // A working account is not broken: clear the streak and any quarantine
        // so it rejoins the rotation immediately.
        consecutiveFailures: 0,
        quarantinedAt: null,
        quarantineReason: null,
      });
      return stats;
    }

    let nextQuota = prev.imageQuota;
    let nextLimitedUntil = prev.limitedUntil;
    let nextCheckedAt = prev.quotaCheckedAt;
    if (rateLimited) {
      nextQuota = 0;
      nextLimitedUntil = new Date(Date.now() + cooldownSeconds(retryAfter) * 1000).toISOString();
      nextCheckedAt = nowIso;
    }
    const reason = sanitizeStatsMessage(error) || prev.quotaError || null;
    // A rate limit means "resting", not "broken": do not count it toward
    // quarantine, or a busy pool would sideline its healthiest accounts.
    const streak = rateLimited ? prev.consecutiveFailures : prev.consecutiveFailures + 1;
    const shouldQuarantine = !rateLimited && streak >= QUARANTINE_THRESHOLD;
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      imageQuota: nextQuota,
      limitedUntil: nextLimitedUntil,
      quotaCheckedAt: nextCheckedAt,
      // Keep the last real reason on the row so the GUI can explain why this
      // account is parked, instead of silently discarding it.
      quotaError: reason,
      failCalls: prev.failCalls + 1,
      lastUsedAt: nowIso,
      consecutiveFailures: streak,
      quarantinedAt: shouldQuarantine ? (prev.quarantinedAt || nowIso) : prev.quarantinedAt,
      quarantineReason: shouldQuarantine ? (reason || "连续失败") : prev.quarantineReason,
    });
    return stats;
  }, opts);
}

export async function removeAccountStats(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return null;
  return updatePoolStats((stats) => {
    delete stats.accounts[tag];
    return stats;
  }, opts);
}

export function isAccountRateLimited(email, stats, { nowMs = Date.now() } = {}) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  if (!entry || cleanQuota(entry.imageQuota) !== 0) return false;
  const resetIso = cleanIso(entry.limitedUntil) || cleanIso(entry.restoreAt);
  if (!resetIso) return true;
  const resetMs = Date.parse(resetIso);
  return !Number.isFinite(resetMs) || resetMs > nowMs;
}

/**
 * Whether an account is currently set aside for repeated hard failures.
 *
 * Quarantine is advisory: callers still get the account in their list, but the
 * rotation puts it last so one broken account cannot slow every request. A
 * successful call clears it (see `recordImageCall`).
 */
export function isAccountQuarantined(email, stats, { nowMs = Date.now() } = {}) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  if (!entry?.quarantinedAt) return false;
  const at = Date.parse(entry.quarantinedAt);
  if (!Number.isFinite(at)) return true;
  // Self-heal: quarantine expires so a transient upstream problem does not
  // sideline an account forever with nobody noticing.
  return nowMs - at < QUARANTINE_TTL_MS;
}

/** How long a quarantine lasts before the account is retried. */
export const QUARANTINE_TTL_MS = 6 * 60 * 60 * 1000;

export function summarizePoolStats(rows, stats, { nowMs = Date.now(), resolveId = null } = {}) {
  const safeStats = normalizeStats(stats);
  const accounts = [];
  let active = 0;
  let limited = 0;
  let unchecked = 0;
  let errored = 0;
  let needsRenew = 0;
  let checked = 0;
  let totalQuota = 0;

  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row || typeof row.email !== "string" || !row.email.includes("@")) continue;
    const slotTag = accountSlotTag(row.email);
    const slotLabel = formatAccountSlotLabel(row.email);
    const tokenState = row.accessToken ? accessTokenState(row.accessToken).state : "missing";
    const hasAccess = !!row.accessToken;
    const rec = safeStats.accounts[slotTag] || null;

    const imageQuota = rec ? rec.imageQuota : cleanQuota(row.imageQuota);
    const quotaError = rec?.quotaError || (typeof row.quotaError === "string" ? sanitizeStatsMessage(row.quotaError) : null);
    const quotaResetAt = rec?.limitedUntil || rec?.restoreAt || cleanIso(row.quotaResetAt);
    const quotaCheckedAt = rec?.quotaCheckedAt || cleanIso(row.quotaCheckedAt);
    const hasImageLimit = rec?.hasImageLimit ?? (typeof row.hasImageLimit === "boolean" ? row.hasImageLimit : null);
    const planType = rec?.planType || cleanPlanType(row.planType);
    const successCalls = rec ? rec.successCalls : cleanCount(row.successCalls);
    const failCalls = rec ? rec.failCalls : cleanCount(row.failCalls);
    const lastUsedAt = rec?.lastUsedAt || cleanIso(row.lastUsedAt);

    const resetMs = quotaResetAt ? Date.parse(quotaResetAt) : NaN;
    const cooldownExpired = imageQuota === 0 && Number.isFinite(resetMs) && resetMs <= nowMs;
    const tokenUsable = hasAccess && tokenState === "unexpired_unverified";
    const tokenBroken = !hasAccess || tokenState === "missing" || tokenState === "invalid";

    let quotaStatus;
    if (tokenBroken) {
      quotaStatus = "unavailable";
      needsRenew++;
    } else if (imageQuota === 0) {
      quotaStatus = "limited";
      limited++;
    } else if (typeof imageQuota === "number" && imageQuota > 0) {
      if (tokenUsable) {
        quotaStatus = "available";
        active++;
        totalQuota += imageQuota;
      } else {
        quotaStatus = "needs_renew";
        needsRenew++;
      }
    } else if (quotaError) {
      quotaStatus = "error";
      errored++;
    } else {
      quotaStatus = "unchecked";
      unchecked++;
    }

    if (imageQuota !== null) checked++;

    accounts.push({
      ...(typeof resolveId === "function" ? { id: resolveId(row.email) } : {}),
      email: safeAccountName(row.email),
      slotLabel,
      slotTag,
      updatedAt: row.updatedAt || null,
      hasAccess,
      tokenState,
      imageQuota,
      quotaStatus,
      hasImageLimit,
      planType,
      quotaResetAt,
      quotaCheckedAt,
      quotaError,
      cooldownExpired,
      successCalls,
      failCalls,
      lastUsedAt,
    });
  }

  return {
    accounts,
    quotaStats: {
      total: accounts.length,
      active,
      limited,
      unchecked,
      errored,
      needsRenew,
      checked,
      totalQuota,
      totalSuccess: safeStats.totals.successCalls,
      totalFail: safeStats.totals.failCalls,
      updatedAt: new Date(nowMs).toISOString(),
    },
  };
}
