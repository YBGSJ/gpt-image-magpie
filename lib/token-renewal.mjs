/**
 * Proactive token renewal.
 *
 * Access tokens live for about 10 days. Before this module existed, an account
 * was only renewed when a request happened to arrive and found the token within
 * two minutes of expiry (`accessTokenState` treats `exp <= now + 120` as
 * expired). Two consequences:
 *
 *   1. An idle pool silently drifted to expiry. The next request then paid a
 *      6-11 s synchronous re-login, or failed outright if the password had
 *      changed in the meantime.
 *   2. There was no way to notice that an account had become unrenewable until
 *      it was already broken. For a browser-OAuth account the refresh token
 *      rotates on every use, so losing it means a manual re-authorisation.
 *
 * This module renews ahead of time, one account at a time (parallel logins trip
 * upstream risk control), and records what happened so the GUI can warn before
 * an account actually dies.
 */
import { accessTokenState } from "./credentials.mjs";
import { renewAccount } from "./codex-pool.mjs";
import { listPool } from "./pool-vault.mjs";
import { recordEvent } from "./quota-sweep.mjs";

/** Renew this long before expiry. */
export const RENEW_AHEAD_MS = 24 * 60 * 60 * 1000;
/** Never attempt a renewal more often than this for one account. */
export const RENEW_MIN_INTERVAL_MS = 60 * 60 * 1000;

/** `exp` (ms since epoch) from a JWT, or null. */
export function tokenExpiryMs(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return typeof payload?.exp === "number" && Number.isFinite(payload.exp)
      ? payload.exp * 1000
      : null;
  } catch {
    return null;
  }
}

/**
 * Which accounts need renewing, and why they cannot be.
 *
 * Pure so the GUI and the tests can call it without touching the network.
 */
export function planRenewals(accounts, { nowMs = Date.now(), aheadMs = RENEW_AHEAD_MS } = {}) {
  const due = [];
  const healthy = [];
  const broken = [];
  for (const account of accounts || []) {
    if (typeof account?.email !== "string" || !account.email.includes("@")) continue;
    const expiresAt = tokenExpiryMs(account.accessToken);
    const hasRefresh = typeof account.refreshToken === "string" && account.refreshToken.length > 0;
    const hasPassword = typeof account.password === "string" && account.password.length > 0;

    if (expiresAt === null) {
      // Unparseable token: nothing to renew from, and no way to tell how long
      // it is good for. Surface it rather than silently ignoring the account.
      broken.push({ email: account.email, reason: "unreadable_token" });
      continue;
    }
    if (expiresAt <= nowMs) {
      broken.push({ email: account.email, reason: "already_expired", expiresAt });
      continue;
    }
    if (expiresAt - nowMs > aheadMs) {
      healthy.push({ email: account.email, expiresAt });
      continue;
    }
    if (!hasRefresh && !hasPassword) {
      // Expiring soon with neither a refresh token nor a password: it cannot be
      // renewed automatically and needs the user to sign in again.
      broken.push({ email: account.email, reason: "expiring_without_credentials", expiresAt });
      continue;
    }
    due.push({ email: account.email, expiresAt, via: hasRefresh ? "refresh_token" : "password" });
  }
  return { due, healthy, broken };
}

/**
 * Renew every account that expires within `aheadMs`.
 *
 * Sequential on purpose: each renewal may perform a full login, and several at
 * once is exactly the pattern upstream risk control flags.
 */
export async function renewDueAccounts({
  read = listPool,
  renew = renewAccount,
  nowMs = Date.now(),
  aheadMs = RENEW_AHEAD_MS,
  minIntervalMs = RENEW_MIN_INTERVAL_MS,
  proxy = "",
  signal,
  record = recordEvent,
  lastAttempt = new Map(),
} = {}) {
  const accounts = await read();
  const plan = planRenewals(accounts, { nowMs, aheadMs });
  const summary = {
    total: accounts.length,
    due: plan.due.length,
    renewed: 0,
    failed: 0,
    skipped: 0,
    broken: plan.broken,
    results: [],
  };

  for (const item of plan.due) {
    if (signal?.aborted) { summary.aborted = true; break; }
    const last = lastAttempt.get(item.email) || 0;
    if (nowMs - last < minIntervalMs) {
      summary.skipped++;
      continue;
    }
    lastAttempt.set(item.email, nowMs);
    const account = accounts.find((a) => a.email === item.email);
    if (!account) continue;
    try {
      await renew(account, { proxy });
      summary.renewed++;
      summary.results.push({ email: item.email, ok: true, via: item.via });
    } catch (err) {
      summary.failed++;
      summary.results.push({
        email: item.email,
        ok: false,
        via: item.via,
        reason: String(err?.message || err).slice(0, 180),
      });
    }
  }

  if (summary.renewed || summary.failed || summary.broken.length) {
    await record({
      event: "token_renewal",
      accounts: summary.total,
      due: summary.due,
      renewed: summary.renewed,
      failed: summary.failed,
      skipped: summary.skipped,
      broken: summary.broken.length,
    }).catch(() => {});
  }
  return summary;
}
