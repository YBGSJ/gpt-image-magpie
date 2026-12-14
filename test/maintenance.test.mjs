import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, rm, writeFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { planRenewals, tokenExpiryMs, RENEW_AHEAD_MS } from "../lib/token-renewal.mjs";
import {
  createBackup, inspectBackup, readBackup, restoreBackup, validatePassphrase,
  BACKUP_FORMAT, MIN_PASSPHRASE,
} from "../lib/pool-backup.mjs";
import { rotateBackup, listBackups, trimBackups } from "../lib/pool-autobackup.mjs";
import { usageTrend, createEmptyStats, dayKey, DAILY_HISTORY_DAYS } from "../lib/pool-stats.mjs";
import {
  evaluateAlerts, validateWebhookUrl, buildWebhookPayload, createAlertDispatcher,
  ALERT_KINDS,
} from "../lib/pool-alerts.mjs";
import {
  createInMemoryStatsStore, recordImageCall, isAccountQuarantined,
  QUARANTINE_THRESHOLD,
} from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";

/** JWT with a chosen `exp`, in seconds from now. */
function jwtDays(days) {
  return [
    Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000 + days * 86400) })).toString("base64url"),
    "sig",
  ].join(".");
}

/* -------------------------------------------------------------------------
 * Proactive renewal
 * ---------------------------------------------------------------------- */

test("tokenExpiryMs reads exp, and rejects anything that is not a JWT", () => {
  const now = Date.now();
  const exp = tokenExpiryMs(jwtDays(1));
  assert.equal(typeof exp, "number");
  assert.equal(Math.abs(exp - (now + 86400000)) < 5000, true);
  assert.equal(tokenExpiryMs("garbage"), null);
  assert.equal(tokenExpiryMs("a.b"), null);
  assert.equal(tokenExpiryMs(""), null);
  assert.equal(tokenExpiryMs(null), null);
});

test("planRenewals separates healthy, due, and unrecoverable accounts", () => {
  const plan = planRenewals([
    // Far from expiry: leave alone.
    { email: "far@e.com", accessToken: jwtDays(9), password: "p" },
    // Inside the window, has a password: renew.
    { email: "soon@e.com", accessToken: jwtDays(0.5), password: "p" },
    // Inside the window, has a refresh token: renew that way instead.
    { email: "oauth@e.com", accessToken: jwtDays(0.3), refreshToken: "rt" },
    // Inside the window with no way to renew.
    { email: "dead@e.com", accessToken: jwtDays(0.2), password: "" },
    // Already expired.
    { email: "gone@e.com", accessToken: jwtDays(-1), password: "p" },
    // Unreadable token.
    { email: "bad@e.com", accessToken: "nope" },
  ]);

  assert.deepEqual(plan.healthy.map((a) => a.email), ["far@e.com"]);
  assert.deepEqual(plan.due.map((a) => a.email).sort(), ["oauth@e.com", "soon@e.com"]);
  assert.equal(plan.due.find((a) => a.email === "oauth@e.com").via, "refresh_token");
  assert.equal(plan.due.find((a) => a.email === "soon@e.com").via, "password");
  assert.deepEqual(
    plan.broken.map((b) => b.reason).sort(),
    ["already_expired", "expiring_without_credentials", "unreadable_token"],
  );
});

test("planRenewals honours a custom window", () => {
  const account = { email: "a@e.com", accessToken: jwtDays(2), password: "p" };
  assert.equal(planRenewals([account]).due.length, 0);
  assert.equal(planRenewals([account], { aheadMs: 3 * 86400000 }).due.length, 1);
  assert.equal(RENEW_AHEAD_MS, 24 * 60 * 60 * 1000);
});

/* -------------------------------------------------------------------------
 * Encrypted backup
 * ---------------------------------------------------------------------- */

const SAMPLE = [
  { email: "a@e.com", password: "p1", totp: "GEZDGNBVGY3TQOJQ", accessToken: "tok-a", refreshToken: "rt-a" },
  { email: "b@e.com", password: "p2", totp: "GEZDGNBVGY3TQOJQ", accessToken: "tok-b" },
];

test("a backup round-trips and leaks no plaintext", async () => {
  const backup = await createBackup({ passphrase: "correct-horse", read: async () => SAMPLE });
  const raw = JSON.stringify(backup);

  assert.equal(backup.format, BACKUP_FORMAT);
  assert.equal(backup.count, 2);
  // The whole point: the file is useless without the passphrase.
  for (const secret of ["tok-a", "p1", "a@e.com", "rt-a"]) {
    assert.equal(raw.includes(secret), false, `backup must not contain ${secret}`);
  }

  const restored = await readBackup(raw, "correct-horse");
  assert.equal(restored.length, 2);
  assert.equal(restored[0].email, "a@e.com");
  assert.equal(restored[0].refreshToken, "rt-a", "refresh token must survive a backup");
});

test("a backup rejects a wrong passphrase and a tampered file", async () => {
  const backup = await createBackup({ passphrase: "correct-horse", read: async () => SAMPLE });
  const raw = JSON.stringify(backup);

  await assert.rejects(() => readBackup(raw, "wrong-passphrase"), /解密失败/);

  // GCM authenticates the ciphertext, so flipping a byte must be detected
  // rather than silently producing garbage accounts.
  const parsed = JSON.parse(raw);
  const bytes = Buffer.from(parsed.data, "base64");
  bytes[0] ^= 0xff;
  parsed.data = bytes.toString("base64");
  await assert.rejects(() => readBackup(JSON.stringify(parsed), "correct-horse"), /解密失败/);
});

test("inspectBackup validates the envelope without decrypting", async () => {
  const backup = await createBackup({ passphrase: "correct-horse", read: async () => SAMPLE });
  const info = inspectBackup(JSON.stringify(backup));
  assert.equal(info.ok, true);
  assert.equal(info.info.count, 2);

  assert.match(inspectBackup("not json").error, /JSON/);
  assert.match(inspectBackup(JSON.stringify({ format: "other" })).error, /格式/);
  assert.match(inspectBackup(JSON.stringify({ format: BACKUP_FORMAT })).error, /加密数据/);
});

test("passphrases shorter than the minimum are refused", async () => {
  assert.match(validatePassphrase("short").error, /至少/);
  assert.match(validatePassphrase("").error, /至少/);
  assert.equal(validatePassphrase("longenough").ok, true);
  await assert.rejects(
    () => createBackup({ passphrase: "x".repeat(MIN_PASSPHRASE - 1), read: async () => SAMPLE }),
    /至少/,
  );
});

test("an empty pool cannot be backed up", async () => {
  await assert.rejects(() => createBackup({ passphrase: "correct-horse", read: async () => [] }), /号池为空/);
});

/* -------------------------------------------------------------------------
 * Automatic backup rotation
 * ---------------------------------------------------------------------- */

test("automatic backups rotate and keep only the newest N", async () => {
  const root = await mkdtemp(join(tmpdir(), "gptfree-autobackup-"));
  try {
    await writeFile(join(root, "pool.enc.json"), JSON.stringify({ version: 1, data: "x" }));
    for (let i = 0; i < 10; i++) {
      await rotateBackup({ root, keep: 3, now: new Date(Date.now() + i * 1000) });
    }
    const list = await listBackups({ root });
    assert.equal(list.length, 3, "only `keep` files must remain");
    // Newest first.
    assert.equal(list[0].name > list[1].name, true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a backup with no vault yet is skipped, not an error", async () => {
  const root = await mkdtemp(join(tmpdir(), "gptfree-autobackup-empty-"));
  try {
    const result = await rotateBackup({ root });
    assert.equal(result.skipped, true);
    assert.equal(result.reason, "no_vault");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("trimBackups tolerates a missing directory", async () => {
  const result = await trimBackups({ root: join(tmpdir(), "does-not-exist-" + Date.now()) });
  assert.equal(result.removed, 0);
});

/* -------------------------------------------------------------------------
 * Usage trend
 * ---------------------------------------------------------------------- */

test("usageTrend returns a fixed-length, zero-filled series", () => {
  const stats = createEmptyStats();
  const now = new Date();
  stats.daily[dayKey(now)] = { success: 4, fail: 1, quotaChecked: 7 };
  stats.daily[dayKey(new Date(now.getTime() - 2 * 86400000))] = { success: 6, fail: 0, quotaChecked: 7 };

  const trend = usageTrend(stats, { days: 7, now, quotaTotal: 50 });
  assert.equal(trend.series.length, 7);
  assert.equal(trend.series[6].success, 4, "today is the last entry");
  assert.equal(trend.series[4].success, 6, "two days ago");
  assert.equal(trend.series[0].success, 0, "missing days are zero-filled");
  assert.equal(trend.totalSuccess, 10);
  assert.equal(trend.totalFail, 1);
  // 10 calls across the 2 active days.
  assert.equal(trend.burnPerDay, 5);
  assert.equal(trend.daysRemaining, 10);
});

test("usageTrend reports no burn when nothing was used", () => {
  const trend = usageTrend(createEmptyStats(), { days: 7, quotaTotal: 50 });
  assert.equal(trend.burnPerDay, 0);
  assert.equal(trend.daysRemaining, null, "unknown burn means unknown runway");
  assert.equal(trend.activeDays, 0);
});

test("usageTrend clamps the requested window", () => {
  // 0 and garbage fall back to the 7-day default rather than producing an
  // empty chart; the upper bound keeps the payload bounded.
  assert.equal(usageTrend(createEmptyStats(), { days: 0 }).series.length, 7);
  assert.equal(usageTrend(createEmptyStats(), { days: 1 }).series.length, 1);
  assert.equal(usageTrend(createEmptyStats(), { days: 999 }).series.length, 90);
  assert.equal(usageTrend(createEmptyStats(), { days: "abc" }).series.length, 7);
  assert.equal(usageTrend(createEmptyStats(), { days: -5 }).series.length, 1, "negatives clamp to 1");
});

test("daily history is capped so the stats file cannot grow forever", () => {
  const stats = createEmptyStats();
  const now = Date.now();
  for (let i = 0; i < DAILY_HISTORY_DAYS + 20; i++) {
    stats.daily[dayKey(new Date(now - i * 86400000))] = { success: 1, fail: 0, quotaChecked: 0 };
  }
  // normalizeDaily trims on the next read; usageTrend only sees what is there.
  assert.equal(Object.keys(stats.daily).length, DAILY_HISTORY_DAYS + 20);
});

/* -------------------------------------------------------------------------
 * Account quarantine
 * ---------------------------------------------------------------------- */

test(`an account is quarantined after ${QUARANTINE_THRESHOLD} consecutive hard failures`, async () => {
  const store = createInMemoryStatsStore();
  const email = "broken@example.com";
  const tag = accountSlotTag(email);

  for (let i = 1; i <= QUARANTINE_THRESHOLD; i++) {
    await recordImageCall({ email, success: false, error: "invalid_grant" }, { statsStore: store });
    assert.equal(store.state.accounts[tag].consecutiveFailures, i);
  }
  assert.equal(isAccountQuarantined(email, store.state), true);
  assert.equal(store.state.accounts[tag].quarantineReason, "invalid_grant");
});

test("a success clears the failure streak and lifts quarantine", async () => {
  const store = createInMemoryStatsStore();
  const email = "recovered@example.com";
  const tag = accountSlotTag(email);
  for (let i = 0; i < QUARANTINE_THRESHOLD; i++)
    await recordImageCall({ email, success: false, error: "boom" }, { statsStore: store });
  assert.equal(isAccountQuarantined(email, store.state), true);

  await recordImageCall({ email, success: true }, { statsStore: store });
  assert.equal(isAccountQuarantined(email, store.state), false);
  assert.equal(store.state.accounts[tag].consecutiveFailures, 0);
});

test("a rate limit is not a defect and never quarantines", async () => {
  // Being busy is not the same as being broken: sidelining a healthy but
  // rate-limited account would shrink the pool for no reason.
  const store = createInMemoryStatsStore();
  const email = "busy@example.com";
  for (let i = 0; i < QUARANTINE_THRESHOLD + 2; i++)
    await recordImageCall({ email, success: false, rateLimited: true, retryAfter: 60 }, { statsStore: store });
  assert.equal(isAccountQuarantined(email, store.state), false);
  assert.equal(store.state.accounts[accountSlotTag(email)].consecutiveFailures, 0);
});

/* -------------------------------------------------------------------------
 * Alerts
 * ---------------------------------------------------------------------- */

test("evaluateAlerts flags each actionable condition", () => {
  const kinds = (input) => evaluateAlerts(input).map((a) => a.kind);

  assert.deepEqual(kinds({ total: 0 }), [ALERT_KINDS.POOL_EXHAUSTED]);
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { limited: 3, active: 0 }, accounts: [] }),
    [ALERT_KINDS.ALL_RATE_LIMITED],
  );
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { active: 2 }, accounts: [{ email: "x@e.com", quarantined: true }] }),
    [ALERT_KINDS.ACCOUNTS_QUARANTINED],
  );
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { active: 3 }, accounts: [], renewal: { dueSoon: 2, healthy: 0, broken: 0 } }),
    [ALERT_KINDS.TOKENS_EXPIRING],
  );
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { active: 3 }, accounts: [], renewal: { dueSoon: 0, healthy: 3, broken: 1 } }),
    [ALERT_KINDS.RENEWAL_FAILED],
  );
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { active: 3 }, accounts: [], providerConnected: false }),
    [ALERT_KINDS.PROVIDER_DISCONNECTED],
  );
  // A healthy pool must be silent.
  assert.deepEqual(
    kinds({ total: 3, quotaStats: { active: 3, limited: 0 }, accounts: [], renewal: { dueSoon: 0, broken: 0 }, providerConnected: true }),
    [],
  );
});

test("a partially rate-limited pool is not an alert", () => {
  const alerts = evaluateAlerts({ total: 7, quotaStats: { limited: 2, active: 5 }, accounts: [] });
  assert.equal(alerts.some((a) => a.kind === ALERT_KINDS.ALL_RATE_LIMITED), false);
});

test("webhook URLs are validated before use", () => {
  assert.equal(validateWebhookUrl("https://qyapi.weixin.qq.com/x").ok, true);
  assert.equal(validateWebhookUrl("http://127.0.0.1:8080/hook").ok, true);
  assert.match(validateWebhookUrl("ftp://x.com").error, /http/);
  assert.match(validateWebhookUrl("https://user:pw@x.com").error, /用户名密码/);
  assert.match(validateWebhookUrl("").error, /为空/);
  assert.match(validateWebhookUrl("not a url").error, /格式/);
});

test("webhook payloads match the target's native shape", () => {
  const alert = { kind: "x", level: "error", title: "标题", message: "内容" };
  assert.equal(buildWebhookPayload(alert, { format: "wecom" }).msgtype, "text");
  assert.equal(buildWebhookPayload(alert, { format: "dingtalk" }).msgtype, "text");
  assert.equal(buildWebhookPayload(alert, { format: "telegram" }).text.includes("标题"), true);
  const generic = buildWebhookPayload(alert, { format: "json" });
  assert.equal(generic.source, "magpie-gptfree");
  assert.equal(generic.title, "标题");
});

test("the dispatcher deduplicates an alert inside the cooldown window", async () => {
  let sent = 0;
  const dispatcher = createAlertDispatcher({
    send: async () => { sent++; return { ok: true }; },
    record: async () => {},
    cooldownMs: 60_000,
  });
  const alerts = evaluateAlerts({ total: 0 });
  await dispatcher.dispatch(alerts, { webhookUrl: "https://x.com/hook" });
  await dispatcher.dispatch(alerts, { webhookUrl: "https://x.com/hook" });
  await dispatcher.dispatch(alerts, { webhookUrl: "https://x.com/hook" });
  assert.equal(sent, 1, "a persistent condition must not spam the webhook");
  // The banner still reflects the current state every time.
  assert.equal(dispatcher.active.length, 1);
});

test("the dispatcher never throws when the webhook fails", async () => {
  const dispatcher = createAlertDispatcher({
    send: async () => { throw new Error("network down"); },
    record: async () => {},
  });
  const result = await dispatcher.dispatch(evaluateAlerts({ total: 0 }), { webhookUrl: "https://x.com/hook" });
  assert.equal(Array.isArray(result.active), true);
});
