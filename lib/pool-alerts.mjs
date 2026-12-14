/**
 * Alerts for conditions the user must act on.
 *
 * The pool can fail in ways that are invisible until someone opens the GUI:
 * every account rate-limited, tokens about to expire, renewals failing, the
 * whole pool quarantined. Before this module there was no way to find out
 * except by looking.
 *
 * Two delivery channels, both optional:
 *   - a webhook (WeCom / DingTalk / Telegram / generic JSON), and
 *   - an in-page banner, always available since it needs no configuration.
 *
 * Alerts are deduplicated per condition for a cooldown window so a persistent
 * problem does not spam the webhook on every check.
 */
import { recordEvent } from "./quota-sweep.mjs";

/** Conditions worth waking the user for. */
export const ALERT_KINDS = {
  POOL_EXHAUSTED: "pool_exhausted",
  ALL_RATE_LIMITED: "all_rate_limited",
  TOKENS_EXPIRING: "tokens_expiring",
  RENEWAL_FAILED: "renewal_failed",
  ACCOUNTS_QUARANTINED: "accounts_quarantined",
  PROVIDER_DISCONNECTED: "provider_disconnected",
};

/** Do not repeat the same alert within this window. */
export const ALERT_COOLDOWN_MS = 30 * 60 * 1000;

const LEVEL = {
  [ALERT_KINDS.POOL_EXHAUSTED]: "error",
  [ALERT_KINDS.ALL_RATE_LIMITED]: "error",
  [ALERT_KINDS.TOKENS_EXPIRING]: "warn",
  [ALERT_KINDS.RENEWAL_FAILED]: "error",
  [ALERT_KINDS.ACCOUNTS_QUARANTINED]: "warn",
  [ALERT_KINDS.PROVIDER_DISCONNECTED]: "warn",
};

const TITLE = {
  [ALERT_KINDS.POOL_EXHAUSTED]: "号池已空",
  [ALERT_KINDS.ALL_RATE_LIMITED]: "所有账号都被限流",
  [ALERT_KINDS.TOKENS_EXPIRING]: "账号即将过期",
  [ALERT_KINDS.RENEWAL_FAILED]: "自动续期失败",
  [ALERT_KINDS.ACCOUNTS_QUARANTINED]: "账号被暂停使用",
  [ALERT_KINDS.PROVIDER_DISCONNECTED]: "Magpie 供应商未连接",
};

/**
 * Decide which alerts are active right now.
 *
 * Pure: takes a snapshot of pool state and returns the list. Keeping the
 * decision separate from delivery makes it testable and lets the GUI reuse the
 * same conditions for its banner.
 */
export function evaluateAlerts({
  total = 0,
  quotaStats = null,
  accounts = [],
  renewal = null,
  providerConnected = null,
} = {}) {
  const out = [];
  const add = (kind, message, detail = {}) => {
    out.push({ kind, level: LEVEL[kind] || "warn", title: TITLE[kind] || "号池告警", message, ...detail });
  };

  if (total === 0) {
    add(ALERT_KINDS.POOL_EXHAUSTED, "号池里没有账号，生图和对话都无法使用。请导入账号。");
    return out;
  }

  const q = quotaStats || {};
  const limited = Number(q.limited || 0);
  const active = Number(q.active || 0);
  if (limited > 0 && active === 0 && limited >= total) {
    add(ALERT_KINDS.ALL_RATE_LIMITED, `全部 ${total} 个账号额度已用尽，需要等待额度恢复。`);
  }

  const quarantined = accounts.filter((a) => a?.quarantined);
  if (quarantined.length) {
    const names = quarantined.slice(0, 3).map((a) => a.email).join("、");
    add(
      ALERT_KINDS.ACCOUNTS_QUARANTINED,
      `${quarantined.length} 个账号连续失败已暂停使用：${names}${quarantined.length > 3 ? " 等" : ""}。请检查密码或重新授权。`,
      { accounts: quarantined.map((a) => a.email) },
    );
  }

  if (renewal && renewal.dueSoon > 0 && renewal.healthy === 0) {
    add(ALERT_KINDS.TOKENS_EXPIRING, `${renewal.dueSoon} 个账号将在 24 小时内过期，且没有其他可用账号。`);
  }
  if (renewal && renewal.broken > 0) {
    add(
      ALERT_KINDS.RENEWAL_FAILED,
      `${renewal.broken} 个账号无法自动续期（缺少密码或刷新令牌），需要重新授权。`,
      { accounts: (renewal.brokenAccounts || []).map((b) => b.email) },
    );
  }

  if (providerConnected === false && total > 0) {
    add(ALERT_KINDS.PROVIDER_DISCONNECTED, "账号在号池里，但没有同步到 Magpie Providers，界面上看不到这些账号。");
  }

  return out;
}

/** Normalise a webhook URL and reject anything unsafe. */
export function validateWebhookUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return { error: "Webhook 地址为空" };
  if (raw.length > 2048) return { error: "Webhook 地址过长" };
  let u;
  try { u = new URL(raw); } catch { return { error: "Webhook 地址格式不正确" }; }
  if (!["http:", "https:"].includes(u.protocol)) return { error: "Webhook 只支持 http/https" };
  if (u.username || u.password) return { error: "Webhook 地址不能包含用户名密码" };
  return { ok: true, url: u.toString() };
}

/**
 * Build the request body for a webhook.
 *
 * Generic JSON by default; WeCom and DingTalk both accept `{text}`-style
 * payloads, so those get their native shape to avoid a relay.
 */
export function buildWebhookPayload(alert, { format = "json" } = {}) {
  const text = `【${alert.title}】${alert.message}`;
  if (format === "wecom") return { msgtype: "text", text: { content: text } };
  if (format === "dingtalk") return { msgtype: "text", text: { content: text } };
  if (format === "telegram") return { text };
  return {
    source: "magpie-gptfree",
    level: alert.level,
    kind: alert.kind,
    title: alert.title,
    message: alert.message,
    at: new Date().toISOString(),
  };
}

/**
 * Deliver one alert to a webhook.
 *
 * Never throws: a failing webhook must not break a request or a sweep.
 */
export async function sendWebhook(alert, {
  url,
  format = "json",
  fetcher = fetch,
  timeoutMs = 8000,
} = {}) {
  const check = validateWebhookUrl(url);
  if (check.error) return { ok: false, error: check.error };
  try {
    const res = await fetcher(check.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(buildWebhookPayload(alert, { format })),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "error",
    });
    return { ok: res.ok, status: res.status };
  } catch (err) {
    return { ok: false, error: String(err?.message || err).slice(0, 180) };
  }
}

/**
 * Stateful dispatcher: deduplicates by kind, respects a cooldown, records what
 * was sent so the GUI can show history.
 */
export function createAlertDispatcher({
  send = sendWebhook,
  cooldownMs = ALERT_COOLDOWN_MS,
  now = () => Date.now(),
  record = recordEvent,
} = {}) {
  /** kind → timestamp of last delivery */
  const lastSent = new Map();
  let recent = [];

  return {
    /** Alerts suppressed by the cooldown, for the GUI to still display. */
    async dispatch(alerts, { webhookUrl = "", webhookFormat = "json" } = {}) {
      const t = now();
      const delivered = [];
      for (const alert of alerts) {
        const prev = lastSent.get(alert.kind) || 0;
        const cooled = t - prev < cooldownMs;
        if (!cooled && webhookUrl) {
          const res = await send(alert, { url: webhookUrl, format: webhookFormat }).catch(() => ({ ok: false }));
          lastSent.set(alert.kind, t);
          delivered.push({ ...alert, webhook: res });
          await record({
            event: "alert_sent",
            kind: alert.kind,
            level: alert.level,
            ok: res?.ok === true,
            status: res?.status ?? null,
          }).catch(() => {});
        } else if (!cooled) {
          lastSent.set(alert.kind, t);
        }
      }
      // The banner always reflects the current conditions, whether or not a
      // webhook was configured.
      recent = alerts.map((a) => ({ ...a, at: new Date(t).toISOString() }));
      return { delivered, active: recent };
    },
    /** Currently active alerts (for the banner). */
    get active() { return recent; },
    /** Clear cooldowns — used by tests and by "send test alert". */
    reset() { lastSent.clear(); recent = []; },
  };
}
