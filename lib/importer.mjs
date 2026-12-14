import { readFile } from "node:fs/promises";
import { parseAccounts, safeAccountName, validateProxyUrl } from "./credentials.mjs";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { probeAccountImageQuota, verifyAccessToken } from "./codex-pool.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { defaultStatsFile } from "./pool-stats.mjs";
import { upsertPool, upsertPoolBatch } from "./pool-vault.mjs";

/**
 * How many accounts are authenticated at once. **Always 1.**
 *
 * Accounts are authenticated strictly one after another, on purpose. Parallel
 * sign-ins are what upstream's risk control keys on: several logins from one IP
 * within a second look like an automated attack, and the accounts get flagged
 * or the whole IP gets challenged. A faster import is worthless if it burns the
 * accounts.
 *
 * The "import gets slower as the pool grows" problem is NOT solved by
 * parallelism — that was O(N²) work per import (whole-file re-encryption and a
 * full provider re-sync after every single account). Those are fixed
 * independently, so a large pool no longer degrades throughput while every
 * account is still signed in one at a time.
 */
export const IMPORT_CONCURRENCY = 1;

/**
 * DSH-style HTTP authentication with a separate Magpie token pool.
 * No Codex CLI command, no browser launch, no DSH service dependency.
 */
export async function runBatch({
  file, consent = false, dryRun = false, proxy = "", skipInvalid = false,
  mode = "pool", onProgress = () => {}, signal,
  read = readFile, login = loginHTTPAccount,
  verifyToken = verifyAccessToken, savePool = upsertPool,
  savePoolBatch = upsertPoolBatch,
  checkQuota, statsFile, statsStore,
  concurrency = IMPORT_CONCURRENCY,
  /** Probe each account's image quota during import. Off by default: see below. */
  probeQuotaDuringImport = false,
} = {}) {
  if (!file || typeof file !== "string") throw new Error("请指定 TXT 文件的完整路径");
  if (mode !== "pool") throw new Error("已移除 Codex CLI 原生导入，请使用 GPT号池");
  const raw = await read(file, "utf8");
  const parsed = parseAccounts(raw);
  if (dryRun) {
    return {
      total: parsed.accounts.length, duplicates: parsed.duplicates,
      invalid: parsed.errors, added: 0, failed: [], mode,
      ready: parsed.accounts.map((a) => ({
        line: a.line, email: safeAccountName(a.email),
        has2FA: !!a.totp, kind: a.kind,
        tokenState: a.kind === "access_token" ? a.tokenState : undefined,
      })),
    };
  }
  if (!consent) throw new Error("导入真实账号前必须确认账号的使用授权");
  if (!parsed.accounts.length) throw new Error("TXT 中没有有效账号");
  if (parsed.errors.length && !skipInvalid) throw new Error("账号列表存在格式错误，请先检查导入预览");
  const proxyCheck = validateProxyUrl(proxy);
  if (proxyCheck.error) throw new Error(proxyCheck.error);
  const safeProxy = proxyCheck.proxy;

  // A caller-injected `savePool` (tests, embedders) keeps the old per-record
  // behaviour; only the real vault gets the batched path, which is the one that
  // re-encrypts the whole file on every write.
  const batchedSaves = savePool === upsertPool && typeof savePoolBatch === "function";
  const quotaChecker = checkQuota !== undefined
    ? checkQuota
    : (savePool === upsertPool && verifyToken === verifyAccessToken && login === loginHTTPAccount
      ? probeAccountImageQuota
      : null);
  const quotaTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (savePool === upsertPool ? { statsFile: defaultStatsFile() } : { statsFile: null });
  const result = {
    total: parsed.accounts.length, added: 0, reused: 0,
    mode, failed: [], duplicates: parsed.duplicates,
    invalid: skipInvalid ? parsed.errors.slice(0, 100).map(({ line, reason }) => ({ line, reason })) : [],
    formats: { standard: 0, mail_link: 0, access_token: 0 },
    tokenNeedsOAuth: 0,
  };

  /** Records admitted so far, written to the vault in one batch at the end. */
  const pendingRecords = [];
  /** Saved records whose quota still needs probing (only when opted in). */
  const quotaQueue = [];
  let lastFlush = Date.now();
  const FLUSH_EVERY_MS = 2000;

  async function flush() {
    if (!pendingRecords.length) return;
    const batch = pendingRecords.splice(0, pendingRecords.length);
    lastFlush = Date.now();
    if (batchedSaves) {
      await savePoolBatch(batch, {});
    } else {
      for (const record of batch) await savePool(record);
    }
  }

  /**
   * Authenticate one account and stage its record.
   *
   * Everything that decides admission (login + live model probe) runs here;
   * the quota probe does not, because it costs a whole extra Python spawn and
   * network round trip and does not affect whether the account is usable.
   */
  async function processAccount(account) {
    if (signal?.aborted) throw new Error("批量导入已取消");
    result.formats[account.kind]++;
    const safe = { email: safeAccountName(account.email), line: account.line };
    const slotMeta = { slotTag: accountSlotTag(account.email), accountLabel: formatAccountSlotLabel(account.email) };
    if (account.kind === "mail_link") {
      // Additional mailbox URL is format metadata, not fetched by the importer.
      onProgress({ state: "mail_link_ignored", ...safe });
    }
    try {
      if (account.kind === "access_token") {
        if (account.tokenState === "unexpired_unverified") {
          const probe = await verifyToken(account.accessToken, { expectedEmail: account.email, signal });
          if (probe.accepted) {
            const savedRecord = {
              email: account.email, password: account.password,
              totp: account.totp, accessToken: account.accessToken,
            };
            pendingRecords.push(savedRecord);
            result.added++;
            result.reused++;
            onProgress({ state: "token_reused", ...safe, ...slotMeta });
            if (probeQuotaDuringImport && typeof quotaChecker === "function") quotaQueue.push(savedRecord);
            return;
          }
        }
        result.tokenNeedsOAuth++;
        onProgress({
          state: account.tokenState === "expired" ? "token_expired" : "token_needs_oauth",
          ...safe,
        });
      }
      onProgress({ state: "authorizing", ...safe });
      // DSH Platform HTTP OAuth login, not Codex CLI PKCE or Playwright.
      const { tokens } = await login(account, { signal, proxy: safeProxy });
      // Platform and Codex tokens are not automatically interchangeable.
      // Only a live Codex model response is sufficient for admission.
      //
      // This probe is a security boundary, not a nicety: a Platform token that
      // cannot reach /codex/models must not be admitted, or the pool would hold
      // accounts that fail on every real request. It stays.
      const probe = await verifyToken(tokens.access, { expectedEmail: account.email, signal });
      if (!probe.accepted) throw new Error("DSH HTTP 登录成功，但 Platform Token 未通过 Magpie 模型访问验证");
      const savedRecord = {
        email: account.email, password: account.password,
        totp: account.totp, accessToken: tokens.access,
        // A freshly authenticated account is a Platform/HTTP login. Recording
        // this lets the GUI label it correctly and lets renewAccount know it has
        // a password to re-login with, instead of treating it as OAuth.
        authType: "http",
      };
      pendingRecords.push(savedRecord);
      result.added++;
      onProgress({ state: "added", ...safe, ...slotMeta });
      if (probeQuotaDuringImport && typeof quotaChecker === "function") quotaQueue.push(savedRecord);
    } catch (err) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      // Do not relay arbitrary upstream exceptions that may contain auth data.
      const message = String(err?.message || "");
      const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|Python 运行环境|虚拟环境|curl_cffi|MAGPIE_GPTFREE_PYTHON/.test(message);
      const reason = known ? message.slice(0, 180) :
        "后台 HTTP 授权失败；请检查账号、TOTP、网络或代理。不会自动打开登录网页";
      result.failed.push({ line: account.line, email: safeAccountName(account.email), reason });
      onProgress({ state: "failed", ...safe, reason });
    }
  }

  /**
   * Strictly sequential, in file order.
   *
   * `concurrency` is accepted for interface compatibility but never exceeds 1:
   * parallel sign-ins trip upstream risk control. What makes a large import
   * slow is not the serial order but the O(N²) work that used to happen per
   * account — the vault is now written once per batch and provider sync is
   * throttled, so throughput no longer degrades as the pool grows.
   */
  const limit = 1;
  try {
    for (const account of parsed.accounts) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      await processAccount(account);
      // Flush periodically so a long batch is crash-safe without paying one
      // full-vault rewrite per account.
      if (pendingRecords.length && Date.now() - lastFlush >= FLUSH_EVERY_MS) {
        await flush();
      }
    }
  } finally {
    // Persist whatever was admitted, even when the batch was cancelled midway:
    // those accounts really did authenticate and their tokens are worth keeping.
    await flush().catch(() => {});
  }

  // Quota probing runs after every account is stored, so it can never delay
  // admission. It is opt-in because it costs a full worker spawn per account.
  if (quotaQueue.length && typeof quotaChecker === "function") {
    // Also sequential: these requests carry the same access tokens and hit the
    // same upstream, so they are subject to the same risk-control budget.
    for (const record of quotaQueue) {
      if (signal?.aborted) break;
      await quotaChecker(record, {
        proxy: safeProxy, signal, ...quotaTarget, reauthenticate: null,
      }).catch(() => {});
    }
  }

  return result;
}
