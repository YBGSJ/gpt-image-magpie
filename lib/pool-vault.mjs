/**
 * Owner-local, encrypted token pool. The key stays in the owner's home
 * directory; it is NOT a hardware-backed OS keychain. A compromise of the
 * same OS user can read both files, so we never claim otherwise.
 *
 * Never persist id_token or refresh_token acquired by a Codex sign-in that
 * Magpie's native importer may rotate. Pool mode stores only access tokens
 * plus the owner-provided email/password/TOTP needed for browser reauth.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";

const NAME = "pool.enc.json";
const KEYFILE = "master.key";
const FORMAT = 1;
const MAX_RECORDS = 1000;

export function poolDir() {
  return resolve(process.env.MAGPIE_GPTFREE_HOME || join(homedir(), ".magpie-gptfree"));
}

async function machineKey(root) {
  const file = join(root, KEYFILE);
  try {
    await writeFile(file, randomBytes(32), { mode: 0o600, flag: "wx" });
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
  }
  const key = await readFile(file);
  if (key.length !== 32) throw new Error("本地号池加密密钥无效；拒绝读取凭证");
  try { await chmod(file, 0o600); } catch {}
  return key;
}

async function readUnlocked(root, key) {
  let file;
  try { file = await readFile(join(root, NAME), "utf8"); }
  catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
  let blob;
  try { blob = JSON.parse(file); }
  catch { throw new Error("本地号池数据文件无法解析"); }
  if (blob?.version !== FORMAT || typeof blob?.iv !== "string" ||
      typeof blob?.tag !== "string" || typeof blob?.data !== "string")
    throw new Error("本地号池数据文件格式无效");
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")), decipher.final(),
    ]);
    const records = JSON.parse(plaintext.toString("utf8"));
    if (!Array.isArray(records) || records.length > MAX_RECORDS)
      throw new Error("invalid size");
    return records;
  } catch {
    throw new Error("本地号池解密失败；检查当前系统用户/密钥及文件完整性");
  }
}

async function storeUnlocked(root, key, rows) {
  if (rows.length > MAX_RECORDS) throw new Error("号池账号数量超过 1000");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(rows), "utf8"), cipher.final(),
  ]);
  const blob = JSON.stringify({
    version: FORMAT, iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"), data: ct.toString("base64"),
  });
  const tmp = join(root, "." + NAME + "-" + randomBytes(8).toString("hex") + ".tmp");
  try {
    await writeFile(tmp, blob, { mode: 0o600, flag: "wx" });
    await rename(tmp, join(root, NAME));
    try { await chmod(join(root, NAME), 0o600); } catch {}
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

// The lock is advisory for this process; importing in more than one CLI
// simultaneously is not supported, and the README warns against it.
let pending = Promise.resolve();
async function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

export async function listPool({ root = poolDir() } = {}) {
  await mkdir(root, { recursive: true, mode: 0o700 });
  return readUnlocked(root, await machineKey(root));
}

function assertRecord(record) {
  if (!record || typeof record.email !== "string" ||
      typeof record.password !== "string" || typeof record.totp !== "string" ||
      typeof record.accessToken !== "string" || !record.accessToken)
    throw new Error("号池记录缺少账号凭证");
}

/**
 * Merge one incoming record over its stored counterpart.
 *
 * Keep the fields this module does not own. Browser-OAuth accounts are stored
 * with `refreshToken` / `authType` / `planType`, and `renewAccount()` needs that
 * refresh token to renew. This used to rebuild every record from five hard-coded
 * keys, so the refresh token was silently dropped on the first save: an OAuth
 * account renewed exactly once and then demanded a brand-new browser sign-in
 * forever, because the rotated token was already gone.
 */
function mergeRecord(existing, record) {
  const item = {
    ...existing,
    email: record.email.trim().toLowerCase(),
    password: record.password,
    totp: record.totp,
    accessToken: record.accessToken,
    updatedAt: new Date().toISOString(),
  };
  for (const key of ["refreshToken", "authType", "kind", "planType"]) {
    const value = record[key];
    if (typeof value === "string" && value) item[key] = value;
    else if (value === undefined && typeof existing[key] !== "string") delete item[key];
  }
  if (typeof item.refreshToken !== "string" || !item.refreshToken) delete item.refreshToken;
  // An explicit empty string means "this account no longer has one" (e.g. a
  // password login replacing an OAuth record), so honour it as a removal.
  if (typeof record.refreshToken === "string" && !record.refreshToken) delete item.refreshToken;
  return item;
}

export async function upsertPool(record, { root = poolDir() } = {}) {
  return exclusive(async () => {
    assertRecord(record);
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const email = record.email.trim().toLowerCase();
    const i = rows.findIndex((r) => r.email === email);
    const existing = i >= 0 && rows[i] && typeof rows[i] === "object" ? rows[i] : {};
    const item = mergeRecord(existing, record);
    if (i < 0) rows.push(item);
    else rows[i] = item;
    await storeUnlocked(root, key, rows);
    return { updated: i >= 0, total: rows.length };
  });
}

/**
 * Save many accounts in ONE decrypt + encrypt + write cycle.
 *
 * `upsertPool` per account re-reads, re-decrypts and re-encrypts the entire
 * vault for every record, so importing N accounts costs O(N) full-file crypto
 * operations and O(N²) bytes. Import is the one place this is called in a loop,
 * so it gets a batch entry point: the crypto and the write happen once.
 *
 * Records are merged with the same rules as `upsertPool`, so a batch save is
 * indistinguishable from a sequence of single saves.
 *
 * @returns {{added:number, updated:number, total:number}}
 */
export async function upsertPoolBatch(records, { root = poolDir(), replace = false } = {}) {
  if (!Array.isArray(records)) throw new Error("批量写入需要记录数组");
  if (!records.length) return { added: 0, updated: 0, total: (await listPool({ root })).length };
  for (const record of records) assertRecord(record);
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    // `replace` backs a restore: the incoming records become the whole pool.
    const rows = replace ? [] : await readUnlocked(root, key);
    const index = new Map();
    for (const [i, row] of rows.entries()) {
      if (typeof row?.email === "string") index.set(row.email.trim().toLowerCase(), i);
    }
    let added = 0, updated = 0;
    for (const record of records) {
      const email = record.email.trim().toLowerCase();
      const at = index.get(email);
      if (at === undefined) {
        rows.push(mergeRecord({}, record));
        index.set(email, rows.length - 1);
        added++;
      } else {
        rows[at] = mergeRecord(rows[at], record);
        updated++;
      }
    }
    await storeUnlocked(root, key, rows);
    return { added, updated, total: rows.length };
  });
}

export async function removePool(email, { root = poolDir() } = {}) {
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root), rows = await readUnlocked(root, key);
    const kept = rows.filter((r) => r.email !== String(email).trim().toLowerCase());
    if (kept.length !== rows.length) await storeUnlocked(root, key, kept);
    return { removed: rows.length - kept.length, total: kept.length };
  });
}
