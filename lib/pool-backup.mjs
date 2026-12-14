/**
 * Portable pool backup and restore.
 *
 * The vault is encrypted with a machine-local key (`master.key`). That is good
 * for at-rest safety but terrible for portability: copying `pool.enc.json` to
 * another machine produces a file that cannot be decrypted, and losing the
 * directory loses every account with no way back.
 *
 * A backup is re-encrypted under a passphrase the user supplies, so one file is
 * enough to move or restore the pool. Format is a small versioned envelope with
 * scrypt-derived keys and AES-256-GCM, and the header records the parameters so
 * a future version can still read old backups.
 */
import { createCipheriv, createDecipheriv, randomBytes, scrypt as scryptCb } from "node:crypto";
import { promisify } from "node:util";
import { listPool, upsertPoolBatch } from "./pool-vault.mjs";

const scrypt = promisify(scryptCb);

export const BACKUP_FORMAT = "magpie-gptfree-backup-v1";
/** Minimum passphrase length. A backup holds every credential in the pool. */
export const MIN_PASSPHRASE = 8;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 32;

/** Reject weak or missing passphrases before doing any work. */
export function validatePassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE)
    return { error: `备份密码至少需要 ${MIN_PASSPHRASE} 个字符` };
  if (passphrase.length > 1024) return { error: "备份密码过长" };
  return { ok: true };
}

async function deriveKey(passphrase, salt) {
  return scrypt(passphrase, salt, KEY_LEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
}

/**
 * Build a backup envelope from the current pool.
 *
 * Returns a JSON-serialisable object; the caller decides where to put it. Only
 * the fields needed to restore are kept — no stats, no UI state.
 */
export async function createBackup({
  passphrase,
  read = listPool,
  now = new Date(),
} = {}) {
  const check = validatePassphrase(passphrase);
  if (check.error) throw new Error(check.error);

  const accounts = await read();
  if (!Array.isArray(accounts) || !accounts.length)
    throw new Error("号池为空，没有可备份的账号");

  const payload = JSON.stringify({
    accounts: accounts.map((a) => ({
      email: a.email,
      password: a.password || "",
      totp: a.totp || "",
      accessToken: a.accessToken || "",
      ...(a.refreshToken ? { refreshToken: a.refreshToken } : {}),
      ...(a.authType ? { authType: a.authType } : {}),
      ...(a.planType ? { planType: a.planType } : {}),
    })),
  });

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveKey(passphrase, salt);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);

  return {
    format: BACKUP_FORMAT,
    createdAt: now.toISOString(),
    count: accounts.length,
    kdf: { name: "scrypt", N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, salt: salt.toString("base64") },
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: ct.toString("base64"),
  };
}

/** Parse and validate an envelope without decrypting it. */
export function inspectBackup(raw) {
  let blob;
  try {
    blob = typeof raw === "string" ? JSON.parse(raw) : raw;
  } catch {
    return { error: "备份文件不是有效的 JSON" };
  }
  if (!blob || typeof blob !== "object") return { error: "备份文件内容无效" };
  if (blob.format !== BACKUP_FORMAT)
    return { error: `不支持的备份格式：${String(blob.format || "未知")}` };
  if (typeof blob.data !== "string" || typeof blob.iv !== "string" || typeof blob.tag !== "string")
    return { error: "备份文件缺少加密数据" };
  if (!blob.kdf || blob.kdf.name !== "scrypt" || typeof blob.kdf.salt !== "string")
    return { error: "备份文件缺少密钥派生参数" };
  return {
    ok: true,
    info: {
      createdAt: typeof blob.createdAt === "string" ? blob.createdAt : null,
      count: Number.isInteger(blob.count) ? blob.count : null,
    },
  };
}

/**
 * Decrypt a backup. Returns the account records; throws on a wrong passphrase
 * or a tampered file (GCM authenticates the ciphertext).
 */
export async function readBackup(raw, passphrase) {
  const parsed = inspectBackup(raw);
  if (parsed.error) throw new Error(parsed.error);
  const check = validatePassphrase(passphrase);
  if (check.error) throw new Error(check.error);

  const blob = typeof raw === "string" ? JSON.parse(raw) : raw;
  const salt = Buffer.from(blob.kdf.salt, "base64");
  const key = await deriveKey(passphrase, salt);
  let plaintext;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")), decipher.final(),
    ]).toString("utf8");
  } catch {
    // GCM cannot distinguish "wrong key" from "modified file"; both mean the
    // backup is unusable as given.
    throw new Error("备份解密失败：密码错误，或文件已被修改");
  }

  let parsedPayload;
  try {
    parsedPayload = JSON.parse(plaintext);
  } catch {
    throw new Error("备份内容无法解析");
  }
  if (!Array.isArray(parsedPayload?.accounts))
    throw new Error("备份内容缺少账号列表");
  return parsedPayload.accounts;
}

/**
 * Restore a backup into the vault.
 *
 * `mode: "merge"` keeps existing accounts and overwrites matching emails;
 * `mode: "replace"` swaps the pool for the backup contents.
 */
export async function restoreBackup(raw, passphrase, {
  mode = "merge",
  read = listPool,
  saveBatch = upsertPoolBatch,
} = {}) {
  const incoming = await readBackup(raw, passphrase);
  if (!incoming.length) throw new Error("备份中没有账号");
  if (mode === "replace") {
    await saveBatch(incoming, { replace: true });
    return { restored: incoming.length, mode };
  }
  await saveBatch(incoming);
  return { restored: incoming.length, mode: "merge" };
}
