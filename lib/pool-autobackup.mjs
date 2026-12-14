/**
 * Rotating automatic backups.
 *
 * A passphrase-encrypted backup (see pool-backup.mjs) is the portable kind, but
 * it needs the user present. These are unattended: written on a schedule,
 * encrypted with the same machine key the vault uses, and kept in a ring so a
 * corrupted vault can always be rolled back to a recent good copy.
 *
 * They protect against the vault file being damaged or accidentally deleted —
 * not against losing the machine, which is what a passphrase backup is for.
 */
import { copyFile, mkdir, readdir, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { poolDir } from "./pool-vault.mjs";

export const BACKUP_DIR = "backups";
export const VAULT_FILE = "pool.enc.json";
export const DEFAULT_KEEP = 7;

/** Directory holding automatic backups. */
export function backupDir(root = poolDir()) {
  return join(root, BACKUP_DIR);
}

/**
 * Copy the vault aside, then trim the ring to `keep` newest files.
 *
 * Cheap: one file copy. The vault is already encrypted with the machine key, so
 * a backup is a byte-for-byte copy and cannot leak anything the vault does not
 * already contain.
 */
export async function rotateBackup({
  root = poolDir(),
  keep = DEFAULT_KEEP,
  now = new Date(),
} = {}) {
  const dir = backupDir(root);
  const src = join(root, VAULT_FILE);
  try {
    await stat(src);
  } catch {
    // No vault yet: nothing to protect.
    return { skipped: true, reason: "no_vault" };
  }
  await mkdir(dir, { recursive: true, mode: 0o700 });

  const stamp = now.toISOString().replace(/[:.]/g, "-");
  const dest = join(dir, `pool-${stamp}.enc.json`);
  await copyFile(src, dest);
  await trimBackups({ root, keep });
  return { created: dest, keep };
}

/** Keep only the `keep` newest backups. */
export async function trimBackups({ root = poolDir(), keep = DEFAULT_KEEP } = {}) {
  const dir = backupDir(root);
  let names;
  try {
    names = await readdir(dir);
  } catch {
    return { removed: 0, kept: 0 };
  }
  const files = names
    .filter((n) => n.startsWith("pool-") && n.endsWith(".enc.json"))
    .sort(); // ISO timestamps sort lexicographically == chronologically
  const excess = files.length - Math.max(1, keep);
  let removed = 0;
  for (let i = 0; i < excess; i++) {
    await rm(join(dir, files[i]), { force: true }).catch(() => {});
    removed++;
  }
  return { removed, kept: files.length - removed };
}

/** Backups on disk, newest first. */
export async function listBackups({ root = poolDir() } = {}) {
  const dir = backupDir(root);
  let names;
  try {
    names = await readdir(dir);
  } catch {
    return [];
  }
  const out = [];
  for (const name of names.filter((n) => n.startsWith("pool-") && n.endsWith(".enc.json"))) {
    try {
      const info = await stat(join(dir, name));
      out.push({ name, size: info.size, at: info.mtime.toISOString() });
    } catch {}
  }
  return out.sort((a, b) => (a.name < b.name ? 1 : -1));
}
