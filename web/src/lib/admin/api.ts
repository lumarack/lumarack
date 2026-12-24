// Typed calls for the Backups section of the admin page (T6.1e). Only
// instance admins reach these routes; the server decides every call. The
// export passphrase is sent once in the create request and never kept,
// stored or logged here (T10).
import type { Api, ApiResult } from '../api';
import { confirmOf, type Confirm, type Proof } from '../credentials/api';

export type BackupKind = 'db' | 'encrypted';
export type BackupReason = 'manual' | 'pre_migration';

export interface Backup {
  name: string;
  kind: BackupKind;
  reason: BackupReason;
  size: number;
  createdAt: string;
}

/** The server's own backup names (T6.1 Decision 6); anything else is dropped. */
const names: Record<BackupKind, RegExp> = {
  db: /^(lumarack-\d{8}T\d{6}Z-v\d{4}|pre-migrate-v\d{4}-to-v\d{4}-\d{8}T\d{6}Z)\.db$/,
  encrypted: /^lumarack-\d{8}T\d{6}Z-v\d{4}\.lrbk$/,
};

/** The export passphrase's bounds (T6.1 Decision 5): at least 16 characters, at most 1,024 bytes. */
export const minPassphraseChars = 16;
export const maxPassphraseBytes = 1024;

/** Why the export passphrase cannot be used yet; '' when it can. */
export function passphraseProblem(passphrase: string, again: string): string {
  const chars = [...passphrase].length;
  if (chars < minPassphraseChars) return `Use at least ${minPassphraseChars} characters (${chars} so far).`;
  if (new TextEncoder().encode(passphrase).length > maxPassphraseBytes) return `Use at most ${maxPassphraseBytes} bytes.`;
  if (passphrase !== again) return 'The passphrases do not match.';
  return '';
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

function backupOf(v: unknown): Backup | null {
  if (!isObj(v)) return null;
  const { name, kind, reason, size, created_at: createdAt } = v;
  if (kind !== 'db' && kind !== 'encrypted') return null;
  if (typeof name !== 'string' || !names[kind].test(name)) return null;
  if (reason !== 'manual' && reason !== 'pre_migration') return null;
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return null;
  if (typeof createdAt !== 'string' || Number.isNaN(Date.parse(createdAt))) return null;
  return { name, kind, reason, size, createdAt };
}

const isList = (data: unknown): data is { backups: unknown[] } => isObj(data) && Array.isArray(data.backups);
const isEntry = (data: unknown): data is Obj => backupOf(data) !== null;

/** The backups on the server's disk, newest first. */
export async function listBackups(api: Api): Promise<ApiResult<Backup[]>> {
  const res = await api.send('GET', '/api/admin/backups', undefined, isList);
  if (!res.ok) return res;
  const out = res.data.backups.map(backupOf).filter((b): b is Backup => b !== null);
  out.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return { ...res, data: out };
}

/** A plain database backup on the server's disk; it is never downloadable. */
export async function createDBBackup(api: Api): Promise<ApiResult<Backup>> {
  const res = await api.send('POST', '/api/admin/backups', { kind: 'db' }, isEntry);
  return res.ok ? { ...res, data: backupOf(res.data)! } : res;
}

/**
 * An encrypted backup sealed under the export passphrase. It holds every
 * stored credential, so the server may ask who the user is first (T189);
 * confirm then says how.
 */
export async function createEncryptedBackup(
  api: Api,
  passphrase: string,
  proof?: Proof,
): Promise<ApiResult<Backup> & { confirm?: Confirm }> {
  const res = await api.sendExplained('/api/admin/backups', { kind: 'encrypted', passphrase, ...(proof && { confirm: proof }) });
  if (!res.ok) {
    const confirm = res.status === 403 ? confirmOf(res.body) : null;
    return confirm ? { ...res, confirm } : res;
  }
  const backup = isEntry(res.data) ? backupOf(res.data) : null;
  if (!backup) return { ok: false, kind: 'error', status: res.status, message: 'The server sent an answer that cannot be used.' };
  return { ok: true, status: res.status, data: backup };
}

/** The same-origin download URL of an encrypted backup; null for anything else, so a .db never gets a link. */
export function backupHref(b: Backup): string | null {
  if (b.kind !== 'encrypted' || !names.encrypted.test(b.name)) return null;
  return `/api/admin/backups/${encodeURIComponent(b.name)}`;
}
