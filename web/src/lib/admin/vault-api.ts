// Typed calls for the vault's passphrase and recovery key (R0.15). No call
// keeps a secret; createRecoveryKey hands the new key to the caller, which
// holds it in local state only.
import type { Api, ApiResult } from '../api';

type Proof = { passphrase: string } | { recoveryKey: string };

export const changePassphrase = (api: Api, proof: Proof, newPassphrase: string) =>
  api.send<undefined>('POST', '/api/vault/passphrase', { ...proof, newPassphrase });

/** cleaning: the database file still holds rows from before the last new data key. */
/** unseen: a new data key made a recovery key that nobody was shown; number is that data key's. */
const isStatus = (d: unknown): d is { exists: boolean; cleaning?: boolean; unseen?: boolean; number?: number } =>
  !!d && typeof d === 'object' && 'exists' in d && typeof d.exists === 'boolean';

export const recoveryStatus = (api: Api) => api.send('GET', '/api/vault/recovery-key', undefined, isStatus);

const keyForm = /^LRK1(-[0-9A-HJKMNP-TV-Z]{4}){14}$/;
const isKey = (d: unknown): d is { secret: string } =>
  !!d && typeof d === 'object' && 'secret' in d && typeof d.secret === 'string' && keyForm.test(d.secret);

export async function createRecoveryKey(api: Api, passphrase: string): Promise<ApiResult<string>> {
  const res = await api.send('POST', '/api/vault/recovery-key', { passphrase }, isKey);
  return res.ok ? { ...res, data: res.data.secret } : res;
}

export const revokeRecoveryKey = (api: Api, passphrase: string) =>
  api.send<undefined>('POST', '/api/vault/recovery-key/revoke', { passphrase });

/** What a new data key covered. recoveryKey is '' where there was none before. */
export interface Rekeyed {
  secrets: number;
  unreadable: number;
  backup: string;
  droppedKey: boolean;
  recoveryKey: string;
  /** The data key's number, for recoveryShown. */
  number: number;
}
const isRekeyed = (d: unknown): d is Rekeyed => {
  if (!d || typeof d !== 'object') return false;
  const v = d as Record<string, unknown>;
  return (
    Number.isInteger(v.secrets) && Number.isInteger(v.unreadable) && Number.isInteger(v.number) && typeof v.backup === 'string' && typeof v.droppedKey === 'boolean' &&
    typeof v.recoveryKey === 'string' && (v.recoveryKey === '' || keyForm.test(v.recoveryKey))
  );
};

const isRunning = (d: unknown): d is { running: true } => !!d && typeof d === 'object' && 'running' in d && d.running === true;

/** Tries to fetch the answer this often in a row before it says that the server is gone. */
const maxLost = 10;

/**
 * Encrypts everything stored again under a new data key, after a backup
 * (R0.17). It can take longer than a request may, so the answer, with the new
 * recovery key, is fetched once it is there; only this session gets it, once.
 */
export async function newDataKey(api: Api, passphrase: string, dropKey: boolean, alive: () => boolean = () => true, pause = 1000): Promise<ApiResult<Rekeyed>> {
  const known = (d: unknown): d is Rekeyed | { running: true } => isRekeyed(d) || isRunning(d);
  let res = await api.send('POST', '/api/vault/data-key', { passphrase, dropKey }, known);
  // An answer that was lost on the way may still wait on the server.
  let lost = res.ok || (res.status >= 400 && res.status < 500) ? 0 : 1;
  const first = res;
  // Nobody looks any more: the answer waits on the server and is not taken.
  while (alive() && (lost > 0 || (res.ok && 'running' in res.data))) {
    await new Promise((done) => setTimeout(done, pause));
    res = await api.send('POST', '/api/vault/data-key/result', {}, known);
    if (res.ok) lost = 0;
    else if (res.status === 404) return first.ok ? { ok: false, kind: 'error', status: 0, message: 'The answer of the server was lost.' } : first;
    else if (res.status >= 400 && res.status < 500) return 'code' in res && res.code ? res : { ok: false, kind: 'error', status: 0, message: res.message };
    else if (++lost > maxLost) break;
  }
  return res as ApiResult<Rekeyed>;
}

/** The answer of a new data key that still waits for this session, or null. */
export async function waitingDataKey(api: Api): Promise<Rekeyed | null> {
  const res = await api.send('POST', '/api/vault/data-key/result', {}, isRekeyed);
  return res.ok ? res.data : null;
}

/** Tells the server that the recovery key is on screen; until then it says that nobody has it. */
export async function recoveryShown(api: Api, number: number, pause = 2000) {
  for (let i = 0; i < 5; i++) {
    const res = await api.send('POST', '/api/vault/data-key/shown', { number });
    if (res.ok || (res.status >= 400 && res.status < 500)) return;
    // The database may be busy with its cleaning.
    await new Promise((done) => setTimeout(done, pause * (i + 1)));
  }
}
