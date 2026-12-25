// Typed calls for the vault's passphrase and recovery key (R0.15). No call
// keeps a secret; createRecoveryKey hands the new key to the caller, which
// holds it in local state only.
import type { Api, ApiResult } from '../api';

type Proof = { passphrase: string } | { recoveryKey: string };

export const changePassphrase = (api: Api, proof: Proof, newPassphrase: string) =>
  api.send<undefined>('POST', '/api/vault/passphrase', { ...proof, newPassphrase });

const isStatus = (d: unknown): d is { exists: boolean } =>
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
}
const isRekeyed = (d: unknown): d is Rekeyed => {
  if (!d || typeof d !== 'object') return false;
  const v = d as Record<string, unknown>;
  return (
    Number.isInteger(v.secrets) && Number.isInteger(v.unreadable) && typeof v.backup === 'string' && typeof v.droppedKey === 'boolean' &&
    typeof v.recoveryKey === 'string' && (v.recoveryKey === '' || keyForm.test(v.recoveryKey))
  );
};

/** Encrypts everything stored again under a new data key, after a backup (R0.17). */
export const newDataKey = (api: Api, passphrase: string, dropKey: boolean) =>
  api.send('POST', '/api/vault/data-key', { passphrase, dropKey }, isRekeyed);
