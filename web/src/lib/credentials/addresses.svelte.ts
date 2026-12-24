// Where saved passwords may go (R0.17, T211): the addresses that wait until an
// admin confirms them.
import { errorText, type Api, type ApiResult } from '../api';
import { enc } from '../workspace/api';
import { confirmOf, type Confirm, type Proof } from './api';

export interface LoginAddress {
  hostId: string;
  hostName: string;
  endpointId: string;
  kind: string;
  profileId: string;
  profileName: string;
  username: string;
  address: string;
  port: number;
  key: string;
}

const strings = ['hostId', 'hostName', 'endpointId', 'kind', 'profileId', 'profileName', 'username', 'address', 'key'] as const;
const isAddress = (v: unknown): v is LoginAddress =>
  typeof v === 'object' && v !== null && strings.every((k) => typeof (v as Record<string, unknown>)[k] === 'string') && Number.isInteger((v as LoginAddress).port);
const isList = (d: unknown): d is { addresses: LoginAddress[]; more: boolean } =>
  typeof d === 'object' && d !== null && Array.isArray((d as { addresses?: unknown }).addresses) && (d as { addresses: unknown[] }).addresses.every(isAddress);

const base = (ws: string) => `/api/workspaces/${enc(ws)}/login-addresses`;

export const waitingAddresses = (api: Api, ws: string, hostId = '') =>
  api.send('GET', base(ws) + (hostId ? `?host=${enc(hostId)}` : ''), undefined, isList);

/** Confirms what the user saw. A refusal that asks for a proof says which one. */
export async function confirmAddresses(api: Api, ws: string, addresses: LoginAddress[], proof: Proof): Promise<{ ok: true } | { ok: false; confirm?: Confirm; message: string; code?: string }> {
  const res: ApiResult<unknown> & { body?: unknown } = await api.sendExplained(`${base(ws)}/confirm`, { addresses, proof });
  if (res.ok) return { ok: true };
  const confirm = res.status === 403 ? confirmOf(res.body) : null;
  return { ok: false, confirm: confirm ?? undefined, message: errorText(res), code: res.kind === 'error' ? res.code : undefined };
}

/** Counts the changes after which another address may wait, such as a confirmed key. */
export const addressChanges = $state({ n: 0, hostId: '' });
export function addressesChanged(hostId: string) {
  addressChanges.hostId = hostId;
  addressChanges.n++;
}
