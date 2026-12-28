// Typed calls for the credential profiles screen. No call keeps a secret:
// create and update send one and read back the profile without it, and
// reveal hands its answer to the caller, which holds it in local state only.
import type { Api, ApiResult } from '../api';
import type { Environment } from '../types';
import { enc } from '../workspace/api';

/** vnc holds a password for VNC endpoints only (R0.12); they are assigned in the endpoint, not in settings. */
export type Kind = 'ssh' | 'bmc' | 'vnc';
export type SecretType = 'password' | 'private_key';

export interface Profile {
  id: string;
  name: string;
  kind: Kind;
  secretType: SecretType;
  username: string;
  /** Written after the public key of a private key profile. */
  comment: string;
  createdAt: string | null;
  rotatedAt: string | null;
  /** The key keeps its own passphrase, asked for once per start. */
  keyLocked: boolean;
  /** Goes back with a change, so that it applies only to the login shown (0 when the server sent none). */
  revision: number;
  /** The login before the last change, while it can be put back; never its secret. */
  previous: { username: string; replacedAt: string; expiresAt: string } | null;
}

export interface UsageItem {
  id: string;
  name: string;
}

/** A host that logs in with a profile: its own, or one a folder names. */
export interface LoginHost extends UsageItem {
  inherited: boolean;
  environment: Environment | null;
}

export interface Usage {
  /** Every host that logs in with it, inherited or not; the first ones, and how many in all. */
  loginHosts: LoginHost[];
  loginTotal: number;
  folders: UsageItem[];
  hosts: UsageItem[];
  folderTotal: number;
  hostTotal: number;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isEnvironment = (v: unknown): v is Environment => v === 'prod' || v === 'staging' || v === 'lab';
const isStr = (v: unknown): v is string => typeof v === 'string';
const isTime = (v: unknown): v is string | null | undefined => v === null || v === undefined || isStr(v);

function profileOf(v: unknown): Profile | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name) || !isStr(v.username)) return null;
  if ((v.kind !== 'ssh' && v.kind !== 'bmc' && v.kind !== 'vnc') || (v.secretType !== 'password' && v.secretType !== 'private_key')) return null;
  if (!isTime(v.createdAt) || !isTime(v.rotatedAt)) return null;
  const old = v.previous;
  const previous =
    isObj(old) && isStr(old.username) && isStr(old.replacedAt) && isStr(old.expiresAt)
      ? { username: old.username, replacedAt: old.replacedAt, expiresAt: old.expiresAt }
      : null;
  // Only the listed fields are kept, whatever else a body carries.
  return {
    id: v.id,
    name: v.name,
    kind: v.kind,
    secretType: v.secretType,
    username: v.username,
    comment: isStr(v.comment) ? v.comment : '',
    createdAt: v.createdAt ?? null,
    rotatedAt: v.rotatedAt ?? null,
    keyLocked: v.keyLocked === true,
    revision: typeof v.revision === 'number' ? v.revision : 0,
    previous,
  };
}

const itemsOf = (v: unknown): UsageItem[] | null =>
  Array.isArray(v) && v.every((i) => isObj(i) && isStr(i.id) && isStr(i.name))
    ? (v as Obj[]).map((i) => ({ id: i.id as string, name: i.name as string }))
    : null;

function usageOf(v: unknown): Usage | null {
  if (!isObj(v) || typeof v.folderTotal !== 'number' || typeof v.hostTotal !== 'number') return null;
  const folders = itemsOf(v.folders);
  const hosts = itemsOf(v.hosts);
  const logins = itemsOf(v.loginHosts ?? []);
  if (!folders || !hosts || !logins) return null;
  const loginHosts = logins.map((h, i) => {
    const raw = (v.loginHosts as Obj[])[i];
    return { ...h, inherited: raw.inherited === true, environment: isEnvironment(raw.environment) ? raw.environment : null };
  });
  const loginTotal = typeof v.loginTotal === 'number' ? v.loginTotal : loginHosts.length;
  return { folders, hosts, folderTotal: v.folderTotal, hostTotal: v.hostTotal, loginHosts, loginTotal };
}

const single =
  <T>(of: (v: unknown) => T | null) =>
  (d: unknown): d is T =>
    of(d) !== null;

function mapped<T, U>(res: ApiResult<T>, f: (d: T) => U): ApiResult<U> {
  return res.ok ? { ...res, data: f(res.data) } : res;
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/credential-profiles`;
const one = (ws: string, id: string) => `${base(ws)}/${enc(id)}`;

export async function listProfiles(api: Api, ws: string): Promise<ApiResult<Profile[]>> {
  const ok = (d: unknown): d is { profiles: unknown[] } =>
    isObj(d) && Array.isArray(d.profiles) && d.profiles.every((p) => profileOf(p) !== null);
  return mapped(await api.send('GET', base(ws), undefined, ok), (d) => d.profiles.map((p) => profileOf(p)!));
}

export interface NewProfile {
  name: string;
  kind: Kind;
  secretType: SecretType;
  username: string;
  /** Empty when the server generates the key. */
  secret?: string;
  /** Of a key file that has one; keepLocked stores the file still locked with it. */
  passphrase?: string;
  keepLocked?: boolean;
  generate?: Generate;
  comment?: string;
}

export type Generate = 'ed25519' | 'rsa3072' | 'rsa4096';

export async function createProfile(api: Api, ws: string, input: NewProfile) {
  return mapped(await api.send('POST', base(ws), input, single(profileOf)), (d) => profileOf(d)!);
}

/** Changes the fields given; a secret replaces the stored one. */
export async function updateProfile(
  api: Api,
  ws: string,
  id: string,
  change: { name?: string; username?: string; secret?: string; passphrase?: string; keepLocked?: boolean; comment?: string; revision?: number },
) {
  return mapped(await api.send('PATCH', one(ws, id), change, single(profileOf)), (d) => profileOf(d)!);
}

/** Puts back the login before the last change; the one it replaces can be put back in turn. */
export async function restoreProfile(api: Api, ws: string, id: string, revision: number) {
  return mapped(await api.send('POST', `${one(ws, id)}/restore`, { revision }, single(profileOf)), (d) => profileOf(d)!);
}

/** Deletes the kept earlier login at once. */
export function forgetPrevious(api: Api, ws: string, id: string, revision: number) {
  return api.send<undefined>('POST', `${one(ws, id)}/forget-previous`, { revision });
}

export function deleteProfile(api: Api, ws: string, id: string) {
  return api.send<undefined>('DELETE', one(ws, id));
}

export async function profileUsage(api: Api, ws: string, id: string) {
  return mapped(await api.send('GET', `${one(ws, id)}/usage`, undefined, single(usageOf)), (d) => usageOf(d)!);
}

/** The authorized_keys line of a key profile; audited as credential.public_key. */
export async function publicKey(api: Api, ws: string, id: string): Promise<ApiResult<string>> {
  const ok = (d: unknown): d is { publicKey: string } => isObj(d) && isStr(d.publicKey);
  return mapped(await api.send('POST', `${one(ws, id)}/public-key`, {}, ok), (d) => d.publicKey);
}

/** What a key file shows before it is stored. */
export interface KeyFile {
  type: string;
  bits: number;
  fingerprint: string;
  comment: string;
  /** The file has a passphrase. */
  locked: boolean;
}

/** Reads a key file on the server and stores nothing. */
export async function inspectKey(api: Api, ws: string, secret: string): Promise<ApiResult<KeyFile>> {
  const ok = (d: unknown): d is KeyFile =>
    isObj(d) && isStr(d.type) && typeof d.bits === 'number' && isStr(d.fingerprint) && isStr(d.comment) && typeof d.locked === 'boolean';
  return mapped(await api.send('POST', `${base(ws)}/inspect-key`, { secret }, ok), (d) => ({
    type: d.type,
    bits: d.bits,
    fingerprint: d.fingerprint,
    comment: d.comment,
    locked: d.locked,
  }));
}

const hostBase = (ws: string, host: string) => `/api/workspaces/${enc(ws)}/hosts/${enc(host)}`;

/** Opens the stored key a host needs with its passphrase, until the app closes, is locked or the user logs out. */
export const openKey = (api: Api, ws: string, host: string, profileId: string, passphrase: string) =>
  api.send<undefined>('POST', `${hostBase(ws, host)}/ssh-key/open`, { profileId, passphrase });

/** Keeps the password that a server wants after the key, until the app closes, is locked or the user logs out. */
export const holdPassword = (api: Api, ws: string, host: string, endpoint: string, profileId: string, password: string) =>
  api.send<undefined>('POST', `${hostBase(ws, host)}/endpoints/${enc(endpoint)}/ssh-password`, { profileId, password });

export interface TypedLogin {
  username: string;
  secretType: SecretType;
  secret: string;
  passphrase?: string;
  /** What the server wants after the key. */
  password?: string;
}

/** Hands over a login for one connection; the answer is the ticket that connection names. */
export async function typedLogin(api: Api, ws: string, host: string, endpoint: string, login: TypedLogin): Promise<ApiResult<string>> {
  const ok = (d: unknown): d is { ticket: string } => isObj(d) && isStr(d.ticket) && /^[A-Za-z0-9_-]{43}$/.test(d.ticket);
  return mapped(await api.send('POST', `${hostBase(ws, host)}/endpoints/${enc(endpoint)}/typed-login`, login, ok), (d) => d.ticket);
}

const methods = ['passphrase', 'password', 'password_code', 'directory', 'directory_code', 'provider', 'none'] as const;
export type ConfirmMethod = (typeof methods)[number];

/** How the server asks the user to prove again who they are before a reveal or an encrypted backup. */
export interface Confirm {
  method: ConfirmMethod;
  providerName: string;
  message: string;
}

/** The proof sent along; empty relies on a confirmation of the last 5 minutes. */
export type Proof = { passphrase?: string; password?: string; code?: string };

/** The confirmation a refusal asks for, or null. */
export function confirmOf(v: unknown): Confirm | null {
  if (!isObj(v) || v.code !== 'confirm_required' || !methods.includes(v.method as ConfirmMethod)) return null;
  const providerName = isStr(v.providerName) ? v.providerName.slice(0, 100) : '';
  return { method: v.method as ConfirmMethod, providerName, message: isStr(v.error) ? v.error.slice(0, 300) : '' };
}

/**
 * The profile's secret; audited by the server as credential.reveal (T15).
 * A refusal that asks for a confirmation says which one in confirm.
 */
export async function revealSecret(
  api: Api,
  ws: string,
  id: string,
  proof: Proof = {},
): Promise<ApiResult<string> & { confirm?: Confirm }> {
  const res = await api.sendExplained(`${one(ws, id)}/reveal`, proof);
  if (!res.ok) {
    const confirm = res.status === 403 ? confirmOf(res.body) : null;
    return confirm ? { ...res, confirm } : res;
  }
  const d = res.data;
  if (!isObj(d) || !isStr(d.secret)) return { ok: false, kind: 'error', status: res.status, message: badAnswer };
  return { ok: true, status: res.status, data: d.secret };
}

const badAnswer = 'The server sent an answer that cannot be used.';

/**
 * Where to confirm at the sign-in provider; only an https address is
 * accepted. purpose decides the page the provider comes back to.
 */
export async function confirmAtProvider(api: Api, purpose?: 'backup' | 'address'): Promise<ApiResult<string>> {
  const ok = (d: unknown): d is { url: string } => isObj(d) && isStr(d.url);
  const res = await api.send('POST', '/api/confirm/provider', purpose ? { for: purpose } : {}, ok);
  if (!res.ok) return res;
  try {
    if (new URL(res.data.url).protocol !== 'https:') throw new Error('not https');
  } catch {
    return { ok: false, kind: 'error', status: res.status, message: 'The server sent a sign-in address that cannot be used.' };
  }
  return mapped(res, (d) => d.url);
}
