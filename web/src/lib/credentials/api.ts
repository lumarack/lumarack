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
  change: { name?: string; username?: string; secret?: string; comment?: string; revision?: number },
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

/** The profile's secret; audited by the server as credential.reveal (T15). */
export async function revealSecret(api: Api, ws: string, id: string): Promise<ApiResult<string>> {
  const ok = (d: unknown): d is { secret: string } => isObj(d) && isStr(d.secret);
  return mapped(await api.send('POST', `${one(ws, id)}/reveal`, {}, ok), (d) => d.secret);
}
