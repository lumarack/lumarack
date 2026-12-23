// Typed calls for single sign-on (T10.3c). The provider list is public; the
// link calls need a session. The identity and name shown for a pending link
// come from the identity provider's verified token and are shown as text
// only. Nothing here stores a password or a token.
import type { Api, ApiResult } from '../api';

export interface SsoProvider {
  id: string;
  name: string;
}

export interface PendingLink {
  provider: string;
  providerName: string;
  subject: string;
  name: string;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

/** The server's provider ID shape (T10.3 decision 6); it ends up in a URL path. */
const idPattern = /^[a-z0-9-]{1,32}$/;

function providerOf(v: unknown): SsoProvider | null {
  if (!isObj(v) || typeof v.id !== 'string' || typeof v.name !== 'string') return null;
  if (!idPattern.test(v.id) || v.name.length === 0 || v.name.length > 100) return null;
  return { id: v.id, name: v.name };
}

const isList = (data: unknown): data is { providers: unknown[] } => isObj(data) && Array.isArray(data.providers);

/** The configured providers; an empty list when none or when the list cannot be read. */
export async function listProviders(api: Api): Promise<SsoProvider[]> {
  const res = await api.send('GET', '/api/auth/oidc/providers', undefined, isList);
  if (!res.ok) return [];
  return res.data.providers.map(providerOf).filter((p): p is SsoProvider => p !== null).slice(0, 4);
}

const isDirectory = (d: unknown): d is { enabled: boolean; name: string } =>
  isObj(d) && typeof d.enabled === 'boolean' && typeof d.name === 'string' && d.name.length <= 200;

/** The name of the LDAP directory users can sign in with; empty when there is none. */
export async function directoryName(api: Api): Promise<string> {
  const res = await api.send('GET', '/api/auth/directory', undefined, isDirectory);
  return res.ok && res.data.enabled ? res.data.name : '';
}

/** The provider ID of accounts linked to the directory. */
export const directoryProvider = 'directory';

/** Links the caller's own account to their directory account, whose password they give. */
export const linkDirectory = (api: Api, password: string, code: string | undefined, username: string, directoryPassword: string) =>
  api.send('POST', '/api/auth/directory/link', code === undefined ? { password, username, directoryPassword } : { password, code, username, directoryPassword });

/** The path a sign-in button navigates to. */
export const startPath = (p: SsoProvider) => `/auth/oidc/${p.id}/start`;

const isUrl = (data: unknown): data is { url: string } => isObj(data) && typeof data.url === 'string';

/**
 * Starts link mode after re-checking the password and, for a user with
 * two-factor login, a code or recovery code. The answer is the provider's
 * authorization URL; only an https URL is accepted.
 */
export async function startLink(api: Api, provider: string, password: string, code?: string): Promise<ApiResult<{ url: string }>> {
  if (!idPattern.test(provider)) throw new Error('startLink: bad provider');
  const body = code === undefined ? { password } : { password, code };
  const res = await api.send('POST', `/api/auth/oidc/${provider}/link`, body, isUrl);
  if (!res.ok) return res;
  try {
    if (new URL(res.data.url).protocol !== 'https:') throw new Error('not https');
  } catch {
    return { ok: false, kind: 'error', status: res.status, message: 'The server sent a sign-in address that cannot be used.' };
  }
  return res;
}

function pendingOf(v: unknown): v is PendingLink {
  return (
    isObj(v) &&
    typeof v.provider === 'string' &&
    typeof v.providerName === 'string' &&
    typeof v.subject === 'string' &&
    typeof v.name === 'string' &&
    v.subject.length <= 255 &&
    v.name.length <= 255
  );
}

/** The identity waiting for confirmation; a 404 means none is. */
export function pendingLink(api: Api): Promise<ApiResult<PendingLink>> {
  return api.send('GET', '/api/auth/oidc/link/pending', undefined, pendingOf);
}

export function confirmLink(api: Api): Promise<ApiResult<undefined>> {
  return api.send('POST', '/api/auth/oidc/link/confirm', {});
}

// Admin: the users list, lifecycle and the password policy (T10.3a routes).

export interface AdminUser {
  id: string;
  username: string;
  instanceAdmin: boolean;
  /** The groups that make the user an instance admin, apart from the right given by hand. */
  adminGroups: string[];
  disabled: boolean;
  hasPassword: boolean;
  identity: { provider: string; subject: string } | null;
  totpEnabled: boolean;
}

function userOf(v: unknown): AdminUser | null {
  if (!isObj(v)) return null;
  const { id, username, instanceAdmin, disabled, hasPassword, identity } = v;
  if (typeof id !== 'string' || typeof username !== 'string') return null;
  if (typeof instanceAdmin !== 'boolean' || typeof disabled !== 'boolean' || typeof hasPassword !== 'boolean') return null;
  let ident: AdminUser['identity'] = null;
  if (identity !== null && identity !== undefined) {
    if (!isObj(identity) || typeof identity.provider !== 'string' || typeof identity.subject !== 'string') return null;
    ident = { provider: identity.provider, subject: identity.subject };
  }
  const adminGroups = Array.isArray(v.adminGroups) ? v.adminGroups.filter((g): g is string => typeof g === 'string') : [];
  return { id, username, instanceAdmin, adminGroups, disabled, hasPassword, identity: ident, totpEnabled: v.totpEnabled === true };
}

const isUsers = (data: unknown): data is { users: unknown[] } => isObj(data) && Array.isArray(data.users);

export async function listUsers(api: Api): Promise<ApiResult<AdminUser[]>> {
  const res = await api.send('GET', '/api/admin/users', undefined, isUsers);
  if (!res.ok) return res;
  return { ...res, data: res.data.users.map(userOf).filter((u): u is AdminUser => u !== null) };
}

const userPath = (id: string) => `/api/admin/users/${encodeURIComponent(id)}`;

export const setDisabled = (api: Api, id: string, disabled: boolean) => api.send('PUT', `${userPath(id)}/disabled`, { disabled });

export const linkIdentity = (api: Api, id: string, provider: string, subject: string, ssoOnly: boolean) =>
  api.send('PUT', `${userPath(id)}/identity`, { provider, subject, ssoOnly });

export const unlinkIdentity = (api: Api, id: string) => api.send('DELETE', `${userPath(id)}/identity`);

/** A new or reset account and its one-time password, which the server sends only this once. */
export interface OneTimePassword {
  username: string;
  password: string;
}

const isOneTime = (data: unknown): data is { user: unknown; password: string } =>
  isObj(data) && typeof data.password === 'string' && data.password !== '' && data.password.length <= 256 && userOf(data.user) !== null;

async function oneTime(api: Api, path: string, body: unknown): Promise<ApiResult<OneTimePassword>> {
  const res = await api.send('POST', path, body, isOneTime);
  return res.ok ? { ...res, data: { username: userOf(res.data.user)!.username, password: res.data.password } } : res;
}

export const createUser = (api: Api, username: string) => oneTime(api, '/api/admin/users', { username });

/** Ends the user's sessions; they must change the one-time password at sign-in. */
export const resetPassword = (api: Api, id: string) => oneTime(api, `${userPath(id)}/reset-password`, {});

/** Removing instance admin rights ends the user's sessions. */
export const setInstanceAdmin = (api: Api, id: string, instanceAdmin: boolean) =>
  api.send('PUT', `${userPath(id)}/instance-admin`, { instanceAdmin });

/** Removes another user's second factor and ends their sessions (T1.8). */
export const resetTotp = (api: Api, id: string) => api.send('DELETE', `${userPath(id)}/totp`);

export type PasswordLogin = 'all' | 'admins_only';

const isPolicy = (data: unknown): data is { mode: PasswordLogin } => isObj(data) && (data.mode === 'all' || data.mode === 'admins_only');

export async function getPasswordLogin(api: Api): Promise<ApiResult<PasswordLogin>> {
  const res = await api.send('GET', '/api/admin/password-login', undefined, isPolicy);
  return res.ok ? { ...res, data: res.data.mode } : res;
}

export async function setPasswordLogin(api: Api, mode: PasswordLogin): Promise<ApiResult<PasswordLogin>> {
  const res = await api.send('PUT', '/api/admin/password-login', { mode }, isPolicy);
  return res.ok ? { ...res, data: res.data.mode } : res;
}
