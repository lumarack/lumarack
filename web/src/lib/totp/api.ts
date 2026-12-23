// Typed calls for two-factor login (T1.8b) other than the login itself and
// the enrolment confirmation, which change the session and live in Api.
// Secrets, codes and passwords are sent once in a request body and never
// stored, logged or put in a URL.
import { isRecoveryCodes, type Api, type ApiResult } from '../api';

export interface TotpStatus {
  enabled: boolean;
  /** False for an account without a password or with enrolment off. */
  available: boolean;
  /** The password asked for is the LDAP directory's, the only one the account has. */
  directoryPassword?: boolean;
  recoveryCodesLeft: number;
  /** The caller's workspaces that require two-factor login. */
  requiredBy: { id: string; name: string }[];
}

export interface Enrolment {
  /** The key in base32, for typing into the app. */
  secret: string;
  /** The otpauth URI the QR code carries. */
  uri: string;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function isStatus(data: unknown): data is TotpStatus {
  return (
    isObj(data) &&
    typeof data.enabled === 'boolean' &&
    typeof data.available === 'boolean' &&
    Number.isInteger(data.recoveryCodesLeft) &&
    Array.isArray(data.requiredBy) &&
    data.requiredBy.every((w) => isObj(w) && typeof w.id === 'string' && typeof w.name === 'string')
  );
}

function isEnrolment(data: unknown): data is Enrolment {
  return (
    isObj(data) &&
    typeof data.secret === 'string' &&
    /^[A-Z2-7]{16,128}$/.test(data.secret) &&
    typeof data.uri === 'string' &&
    data.uri.length <= 512 &&
    data.uri.startsWith('otpauth://totp/')
  );
}

export const totpStatus = (api: Api) => api.send('GET', '/api/totp', undefined, isStatus);

export const enrolTotp = (api: Api, password: string) => api.send('POST', '/api/totp/enrol', { password }, isEnrolment);

export const disableTotp = (api: Api, password: string, code: string) => api.send('POST', '/api/totp/disable', { password, code });

export const newRecoveryCodes = (api: Api, password: string, code: string) =>
  api.send('POST', '/api/totp/recovery-codes', { password, code }, isRecoveryCodes);

const isRequired = (data: unknown): data is { required: boolean } => isObj(data) && typeof data.required === 'boolean';

/** The requirement routes: a workspace admin's, or an instance admin's for any workspace. */
export type RequireRoute = 'workspace' | 'admin';

function requirePath(route: RequireRoute, id: string): string {
  if (id === '' || id === '.' || id === '..') throw new Error('not a valid ID');
  const base = route === 'admin' ? '/api/admin/workspaces/' : '/api/workspaces/';
  return `${base}${encodeURIComponent(id)}/require-totp`;
}

async function required(res: Promise<ApiResult<{ required: boolean }>>): Promise<ApiResult<boolean>> {
  const r = await res;
  return r.ok ? { ...r, data: r.data.required } : r;
}

export const getRequireTotp = (api: Api, route: RequireRoute, id: string) =>
  required(api.send('GET', requirePath(route, id), undefined, isRequired));

export const setRequireTotp = (api: Api, route: RequireRoute, id: string, on: boolean) =>
  required(api.send('PUT', requirePath(route, id), { required: on }, isRequired));
