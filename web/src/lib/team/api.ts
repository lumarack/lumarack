// The local app's routes for team servers (R0.12). A server's address,
// certificate and user name are data; none of its tokens ever come here.
import type { Api, ApiResult } from '../api';
import { teamId } from './team';

export interface TeamServer {
  id: string;
  name: string;
  url: string;
  pin?: string;
  /** Who is signed in; absent when nobody is. */
  user?: string;
  /** A sign-in in the browser is under way. */
  waiting?: boolean;
}

export interface Certificate {
  fingerprint: string;
  subject: string;
  issuer: string;
  notAfter: string;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown, max: number): v is string => typeof v === 'string' && v.length <= max;

export const isServer = (v: unknown): v is TeamServer =>
  isObj(v) && str(v.id, 16) && str(v.name, 256) && str(v.url, 300) && (v.user === undefined || str(v.user, 256));

const isList = (v: unknown): v is { servers: TeamServer[] } => isObj(v) && Array.isArray(v.servers) && v.servers.every(isServer);

const at = (server: string, rest = '') => `/api/desktop/servers/${encodeURIComponent(server)}${rest}`;

export async function listServers(api: Api): Promise<ApiResult<TeamServer[]>> {
  const res = await api.send('GET', '/api/desktop/servers', undefined, isList);
  return res.ok ? { ...res, data: res.data.servers } : res;
}

/** pin is the fingerprint the user confirmed, '' to have the certificate checked. */
export const addServer = (api: Api, name: string, url: string, pin: string) =>
  api.sendExplained('/api/desktop/servers', { name, url, pin });

/** The certificate an add was refused for, read from the refusal. */
export function certificateOf(data: unknown): Certificate | null {
  return isObj(data) && str(data.fingerprint, 200) && str(data.subject, 800) && str(data.issuer, 800) && str(data.notAfter, 40)
    ? { fingerprint: data.fingerprint, subject: data.subject, issuer: data.issuer, notAfter: data.notAfter }
    : null;
}

export const removeServer = (api: Api, server: string) => api.send<undefined>('DELETE', at(server));

export const signIn = (api: Api, server: string, username: string, password: string, directory: boolean) =>
  api.send(
    'POST',
    at(server, '/sign-in'),
    { username, password, directory },
    (v): v is { secondStep: boolean } => isObj(v) && typeof v.secondStep === 'boolean',
  );

export const signInCode = (api: Api, server: string, code: string) => api.send<undefined>('POST', at(server, '/sign-in/code'), { code });

export const signInBrowser = (api: Api, server: string) => api.send<unknown>('POST', at(server, '/sign-in/browser'), {});

export const signOutServer = (api: Api, server: string) => api.send<undefined>('DELETE', at(server, '/session'));

export const openServerWindow = (api: Api, server: string) => api.send<undefined>('POST', at(server, '/window'), {});

/** Opens the server's web app in the default browser; in a team window, its own server's. */
export const openServerWeb = (api: Api, server = teamId) => api.send<undefined>('POST', at(server, '/web'), {});
