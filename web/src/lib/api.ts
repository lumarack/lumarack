// A small client for the Lumarack JSON API. The session lives only in the
// HttpOnly cookie; nothing here stores a token, password or passphrase in
// localStorage, sessionStorage or the URL.
import { getContext, setContext } from 'svelte';

export interface User {
  id: string;
  username: string;
  instanceAdmin: boolean;
}

export interface Session {
  user: User;
  expiresAt: string;
  /**
   * The password was reset (T1.6): until it is changed, the server answers
   * only GET /api/session and POST /api/password for this session.
   */
  passwordChangeRequired: boolean;
}

/** The POST /api/setup request: the setup token and the first instance admin. */
export interface SetupInput {
  token: string;
  username: string;
  password: string;
  vaultPassphrase: string;
}

export type VaultState = 'uninitialized' | 'sealed' | 'unsealed';

export type ApiError =
  | { kind: 'unauthorized'; status: 401; message: string }
  | { kind: 'throttled'; status: 429; message: string; retryAfter: number | null }
  | { kind: 'error'; status: number; message: string };

export type ApiResult<T> = { ok: true; status: number; data: T } | ({ ok: false } & ApiError);

type Fetch = typeof fetch;

const unreachable = 'The server cannot be reached. Check that it is running and try again.';
const malformed = 'The server sent an answer the app does not understand. Reload the page and try again.';

/** How long a request may take before it counts as unreachable. */
const timeoutMs = 30_000;

/** Formats a Retry-After wait for people: "1 second", "40 seconds", "15 minutes". */
export function formatWait(seconds: number): string {
  if (seconds < 120) return seconds === 1 ? '1 second' : `${seconds} seconds`;
  return `${Math.ceil(seconds / 60)} minutes`;
}

/** The message to show for a failed request, with the wait after a 429. */
export function errorText(err: ApiError): string {
  if (err.kind === 'throttled' && err.retryAfter !== null) {
    return `${err.message} You can try again in ${formatWait(err.retryAfter)}.`;
  }
  return err.message;
}

function parseRetryAfter(value: string | null): number | null {
  if (value === null || !/^\d{1,7}$/.test(value.trim())) return null;
  return Number(value.trim());
}

async function readJSON(res: Response): Promise<unknown> {
  if (!res.headers.get('Content-Type')?.includes('application/json')) return undefined;
  try {
    return await res.json();
  } catch {
    return undefined;
  }
}

function messageOf(body: unknown, status: number): string {
  if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
    return body.error;
  }
  return `The request failed (HTTP ${status}).`;
}

/**
 * A session body must say whether a password change is required; a body
 * without the flag is refused rather than read as "not required".
 */
function isSession(data: unknown): data is Session {
  if (!data || typeof data !== 'object' || !('user' in data)) return false;
  if (!('passwordChangeRequired' in data) || typeof data.passwordChangeRequired !== 'boolean') return false;
  const user = data.user;
  return (
    !!user &&
    typeof user === 'object' &&
    'username' in user &&
    typeof user.username === 'string' &&
    'instanceAdmin' in user &&
    typeof user.instanceAdmin === 'boolean'
  );
}

const vaultStates: readonly string[] = ['uninitialized', 'sealed', 'unsealed'];

function isVaultState(data: unknown): data is { state: VaultState } {
  return !!data && typeof data === 'object' && 'state' in data && vaultStates.includes(String(data.state));
}

/** Turns a 2xx without a valid session body into an error. */
function checkSession(res: ApiResult<unknown>): ApiResult<Session> {
  if (!res.ok || isSession(res.data)) return res as ApiResult<Session>;
  return { ok: false, kind: 'error', status: res.status, message: malformed };
}

export class Api {
  #fetch: Fetch;
  #onUnauthorized: () => void;

  /**
   * onUnauthorized runs when a call that needs a session gets 401, so the
   * app can return to the login screen.
   */
  constructor(onUnauthorized: () => void, fetchFn: Fetch = (...args) => fetch(...args)) {
    this.#fetch = fetchFn;
    this.#onUnauthorized = onUnauthorized;
  }

  async #request<T>(
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    needsSession: boolean,
  ): Promise<ApiResult<T>> {
    // The API never redirects; refusing redirects keeps a password from
    // being re-sent to another host by a misconfigured proxy.
    const init: RequestInit = {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    };
    if (method !== 'GET') {
      init.headers = { 'Content-Type': 'application/json' };
      init.body = JSON.stringify(body ?? {});
    }
    let res: Response;
    try {
      res = await this.#fetch(path, init);
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable };
    }
    const data = await readJSON(res);
    if (res.ok) return { ok: true, status: res.status, data: data as T };
    const message = messageOf(data, res.status);
    if (res.status === 401) {
      if (needsSession) this.#onUnauthorized();
      return { ok: false, kind: 'unauthorized', status: 401, message };
    }
    if (res.status === 429) {
      const retryAfter = parseRetryAfter(res.headers.get('Retry-After'));
      return { ok: false, kind: 'throttled', status: 429, message, retryAfter };
    }
    return { ok: false, kind: 'error', status: res.status, message };
  }

  /** setupRequired is false once setup is complete (the server answers 404). */
  async setupStatus(): Promise<ApiResult<{ setupRequired: boolean }>> {
    const res = await this.#request<{ setupRequired: boolean }>('GET', '/api/setup', undefined, false);
    if (!res.ok && res.status === 404) return { ok: true, status: 404, data: { setupRequired: false } };
    return res;
  }

  /** Completes first-run setup; the answer is the new admin's session. */
  async setup(input: SetupInput): Promise<ApiResult<Session>> {
    return checkSession(await this.#request('POST', '/api/setup', input, false));
  }

  /** The current session; 401 (no session) does not trigger onUnauthorized. */
  async session(): Promise<ApiResult<Session>> {
    return checkSession(await this.#request('GET', '/api/session', undefined, false));
  }

  async login(username: string, password: string): Promise<ApiResult<Session>> {
    return checkSession(await this.#request('POST', '/api/login', { username, password }, false));
  }

  logout(): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/logout', {}, false);
  }

  /**
   * Replaces the signed-in user's password. On success every other session
   * has ended and the answer is the caller's new session.
   */
  async changePassword(currentPassword: string, newPassword: string): Promise<ApiResult<Session>> {
    return checkSession(await this.#request('POST', '/api/password', { currentPassword, newPassword }, true));
  }

  async vaultStatus(): Promise<ApiResult<{ state: VaultState }>> {
    const res = await this.#request<{ state: VaultState }>('GET', '/api/vault/status', undefined, true);
    if (!res.ok || isVaultState(res.data)) return res;
    return { ok: false, kind: 'error', status: res.status, message: malformed };
  }

  /** Unseals the vault with its passphrase; only instance admins may (T6). */
  unseal(passphrase: string): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/vault/unseal', { passphrase }, true);
  }
}

const key = Symbol('api');

/** Makes the client available to every component below the caller. */
export function setApi(api: Api): Api {
  return setContext(key, api);
}

export function getApi(): Api {
  return getContext<Api>(key);
}
