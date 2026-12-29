// A small client for the Lumarack JSON API. The session lives only in the
// HttpOnly cookie; its CSRF token (T19) lives only in this object's memory.
// Nothing here stores a token, password or passphrase in localStorage,
// sessionStorage or the URL.
import { apiHref, socketHref, teamId } from './team/team';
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

/** A right password of a user with two-factor login: no session yet (T1.8). */
export interface SecondFactor {
  vaultSealed: boolean;
  /** An instance admin may unseal from here. */
  canUnseal: boolean;
}

export type LoginOutcome = { session: Session; secondFactor?: undefined } | { session?: undefined; secondFactor: SecondFactor };

/** A finished second step; recoveryCodesLeft is set when a recovery code was used. */
export interface CodeLogin {
  session: Session;
  recoveryCodesLeft?: number;
}

/** An activated enrolment: the codes are shown once. */
export interface Enrolled {
  recoveryCodes: string[];
  session: Session;
}

export type VaultState = 'uninitialized' | 'sealed' | 'unsealed';

/** GET /api/desktop: the desktop app's local mode (T8.D1); the server answers 404. */
export interface DesktopStatus {
  setupRequired: boolean;
  keychainAvailable: boolean;
  keychainEnabled: boolean;
  vault: VaultState;
}

/**
 * GET /api/update: the desktop's update notice (T8.D6). latest is a
 * strict SemVer version or null; the server never sends a URL.
 */
export interface UpdateStatus {
  supported: boolean;
  asked: boolean;
  enabled: boolean;
  prereleases: boolean;
  current: string;
  latest: string | null;
  checkedAt: string | null;
}

/** POST /api/desktop/setup's answer; warning says the keychain could not be turned on. */
export interface DesktopSetup {
  keychainEnabled: boolean;
  warning?: string;
}

/** The query keys a terminal socket may carry besides cols and rows: a serial terminal's (T10.5b) and the prompt's (R0.12). */
export const socketQueryKeys = ['baud', 'data_bits', 'parity', 'stop_bits', 'flow', 'host', 'confirm', 'prompt', 'promptDefault', 'promptRoot'] as const;

/** code is the server's constant error code, where it sends one (SFTP and terminal refusals). */
export type ApiError =
  | { kind: 'unauthorized'; status: 401; message: string; code?: string }
  | { kind: 'throttled'; status: 429; message: string; code?: string; retryAfter: number | null }
  | { kind: 'error'; status: number; message: string; code?: string; line?: number; column?: number; key?: LockedKey };

/** The stored SSH key whose passphrase (key_locked), or the password after it (second_password), a connection asks for. */
export interface LockedKey {
  id: string;
  name: string;
  /** The endpoint that wants the password: the host's, or a jump host's. */
  at?: string;
}

export function lockedKeyOf(data: unknown): LockedKey | undefined {
  if (!data || typeof data !== 'object') return undefined;
  const { profileId, profile, at } = data as { profileId?: unknown; profile?: unknown; at?: unknown };
  if (typeof profileId !== 'string' || !profileId || typeof profile !== 'string') return undefined;
  return { id: profileId.slice(0, 64), name: profile.slice(0, 128), ...(typeof at === 'string' && at ? { at: at.slice(0, 64) } : {}) };
}

export type ApiResult<T> = { ok: true; status: number; data: T } | ({ ok: false } & ApiError);

/** The line and column a refused text names (runbooks, T10.2a); small positive integers only. */
function placeOf(data: unknown): { line?: number; column?: number } {
  if (!data || typeof data !== 'object') return {};
  const { line, column } = data as { line?: unknown; column?: unknown };
  const ok = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && n > 0 && n < 1e6;
  return ok(line) ? { line, ...(ok(column) ? { column } : {}) } : {};
}

type Fetch = typeof fetch;

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

const unreachable = 'The server cannot be reached. Check that it is running and try again.';
const malformed = 'The server sent an answer the app does not understand. Reload the page and try again.';

/** How long a request may take before it counts as unreachable. */
const timeoutMs = 30_000;
/** A text download (a recording) may take longer than a JSON call. */
const textTimeoutMs = 120_000;
/** An export is sent for up to ten minutes (maxLogExportTime). */
const exportTimeoutMs = 11 * 60_000;
const tooLarge = 'The answer is larger than the app accepts.';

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

/** The most of one file the desktop app takes through the page. */
export const maxDesktopFile = 256 * 1024 * 1024;
const desktopTooLarge =
  'This file is too large to send this way in the desktop app. Open its folder with “Open a folder…” in the Files pane and copy it across.';
/** The desktop app's own page: its webview drops the body of a File. */
const desktopPage = () => location.protocol === 'wails:' || location.hostname === 'wails.localhost';

function messageOf(body: unknown, status: number): string {
  if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') {
    return body.error;
  }
  return `The request failed (HTTP ${status}).`;
}

function codeOf(body: unknown): string | undefined {
  if (body && typeof body === 'object' && 'code' in body && typeof body.code === 'string') return body.code;
  return undefined;
}

/** A write refused only for its CSRF token: nothing of it was done. */
const isStaleToken = (status: number, body: unknown) => status === 403 && codeOf(body) === 'csrf';

/** An upload in flight: abort cancels it, and done settles once, with its answer. */
export interface Upload<T> {
  abort: () => void;
  done: Promise<ApiResult<T>>;
}

const cancelled = 'The upload was cancelled.';

/** A session body as the server sends it, with the session's CSRF token. */
type SessionBody = Session & { csrfToken: string };

/**
 * A session body must say whether a password change is required; a body
 * without the flag is refused rather than read as "not required". It must
 * also carry the CSRF token, without which no write would work.
 */
function isSession(data: unknown): data is SessionBody {
  if (!data || typeof data !== 'object' || !('user' in data)) return false;
  if (!('passwordChangeRequired' in data) || typeof data.passwordChangeRequired !== 'boolean') return false;
  if (!('csrfToken' in data) || typeof data.csrfToken !== 'string' || data.csrfToken === '') return false;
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

const recoveryCode = /^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/;

/** The recovery codes of an answer; anything that is not a list of them is refused. */
export function isRecoveryCodes(data: unknown): data is { recoveryCodes: string[] } {
  if (!data || typeof data !== 'object' || !('recoveryCodes' in data)) return false;
  const codes = data.recoveryCodes;
  return Array.isArray(codes) && codes.length > 0 && codes.length <= 20 && codes.every((c) => typeof c === 'string' && recoveryCode.test(c));
}

function secondFactorOf(data: unknown): SecondFactor | null {
  if (!data || typeof data !== 'object' || !('secondFactor' in data)) return null;
  const f = data.secondFactor as Record<string, unknown> | null;
  if (!f || f.method !== 'totp' || typeof f.vaultSealed !== 'boolean' || typeof f.canUnseal !== 'boolean') return null;
  return { vaultSealed: f.vaultSealed, canUnseal: f.canUnseal };
}

const vaultStates: readonly string[] = ['uninitialized', 'sealed', 'unsealed'];

function isVaultState(data: unknown): data is { state: VaultState } {
  return !!data && typeof data === 'object' && 'state' in data && vaultStates.includes(String(data.state));
}

function isDesktopStatus(data: unknown): data is DesktopStatus {
  if (!data || typeof data !== 'object') return false;
  const d = data as Record<string, unknown>;
  return (
    typeof d.setupRequired === 'boolean' &&
    typeof d.keychainAvailable === 'boolean' &&
    typeof d.keychainEnabled === 'boolean' &&
    vaultStates.includes(String(d.vault))
  );
}

const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/;

function isUpdateStatus(data: unknown): data is UpdateStatus {
  if (!data || typeof data !== 'object') return false;
  const d = data as Record<string, unknown>;
  return (
    typeof d.supported === 'boolean' &&
    typeof d.asked === 'boolean' &&
    typeof d.enabled === 'boolean' &&
    typeof d.prereleases === 'boolean' &&
    (d.current === '' || (typeof d.current === 'string' && d.current.length <= 64 && semver.test(d.current))) &&
    (d.latest === null || (typeof d.latest === 'string' && d.latest.length <= 64 && semver.test(d.latest))) &&
    (d.checkedAt === null || typeof d.checkedAt === 'string')
  );
}

function isDesktopSetup(data: unknown): data is DesktopSetup {
  if (!data || typeof data !== 'object' || !('keychainEnabled' in data) || typeof data.keychainEnabled !== 'boolean') return false;
  return !('warning' in data) || typeof data.warning === 'string';
}

/**
 * A socket ticket for the desktop's loopback listener. On macOS and Linux
 * it also names where to open the socket (ws://127.0.0.1:<port>), because
 * WebKit cannot map a host name to the listener; on Windows base is absent.
 */
export interface SocketTicket {
  ticket: string;
  base?: string;
}

function isSocketTicket(data: unknown): data is SocketTicket {
  if (!data || typeof data !== 'object' || !('ticket' in data) || typeof data.ticket !== 'string') return false;
  if (!/^[A-Za-z0-9_-]{43}$/.test(data.ticket)) return false;
  if (!('base' in data) || data.base === undefined) return true;
  return typeof data.base === 'string' && /^ws:\/\/127\.0\.0\.1:\d{1,5}$/.test(data.base);
}

export class Api {
  #fetch: Fetch;
  #onUnauthorized: (message?: string) => void;
  /** The current session's CSRF token, sent on every write; memory only. */
  #csrfToken: string | null = null;
  /** Whose session the token belongs to. */
  #userId: string | null = null;
  #renewing: Promise<boolean> | null = null;
  /**
   * While an enrolment is confirmed the server replaces the session, so a
   * 401 to a request made with the old one says nothing about the new one.
   */
  #replacing: Promise<unknown> | null = null;
  #replaced = 0;
  /** Counts Log out calls, so a session that arrives after one is ended too. */
  #signOuts = 0;
  /** Told when a workspace refuses the account for want of two-factor login. */
  #totpRequired = new Set<() => void>();

  /**
   * onUnauthorized runs when a call that needs a session gets 401, so the
   * app can return to the login screen.
   */
  constructor(onUnauthorized: (message?: string) => void, fetchFn: Fetch = (...args) => fetch(...args)) {
    this.#fetch = fetchFn;
    this.#onUnauthorized = onUnauthorized;
  }

  async #request<T>(
    method: Method,
    path: string,
    body: unknown,
    needsSession: boolean,
    /** False for a call the user answers at their own pace (a native dialog). */
    timed = true,
    /** Given the answer's body, for a refusal that explains itself. */
    seen?: (data: unknown) => void,
  ): Promise<ApiResult<T>> {
    // The API never redirects; refusing redirects keeps a password from
    // being re-sent to another host by a misconfigured proxy.
    const since = this.#replaced;
    const call = () => {
      const init: RequestInit = {
        method,
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        ...(timed ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
      };
      if (method !== 'GET') {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (this.#csrfToken !== null) headers['X-CSRF-Token'] = this.#csrfToken;
        init.headers = headers;
        init.body = JSON.stringify(body ?? {});
      }
      return this.#fetch(apiHref(path), init);
    };
    let answer: { res: Response; data: unknown };
    try {
      answer = await this.#again(call);
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable };
    }
    const { res, data } = answer;
    seen?.(data);
    return this.#result<T>(res.status, data, res.headers.get('Retry-After'), needsSession, since);
  }

  /**
   * Sends a write, and once more when the server refused its CSRF token and
   * the session still belongs to the same user (R0.19): the desktop app starts
   * a new session after an idle hour, and the page has the old one's token.
   */
  async #again(call: () => Promise<Response>): Promise<{ res: Response; data: unknown }> {
    const [token, user] = [this.#csrfToken, this.#userId];
    const res = await call();
    const data = await readJSON(res);
    if (!isStaleToken(res.status, data) || !(await this.#renewed(token, user))) return { res, data };
    const next = await call();
    return { res: next, data: await readJSON(next) };
  }

  /**
   * Whether a write that was refused with token may be sent again: the page has
   * a newer token of the same user, or reads one now. A session of somebody else
   * is not taken: nothing is ever repeated in another user's name.
   */
  async #renewed(token: string | null, user: string | null): Promise<boolean> {
    if (token === null || user === null) return false;
    if (this.#csrfToken === token) {
      this.#renewing ??= this.#renew(user).finally(() => (this.#renewing = null));
      if (!(await this.#renewing)) return false;
    }
    return this.#csrfToken !== null && this.#csrfToken !== token && this.#userId === user;
  }

  async #renew(user: string): Promise<boolean> {
    const at = this.#signOuts;
    const res = await this.#request<unknown>('GET', '/api/session', undefined, false);
    if (!res.ok || !isSession(res.data) || res.data.user.id !== user || this.#userId !== user || at !== this.#signOuts) return false;
    this.#csrfToken = res.data.csrfToken;
    return true;
  }

  /** Whether the session was replaced, or is being, since a request that started at. */
  #stale(at: number): boolean {
    return this.#replacing !== null || at !== this.#replaced;
  }

  /** Runs listener whenever a workspace answers totp_required; returns how to stop. */
  onTotpRequired(listener: () => void): () => void {
    this.#totpRequired.add(listener);
    return () => this.#totpRequired.delete(listener);
  }

  /**
   * An answer's status and JSON body as a result; 401 ends the session here,
   * unless the request was made with a session replaced since. In a team
   * window the server's 401 arrives as team_signed_out, and ends it too.
   */
  #result<T>(status: number, data: unknown, retryAfterHeader: string | null, needsSession: boolean, at: number): ApiResult<T> {
    if (status >= 200 && status < 300) return { ok: true, status, data: data as T };
    const message = messageOf(data, status);
    const code = codeOf(data);
    if (status === 403 && code === 'totp_required') for (const tell of this.#totpRequired) tell();
    if ((status === 401 || (teamId !== '' && code === 'team_signed_out')) && !this.#stale(at)) {
      this.#csrfToken = null;
      if (needsSession) this.#onUnauthorized();
    }
    if (status === 401) {
      return { ok: false, kind: 'unauthorized', status: 401, message, code };
    }
    if (status === 429) {
      return { ok: false, kind: 'throttled', status: 429, message, code, retryAfter: parseRetryAfter(retryAfterHeader) };
    }
    const key = lockedKeyOf(data);
    return { ok: false, kind: 'error', status, message, code, ...placeOf(data), ...(key ? { key } : {}) };
  }

  /**
   * Turns a 2xx without a valid session body into an error. A valid body
   * replaces the CSRF token, which the returned session does not carry.
   */
  #session(res: ApiResult<unknown>): ApiResult<Session> {
    if (!res.ok) return res;
    if (!isSession(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    const { csrfToken, ...session } = res.data;
    this.#csrfToken = csrfToken;
    this.#userId = session.user.id;
    return { ...res, data: session };
  }

  /**
   * A call that needs a session, for the workspace modules. isValid checks
   * a 2xx body; a body that fails it is reported as malformed, never used.
   */
  async send<T>(
    method: Method,
    path: string,
    body?: unknown,
    isValid?: (data: unknown) => data is T,
  ): Promise<ApiResult<T>> {
    // Only this server's API: a path like //host/… would carry the CSRF
    // token to another origin.
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('send: not an API path');
    const res = await this.#request<unknown>(method, path, body, true);
    if (!res.ok) return res;
    if (isValid && !isValid(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: res.data as T };
  }

  /** send as a POST the user answers at their own pace, in a dialog of the system. */
  /**
   * A last word as a page or window goes away: the browser delivers it after
   * the page is gone, and nobody waits for the answer.
   */
  last(path: string, body: unknown) {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('last: not an API path');
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.#csrfToken !== null) headers['X-CSRF-Token'] = this.#csrfToken;
    void this.#fetch(apiHref(path), { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', keepalive: true, headers, body: JSON.stringify(body) }).catch(() => {});
  }

  async sendUntimed<T>(path: string, body: unknown, isValid: (data: unknown) => data is T): Promise<ApiResult<T>> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('sendUntimed: not an API path');
    const res = await this.#request<unknown>('POST', path, body, true, false);
    if (!res.ok) return res;
    if (!isValid(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: res.data };
  }

  /** A write whose refusal carries more than its message, kept in body. */
  async sendExplained(path: string, body: unknown, method: 'POST' | 'PUT' = 'POST'): Promise<ApiResult<unknown> & { body?: unknown }> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('sendExplained: not an API path');
    let seen: unknown;
    const res = await this.#request<unknown>(method, path, body, true, true, (data) => (seen = data));
    return { ...res, body: seen };
  }

  /**
   * POSTs a file as the raw application/octet-stream body of a call on this
   * server's API, with the CSRF token (T19). A refusal keeps its JSON body
   * in body, for answers that explain themselves (an import's 422).
   */
  async postFile<T>(
    path: string,
    file: Blob,
    isValid?: (data: unknown) => data is T,
    method: 'POST' | 'PUT' = 'POST',
  ): Promise<ApiResult<T> | ({ ok: false; body: unknown } & ApiError)> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('postFile: not an API path');
    if (this.#csrfToken === null) return { ok: false, kind: 'error', status: 0, message: 'Log in again to send the file.', body: undefined };
    const since = this.#replaced;
    if (desktopPage() && file.size > maxDesktopFile) return { ok: false, kind: 'error', status: 0, message: desktopTooLarge, body: undefined };
    let answer: { res: Response; data: unknown };
    try {
      const body = desktopPage() ? await file.arrayBuffer() : file;
      answer = await this.#again(() =>
        this.#fetch(apiHref(path), {
          method,
          credentials: 'same-origin',
          cache: 'no-store',
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
          headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': this.#csrfToken ?? '' },
          body,
        }),
      );
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable, body: undefined };
    }
    const { res, data } = answer;
    const out = this.#result<unknown>(res.status, data, res.headers.get('Retry-After'), true, since);
    if (!out.ok) return { ...out, body: data };
    if (isValid && !isValid(out.data)) return { ok: false, kind: 'error', status: out.status, message: malformed, body: undefined };
    return { ok: true, status: out.status, data: out.data as T };
  }

  /**
   * GETs a text body of at most max bytes from this server's API, for data
   * the page parses itself (a recording's .cast, T8.D3); it is never
   * rendered. A refusal reads the JSON error as every call does.
   */
  async getText(path: string, max: number): Promise<ApiResult<string>> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('getText: not an API path');
    const since = this.#replaced;
    let res: Response;
    try {
      res = await this.#fetch(apiHref(path), {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(textTimeoutMs),
      });
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable };
    }
    if (res.status < 200 || res.status >= 300) {
      const data = await readJSON(res);
      return this.#result<string>(res.status, data, res.headers.get('Retry-After'), true, since);
    }
    const length = Number(res.headers.get('Content-Length') ?? '0');
    if (length > max) return { ok: false, kind: 'error', status: res.status, message: tooLarge };
    // Read at most max bytes: a streamed answer has no Content-Length,
    // and the tab must not buffer more than it accepts.
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      if (res.body) {
        const reader = res.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > max) {
            await reader.cancel().catch(() => {});
            return { ok: false, kind: 'error', status: res.status, message: tooLarge };
          }
          chunks.push(value);
        }
      }
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable };
    }
    const all = new Uint8Array(size);
    let at = 0;
    for (const c of chunks) {
      all.set(c, at);
      at += c.byteLength;
    }
    return { ok: true, status: res.status, data: new TextDecoder().decode(all) };
  }

  /**
   * GETs a file from this server's API into sink, a file the user chose
   * (the desktop's Save As, T8.D4). The body is streamed, never held or
   * rendered. A refusal is read as the JSON error every call gets and
   * never written to the file; any failure aborts sink, so a partial file
   * is discarded.
   */
  async download(path: string, sink: WritableStream<Uint8Array>, timeout = textTimeoutMs): Promise<ApiResult<null>> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('download: not an API path');
    const fail = async (out: ApiResult<null>): Promise<ApiResult<null>> => {
      await sink.abort().catch(() => {});
      return out;
    };
    const since = this.#replaced;
    let res: Response;
    try {
      res = await this.#fetch(apiHref(path), {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(timeout),
      });
    } catch {
      return fail({ ok: false, kind: 'error', status: 0, message: unreachable });
    }
    if (res.status < 200 || res.status >= 300 || res.body === null) {
      const data = await readJSON(res);
      const out = this.#result<null>(res.status, data, res.headers.get('Retry-After'), true, since);
      return fail(out.ok ? { ok: false, kind: 'error', status: res.status, message: malformed } : out);
    }
    try {
      // pipeTo aborts sink when the body fails.
      await res.body.pipeTo(sink);
    } catch {
      return { ok: false, kind: 'error', status: 0, message: 'The download was interrupted, and the file was not saved.' };
    }
    return { ok: true, status: res.status, data: null };
  }

  /** download() for an export, which may take as long as the server sends one. */
  downloadExport(path: string, sink: WritableStream<Uint8Array>): Promise<ApiResult<null>> {
    return this.download(path, sink, exportTimeoutMs);
  }

  /**
   * GETs a file of this server's API as a Blob, which the browser may keep
   * on disk, so that a refusal can be shown instead of being saved as the
   * file. filename is what the server suggests, or ''.
   */
  async getFile(path: string): Promise<ApiResult<{ blob: Blob; filename: string }>> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('getFile: not an API path');
    const since = this.#replaced;
    const interrupted = 'The download was interrupted, and the file was not saved.';
    let res: Response;
    try {
      res = await this.#fetch(apiHref(path), {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: AbortSignal.timeout(exportTimeoutMs),
      });
    } catch {
      return { ok: false, kind: 'error', status: 0, message: unreachable };
    }
    if (res.status < 200 || res.status >= 300) {
      const data = await readJSON(res);
      return this.#result<{ blob: Blob; filename: string }>(res.status, data, res.headers.get('Retry-After'), true, since);
    }
    const filename = /filename="([A-Za-z0-9._-]{1,128})"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? '';
    try {
      return { ok: true, status: res.status, data: { blob: await res.blob(), filename } };
    } catch {
      return { ok: false, kind: 'error', status: 0, message: interrupted };
    }
  }

  /**
   * Opens a terminal WebSocket on this server's API. A browser cannot set
   * headers on an upgrade, so the CSRF token goes as a second subprotocol
   * (never in the URL); the server answers with the terminal protocol only.
   * login is the ticket of a typed login, also a subprotocol (R0.19).
   * Null without a session token.
   */
  terminalSocket(path: string, cols: number, rows: number, ticket?: SocketTicket, extra?: Record<string, string>, login?: string): WebSocket | null {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('terminalSocket: not an API path');
    // A serial terminal's line settings (T10.5b) or the prompt; the server refuses any other key.
    for (const key of Object.keys(extra ?? {})) if (!(socketQueryKeys as readonly string[]).includes(key)) throw new Error('terminalSocket: key not allowed');
    if (this.#csrfToken === null) return null;
    const url = new URL(socketHref(path), ticket?.base ?? location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    url.search = new URLSearchParams({ cols: String(cols), rows: String(rows), ...extra }).toString();
    const protocols = ['lumarack.terminal.v1', `lumarack.csrf.${this.#csrfToken}`];
    // Desktop (T8.D2): the single-use ticket the loopback listener wants.
    if (ticket !== undefined) protocols.push(`lumarack.desktop.${ticket.ticket}`);
    if (login !== undefined) protocols.push(`lumarack.login.${login}`);
    const socket = new WebSocket(url, protocols);
    socket.binaryType = 'arraybuffer';
    return socket;
  }

  /**
   * Opens a VNC screen's WebSocket (R0.11), with the terminal socket's
   * subprotocols and desktop ticket. Its only queries are the prod
   * confirmation and, with stored, that the server is to answer with the
   * endpoint's stored password (R0.12). Null without a session token.
   */
  vncSocket(path: string, confirmProd: boolean, ticket?: SocketTicket, extra: '' | 'password=stored' | 'plain=ok' = ''): WebSocket | null {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('vncSocket: not an API path');
    if (this.#csrfToken === null) return null;
    const url = new URL(socketHref(path), ticket?.base ?? location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    url.search = [confirmProd ? 'confirm=prod' : '', extra].filter(Boolean).join('&');
    const protocols = ['lumarack.terminal.v1', `lumarack.csrf.${this.#csrfToken}`];
    if (ticket !== undefined) protocols.push(`lumarack.desktop.${ticket.ticket}`);
    const socket = new WebSocket(url, protocols);
    socket.binaryType = 'arraybuffer';
    return socket;
  }

  /**
   * Takes over a detached terminal (T9.2b) on path + '/attach'. The
   * reattach ticket goes as a third subprotocol, never in the URL, which
   * carries no query at all: the server refuses one.
   */
  terminalAttachSocket(path: string, ticket: string, desktopTicket?: SocketTicket): WebSocket | null {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('terminalAttachSocket: not an API path');
    if (!/^[A-Za-z0-9_-]{43}$/.test(ticket)) throw new Error('terminalAttachSocket: not a ticket');
    if (this.#csrfToken === null) return null;
    const url = new URL(socketHref(`${path}/attach`), desktopTicket?.base ?? location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    url.search = '';
    const protocols = ['lumarack.terminal.v1', `lumarack.csrf.${this.#csrfToken}`, `lumarack.reattach.${ticket}`];
    if (desktopTicket !== undefined) protocols.push(`lumarack.desktop.${desktopTicket.ticket}`);
    const socket = new WebSocket(url, protocols);
    socket.binaryType = 'arraybuffer';
    return socket;
  }

  /**
   * Streams a file as the raw body of a PUT on this server's API, with the
   * CSRF token, reporting the bytes sent. XMLHttpRequest because fetch has
   * no upload progress; the browser reads the file as it sends it, so it
   * never sits in memory here. The desktop page is the exception: see
   * desktopPage.
   */
  upload<T>(path: string, file: Blob, onProgress: (sent: number, total: number) => void): Upload<T> {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('upload: not an API path');
    if (this.#csrfToken === null) {
      const done = Promise.resolve<ApiResult<T>>({ ok: false, kind: 'error', status: 0, message: 'Log in again to upload.' });
      return { abort: () => {}, done };
    }
    let xhr = new XMLHttpRequest();
    let aborted = false;
    const since = this.#replaced;
    const sent = new URL(apiHref(path), location.href);
    let start!: (again: boolean) => void;
    let failed!: (message: string, code?: string) => void;
    const send = (x: XMLHttpRequest) => {
      if (!desktopPage()) x.send(file);
      else if (file.size > maxDesktopFile) failed(desktopTooLarge);
      else
        void file.arrayBuffer().then(
          (bytes) => (aborted ? failed(cancelled, 'cancelled') : x.send(bytes)),
          () => failed('The file could not be read.'),
        );
    };
    const done = new Promise<ApiResult<T>>((resolve) => {
      const fail = (message: string, code?: string) => resolve({ ok: false, kind: 'error', status: 0, message, code });
      failed = fail;
      start = (again) => {
        const token = this.#csrfToken;
        const user = this.#userId;
        xhr.upload.onprogress = (e) => onProgress(e.loaded, e.lengthComputable ? e.total : file.size);
        xhr.onerror = () => fail(unreachable);
        xhr.ontimeout = () => fail(unreachable);
        xhr.onabort = () => fail(cancelled, 'cancelled');
        xhr.onload = () => {
          // XMLHttpRequest follows redirects and has no way to refuse them; the
          // API never redirects, so an answer from anywhere else is not used.
          if (xhr.responseURL && xhr.responseURL !== sent.href) {
            fail(malformed);
            return;
          }
          let data: unknown;
          if (xhr.getResponseHeader('Content-Type')?.includes('application/json')) {
            try {
              data = JSON.parse(xhr.responseText);
            } catch {
              data = undefined;
            }
          }
          const settle = () => resolve(this.#result<T>(xhr.status, data, xhr.getResponseHeader('Retry-After'), true, since));
          if (again || !isStaleToken(xhr.status, data)) {
            settle();
            return;
          }
          void this.#renewed(token, user).then((ok) => {
            if (aborted) fail(cancelled, 'cancelled');
            else if (!ok) settle();
            else {
              xhr = new XMLHttpRequest();
              start(true);
            }
          });
        };
        xhr.open('PUT', apiHref(path));
        xhr.setRequestHeader('Content-Type', 'application/octet-stream');
        xhr.setRequestHeader('X-CSRF-Token', token ?? '');
        send(xhr);
      };
    });
    start(false);
    return {
      abort: () => {
        aborted = true;
        xhr.abort();
      },
      done,
    };
  }

  /** setupRequired is false once setup is complete (the server answers 404). */
  async setupStatus(): Promise<ApiResult<{ setupRequired: boolean }>> {
    const res = await this.#request<{ setupRequired: boolean }>('GET', '/api/setup', undefined, false);
    if (!res.ok && res.status === 404) return { ok: true, status: 404, data: { setupRequired: false } };
    return res;
  }

  /** Completes first-run setup; the answer is the new admin's session. */
  async setup(input: SetupInput): Promise<ApiResult<Session>> {
    return this.#session(await this.#request('POST', '/api/setup', input, false));
  }

  /** The current session; 401 (no session) does not trigger onUnauthorized. */
  async session(): Promise<ApiResult<Session>> {
    // An answer about a session being replaced is asked for again, so that
    // neither its 401 nor its old CSRF token is taken.
    for (let tries = 0; ; tries++) {
      await this.#replacing;
      const since = this.#replaced;
      const res = await this.#request('GET', '/api/session', undefined, false);
      if (tries > 0 || !this.#stale(since)) return this.#session(res);
    }
  }

  /**
   * A 200 is the session; a 202 asks for the second factor and starts none.
   * With directory, the password is the one of the LDAP directory.
   */
  async login(username: string, password: string, directory = false): Promise<ApiResult<LoginOutcome>> {
    const res = await this.#request<unknown>('POST', directory ? '/api/login/directory' : '/api/login', { username, password }, false);
    if (res.ok && res.status === 202) {
      const secondFactor = secondFactorOf(res.data);
      if (!secondFactor) return { ok: false, kind: 'error', status: res.status, message: malformed };
      return { ...res, data: { secondFactor } };
    }
    const session = this.#session(res);
    return session.ok ? { ...session, data: { session: session.data } } : session;
  }

  /** The second step: a 6-digit code or a recovery code, under the pending-login cookie. */
  async loginCode(code: string): Promise<ApiResult<CodeLogin>> {
    const res = await this.#request<unknown>('POST', '/api/login/totp', { code }, false);
    const session = this.#session(res);
    if (!session.ok) return session;
    const { recoveryCodesLeft: left, ...rest } = session.data as Session & { recoveryCodesLeft?: unknown };
    const recoveryCodesLeft = typeof left === 'number' && Number.isInteger(left) && left >= 0 ? left : undefined;
    return { ...session, data: { session: rest, recoveryCodesLeft } };
  }

  /** An instance admin unseals the vault from the second step (T1.8 decision 12). */
  loginUnseal(passphrase: string): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/login/totp/unseal', { passphrase }, false);
  }

  loginUnsealWithRecoveryKey(recoveryKey: string): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/login/totp/unseal', { recoveryKey }, false);
  }

  /**
   * Confirms an enrolment. The server ends every session of the user and
   * starts a new one, whose CSRF token replaces this one. A new session that
   * arrives after Log out is ended at once. When the answer is lost or
   * cannot be read, the session is read again, as the server may have
   * replaced it.
   */
  async confirmTotp(code: string): Promise<ApiResult<Enrolled>> {
    const signOuts = this.#signOuts;
    const request = this.#request<unknown>('POST', '/api/totp/confirm', { code }, false);
    this.#replacing = request;
    let res: ApiResult<unknown>;
    let out: ApiResult<Enrolled>;
    try {
      res = await request;
    } finally {
      this.#replacing = null;
    }
    if (res.ok) {
      this.#replaced++;
      const data = res.data as { recoveryCodes?: unknown; session?: unknown } | null;
      const session = this.#session({ ...res, data: data?.session });
      if (session.ok && isRecoveryCodes(data)) {
        out = { ...res, data: { recoveryCodes: data.recoveryCodes, session: session.data } };
      } else out = { ok: false, kind: 'error', status: res.status, message: malformed };
    } else {
      if (res.kind === 'unauthorized') this.#onUnauthorized();
      out = res;
    }
    const lost = !out.ok && (out.status === 0 || (out.status >= 200 && out.status < 300));
    if (lost) await this.session();
    if (signOuts !== this.#signOuts && (out.ok || lost)) {
      const ended = (await this.logout()).ok || (await this.logout()).ok;
      this.#onUnauthorized(ended ? undefined : 'You may still be signed in. Reload the page and log out again.');
      return { ok: false, kind: 'unauthorized', status: 401, message: 'You signed out.' };
    }
    return out;
  }

  async logout(): Promise<ApiResult<undefined>> {
    this.#signOuts++;
    const res = await this.#request<undefined>('POST', '/api/logout', {}, false);
    if (res.ok) this.#csrfToken = null;
    return res;
  }

  /**
   * Replaces the signed-in user's password. On success every other session
   * has ended and the answer is the caller's new session.
   */
  async changePassword(currentPassword: string, newPassword: string): Promise<ApiResult<Session>> {
    return this.#session(await this.#request('POST', '/api/password', { currentPassword, newPassword }, true));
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

  unsealWithRecoveryKey(recoveryKey: string): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/vault/unseal', { recoveryKey }, true);
  }

  /**
   * The desktop app's local mode (T8.D1). The server answers 404, which
   * means this is the web app; any other failure is an error.
   */
  async desktopStatus(): Promise<ApiResult<DesktopStatus>> {
    // A team window behaves as the web app does (R0.12): nothing of this
    // computer's own app is offered in it.
    if (teamId) return { ok: false, kind: 'error', status: 404, message: '' };
    const res = await this.#request<unknown>('GET', '/api/desktop', undefined, false);
    if (!res.ok) return res;
    if (!isDesktopStatus(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: res.data };
  }

  /** Desktop first-run setup: the vault passphrase and whether the system keychain keeps an unseal key. */
  async desktopSetup(passphrase: string, keychain: boolean): Promise<ApiResult<DesktopSetup>> {
    const res = await this.#request<unknown>('POST', '/api/desktop/setup', { passphrase, keychain }, false);
    if (!res.ok) return res;
    if (!isDesktopSetup(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: res.data };
  }

  /**
   * A single-use ticket for one WebSocket upgrade of path on the desktop's
   * loopback listener (T8.D2, T91). It is sent as a subprotocol, never in a URL.
   */
  async socketTicket(path: string): Promise<ApiResult<SocketTicket>> {
    // Bound to this session, this exact path (no query) and this page's origin.
    const res = await this.#request<unknown>('POST', '/api/desktop/socket-ticket', { path: socketHref(path) }, true);
    if (!res.ok) return res;
    if (!isSocketTicket(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: { ticket: res.data.ticket, base: res.data.base } };
  }

  /**
   * Asks the desktop for a new window of a listed view under the page's
   * window ID (T9.2c); Go builds its URL. The desktop never calls window.open.
   */
  openWindow(view: 'popout', window: string, place?: unknown): Promise<ApiResult<undefined>> {
    // A saved layout's placement (T9.2d); Go clamps it to the screens.
    return this.#request('POST', '/api/desktop/windows', place ? { view, window, place } : { view, window }, true);
  }

  /** Closes a secondary desktop window (its own Close window). */
  closeWindow(window: string): Promise<ApiResult<undefined>> {
    return this.#request('DELETE', `/api/desktop/windows/${encodeURIComponent(window)}`, undefined, true);
  }

  /** Holds moving terminals' reattach tickets for one desktop window, in process, for 30 s. */
  giveHandoff(window: string, panes: unknown[]): Promise<ApiResult<undefined>> {
    return this.#request('POST', `/api/desktop/windows/${encodeURIComponent(window)}/handoff`, { panes }, true);
  }

  /** Takes, once, what was handed to this desktop window; 404 while nothing waits. Checked by the caller. */
  async takeHandoff(window: string): Promise<ApiResult<unknown[]>> {
    const res = await this.#request<unknown>('DELETE', `/api/desktop/windows/${encodeURIComponent(window)}/handoff`, undefined, true);
    if (!res.ok) return res;
    const panes = (res.data as { panes?: unknown } | null)?.panes;
    if (!Array.isArray(panes)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: panes };
  }

  /**
   * Turns local terminals on or off (R0.11). Turning them on answers only
   * once the user has answered the operating system's dialog, so there is no
   * time limit.
   */
  setLocalTerminal(enabled: boolean): Promise<ApiResult<unknown>> {
    return this.#request('PUT', '/api/desktop/local-terminal', { enabled }, true, false);
  }

  /**
   * Opens the operating system's folder dialog (R0.11); 204 when nothing was
   * chosen. It answers when the user does, so there is no time limit.
   */
  chooseFolder(): Promise<ApiResult<unknown>> {
    return this.#request('POST', '/api/desktop/files/folders', {}, true, false);
  }

  /** Seals the vault on desktop (Lock). */
  desktopLock(): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/desktop/lock', {}, true);
  }

  /** Turns the system keychain on (with the vault passphrase) or off. */
  desktopKeychain(enabled: boolean, passphrase = ''): Promise<ApiResult<undefined>> {
    return this.#request('PUT', '/api/desktop/keychain', { enabled, passphrase }, true);
  }

  /** The desktop's update notice (T8.D6); instance admins only, 404 on the server. */
  async updateStatus(): Promise<ApiResult<UpdateStatus>> {
    return this.#updateResult(await this.#request<unknown>('GET', '/api/update', undefined, true));
  }

  /** Stores the answer to "Check for updates?" (audited) and returns the new state. */
  async setUpdate(enabled: boolean, prereleases: boolean): Promise<ApiResult<UpdateStatus>> {
    return this.#updateResult(await this.#request<unknown>('PUT', '/api/update', { enabled, prereleases }, true));
  }

  /** Opens the newer release's page in the default browser; the desktop builds the URL. */
  openRelease(): Promise<ApiResult<undefined>> {
    return this.#request('POST', '/api/update/open', {}, true);
  }

  #updateResult(res: ApiResult<unknown>): ApiResult<UpdateStatus> {
    if (!res.ok) return res;
    if (!isUpdateStatus(res.data)) return { ok: false, kind: 'error', status: res.status, message: malformed };
    return { ok: true, status: res.status, data: res.data };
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

/** The context that setApi creates, for rendering a component in a test. */
export function apiContext(api: Api): Map<symbol, Api> {
  return new Map([[key, api]]);
}
