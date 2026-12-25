// A mocked fetch that answers "METHOD /path" from a table of replies. A list
// of replies is used in order, and its last entry repeats.
import { vi } from 'vitest';

export interface Reply {
  status: number;
  body?: unknown;
  /** A raw text body instead of JSON. */
  text?: string;
  headers?: Record<string, string>;
  /** The answer comes only once this is over. */
  after?: Promise<unknown>;
}

export interface Call {
  method: string;
  path: string;
  init: RequestInit;
}

export function fakeServer(routes: Record<string, Reply | Reply[]>) {
  const calls: Call[] = [];
  const fn = vi.fn(async (path: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET';
    calls.push({ method, path, init });
    // The server has no desktop routes (T8.D1): unless a test plays the
    // desktop app, GET /api/desktop is a 404 as on the real server.
    const entry = routes[`${method} ${path}`] ?? (`${method} ${path}` === 'GET /api/desktop' ? { status: 404 } : undefined);
    if (!entry) throw new TypeError(`unexpected request ${method} ${path}`);
    const reply = Array.isArray(entry) ? (entry.length > 1 ? entry.shift()! : entry[0]) : entry;
    await reply.after;
    const headers = new Headers(reply.headers);
    if (reply.body !== undefined) headers.set('Content-Type', 'application/json');
    const body = reply.text !== undefined ? reply.text : reply.body === undefined ? null : JSON.stringify(reply.body);
    return new Response(body, { status: reply.status, headers });
  });
  vi.stubGlobal('fetch', fn);
  return {
    calls,
    /** Calls that write: everything but GET. */
    writes: () => calls.filter((c) => c.method !== 'GET'),
    bodyOf: (method: string, path: string) => {
      const call = [...calls].reverse().find((c) => c.method === method && c.path === path);
      return call ? JSON.parse(String(call.init.body)) : undefined;
    },
  };
}

export const admin = {
  user: { id: 'u1', username: 'root-admin', instanceAdmin: true },
  expiresAt: '2026-12-01T12:00:00Z',
  passwordChangeRequired: false,
  csrfToken: 'csrf-admin',
};

export const operator = {
  user: { id: 'u2', username: 'oper', instanceAdmin: false },
  expiresAt: '2026-12-01T12:00:00Z',
  passwordChangeRequired: false,
  csrfToken: 'csrf-operator',
};

/** A session after `lumarack admin reset-password`: restricted until changed. */
export const resetAdmin = { ...admin, passwordChangeRequired: true };
