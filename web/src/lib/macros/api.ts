// Typed calls for macros (T9.5a routes). Every answer is checked: a macro
// whose name, body or parameters break the server's own rules is dropped,
// never shown or sent, and every string is rendered only as text (T21).
// Bodies may come from another user (shared macros), so they are hostile
// text until the user has read the final text.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';
import {
  bodyProblem,
  maxPinned,
  nameProblem,
  paramProblem,
  placeholders,
  shortcutProblem,
  type Macro,
  type Param,
  type Revision,
  type Scope,
} from './macro';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const isRev = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 2 ** 31 - 1;

/** A macro's ID: a UUID as the server makes it. */
export const isMacroId = (v: unknown): v is string => isStr(v) && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);

/** A username or time: cut, and only characters that render as themselves. */
function plain(v: unknown, max: number): string {
  if (!isStr(v)) return '';
  const s = [...v].slice(0, max).join('');
  return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/u.test(s) ? '' : s;
}

function paramOf(v: unknown): Param | null {
  if (!isObj(v) || !isStr(v.name) || !isStr(v.default) || !isStr(v.description) || !Array.isArray(v.choices) || !v.choices.every(isStr))
    return null;
  const p: Param = { name: v.name, default: v.default, choices: v.choices as string[], description: v.description };
  return paramProblem(p) ? null : p;
}

/** A body and its parameters as the server would accept them, or null. */
function contentOf(name: unknown, body: unknown, params: unknown): { name: string; body: string; params: Param[] } | null {
  if (!isStr(name) || !isStr(body) || !Array.isArray(params) || nameProblem(name) || bodyProblem(body)) return null;
  const ps = params.map(paramOf);
  if (ps.some((p) => p === null)) return null;
  const used = placeholders(body) ?? [];
  const declared = (ps as Param[]).map((p) => p.name);
  if (used.length !== declared.length || used.some((u, i) => declared[i] !== u)) return null;
  return { name, body, params: ps as Param[] };
}

export function macroOf(v: unknown): Macro | null {
  if (!isObj(v) || !isMacroId(v.id) || (v.scope !== 'personal' && v.scope !== 'shared') || !isRev(v.revision) || !isStr(v.shortcut))
    return null;
  const c = contentOf(v.name, v.body, v.params);
  if (!c || shortcutProblem(v.shortcut) || (v.scope === 'shared' && v.shortcut !== '')) return null;
  return {
    id: v.id,
    scope: v.scope,
    ...c,
    shortcut: v.shortcut,
    revision: v.revision,
    updatedByName: plain(v.updatedByName, 64),
    updatedAt: plain(v.updatedAt, 40),
  };
}

function revisionOf(v: unknown): Revision | null {
  if (!isObj(v) || !isRev(v.revision)) return null;
  const c = contentOf(v.name, v.body, v.params);
  if (!c) return null;
  return { revision: v.revision, name: c.name, body: c.body, updatedByName: plain(v.updatedByName, 64), updatedAt: plain(v.updatedAt, 40) };
}

/** The macros of a workspace the user sees; malformed ones are dropped. */
function listOf(d: unknown): Macro[] | null {
  if (!isObj(d) || !Array.isArray(d.macros)) return null;
  return d.macros.flatMap((m) => macroOf(m) ?? []);
}

async function call<T>(api: Api, method: 'GET' | 'POST' | 'PATCH' | 'PUT', path: string, body: unknown, of: (v: unknown) => T | null): Promise<ApiResult<T>> {
  const res = await api.send(method, path, body, (d): d is unknown => of(d) !== null);
  return res.ok ? { ...res, data: of(res.data)! } : res;
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/macros`;

export function listMacros(api: Api, ws: string): Promise<ApiResult<Macro[]>> {
  return call(api, 'GET', base(ws), undefined, listOf);
}

export interface MacroInput {
  name: string;
  body: string;
  params: Param[];
  /** Personal macros only. */
  shortcut?: string;
}

export function createMacro(api: Api, ws: string, scope: Scope, m: MacroInput): Promise<ApiResult<Macro>> {
  return call(api, 'POST', `${base(ws)}/${scope}`, m, macroOf);
}

/** Changes a macro at revision; the server answers macro_changed if someone changed it since. */
export function updateMacro(api: Api, ws: string, scope: Scope, id: string, revision: number, m: Partial<MacroInput>): Promise<ApiResult<Macro>> {
  return call(api, 'PATCH', `${base(ws)}/${scope}/${enc(id)}`, { ...m, revision }, macroOf);
}

export function deleteMacro(api: Api, ws: string, scope: Scope, id: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/${scope}/${enc(id)}`);
}

/** A shared macro's kept previous revisions, newest first. */
export function macroRevisions(api: Api, ws: string, id: string): Promise<ApiResult<Revision[]>> {
  return call(api, 'GET', `${base(ws)}/shared/${enc(id)}/revisions`, undefined, (d) =>
    isObj(d) && Array.isArray(d.revisions) ? d.revisions.flatMap((r) => revisionOf(r) ?? []) : null,
  );
}

/** The user's macro state in a workspace (T9.2d store). */
export interface MacroPrefs {
  /** The revision of each shared macro the user last sent. */
  sent: Record<string, number>;
  /** The user's shortcuts for shared macros. */
  shortcuts: Record<string, string>;
  /** The button bar, in order. */
  pinned: string[];
}

export function prefsOf(d: unknown): MacroPrefs | null {
  if (!isObj(d) || !isObj(d.sent) || !isObj(d.shortcuts) || !Array.isArray(d.pinned)) return null;
  const sent: Record<string, number> = {};
  for (const [k, v] of Object.entries(d.sent)) if (isMacroId(k) && isRev(v)) sent[k] = v;
  const shortcuts: Record<string, string> = {};
  for (const [k, v] of Object.entries(d.shortcuts)) if (isMacroId(k) && isStr(v) && v !== '' && !shortcutProblem(v)) shortcuts[k] = v;
  const pinned = [...new Set(d.pinned.filter(isMacroId))].slice(0, maxPinned);
  return { sent, shortcuts, pinned };
}

export function getMacroPrefs(api: Api, ws: string): Promise<ApiResult<MacroPrefs>> {
  return call(api, 'GET', `${base(ws)}-prefs`, undefined, prefsOf);
}

export function putMacroPrefs(api: Api, ws: string, p: MacroPrefs) {
  return api.send<undefined>('PUT', `${base(ws)}-prefs`, p);
}
