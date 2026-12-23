// The local terminal's client side (R0.11, desktop only): the shells of this
// computer as the desktop lists them, and the terminal socket's path. The
// page sends a shell's ID and the terminal size, never a path, argument,
// directory or variable. The web app never calls any of this.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';

/** A shell's ID, as the server takes it and saved panes keep it. */
export const shellIdPattern = /^[a-z0-9-]{1,64}$/;
export const isShellId = (v: unknown): v is string => typeof v === 'string' && shellIdPattern.test(v);

export const maxShells = 64;
export const maxShellLabel = 128;

export interface LocalShell {
  id: string;
  label: string;
}

export interface LocalShells {
  enabled: boolean;
  /** The app runs elevated, so its shells are an administrator's. */
  elevated: boolean;
  /** Empty while local terminals are off. */
  shells: LocalShell[];
}

export interface LocalSetting {
  enabled: boolean;
  elevated: boolean;
}

/** What a local pane keeps: the shell and how to name it. */
export interface LocalPane {
  shellId: string;
  label: string;
  elevated: boolean;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

export function settingOf(d: unknown): LocalSetting | null {
  return isObj(d) && typeof d.enabled === 'boolean' && typeof d.elevated === 'boolean'
    ? { enabled: d.enabled, elevated: d.elevated }
    : null;
}

/** The answer of the shells route; entries that break a bound are dropped. */
export function shellsOf(d: unknown): LocalShells | null {
  const setting = settingOf(d);
  if (!setting || !Array.isArray((d as Obj).shells)) return null;
  const shells: LocalShell[] = [];
  const seen = new Set<string>();
  for (const v of ((d as Obj).shells as unknown[]).slice(0, maxShells)) {
    if (!isObj(v) || !isShellId(v.id) || seen.has(v.id)) continue;
    if (typeof v.label !== 'string' || v.label === '' || v.label.length > maxShellLabel) continue;
    seen.add(v.id);
    shells.push({ id: v.id, label: v.label });
  }
  return { ...setting, shells: setting.enabled ? shells : [] };
}

export async function listShells(api: Api, ws: string): Promise<ApiResult<LocalShells>> {
  const res = await api.send('GET', `/api/workspaces/${enc(ws)}/local/shells`, undefined, (d): d is Obj => shellsOf(d) !== null);
  return res.ok ? { ...res, data: shellsOf(res.data)! } : res;
}

export const localTerminalPath = (ws: string, shellId: string) => `/api/workspaces/${enc(ws)}/local/${enc(shellId)}/terminal`;

/** The pane's target and data for a shell: no host, no environment. */
export function localPane(ws: string, shell: LocalShell, elevated: boolean) {
  return {
    target: { workspace: ws, hostId: '', hostName: shell.label, environment: null, endpointId: shell.id, endpoint: shell.label },
    local: { shellId: shell.id, label: shell.label, elevated },
  };
}

/** Where this device remembers the shell it opened last, for the new tab menu. */
export const lastShellKey = 'lumarack-last-shell';

/** The last used shell's ID, or '' when none is kept or storage is unavailable. */
export function lastShell(): string {
  try {
    const id = localStorage.getItem(lastShellKey);
    return isShellId(id) ? id : '';
  } catch {
    return '';
  }
}

export function noteShell(id: string) {
  try {
    if (isShellId(id)) localStorage.setItem(lastShellKey, id);
  } catch {
    // Without storage the listed order stays.
  }
}

/** The shells as listed, with the last used one first. */
export const shellsLastFirst = (shells: LocalShell[], last: string): LocalShell[] =>
  [...shells].sort((a, b) => Number(b.id === last) - Number(a.id === last));

export const disabledText = 'Local terminals are turned off. Turn them on in Settings.';
export const goneText = (shellId: string) => `The shell "${shellId}" is not on this computer any more.`;
