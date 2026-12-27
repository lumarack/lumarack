// The Lumarack prompt's choices (R0.12). Kept per device in localStorage: the
// server's stored settings take no key it does not know. A terminal socket
// only ever says one of the three styles and "by default"; the server builds
// the prompt, and writes nothing on a host.

import { teamId } from '../team/team';

export const promptStyles = ['off', 'powerline', 'blocks', 'plain'] as const;
export type PromptStyle = (typeof promptStyles)[number];

export const promptStyleNames: Record<PromptStyle, string> = {
  off: 'Off',
  powerline: 'Powerline',
  blocks: 'Blocks',
  plain: 'Plain',
};

export interface PromptPrefs {
  style: PromptStyle;
  /** Local terminals of the desktop app. */
  local: boolean;
  /** SSH hosts that neither they nor a folder set; never a prod one. */
  ssh: boolean;
  /** The root shells of `sudo -i`, `sudo -s` and `sudo su -` on SSH hosts (R0.19). */
  root: boolean;
}

export const defaultPromptPrefs: PromptPrefs = { style: 'powerline', local: true, ssh: false, root: false };

/** A team window keeps a choice of its own: what is chosen for this computer's hosts is not chosen for a server's. */
export const promptKey = teamId ? `lumarack-shell-prompt.${teamId}` : 'lumarack-shell-prompt';

function safeStorage(): Storage | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

export function loadPromptPrefs(storage: Pick<Storage, 'getItem'> | null = safeStorage()): PromptPrefs {
  try {
    const raw = storage?.getItem(promptKey);
    if (!raw || raw.length > 200) return { ...defaultPromptPrefs };
    const v = JSON.parse(raw) as Record<string, unknown>;
    return {
      style: (promptStyles as readonly unknown[]).includes(v?.style) ? (v.style as PromptStyle) : defaultPromptPrefs.style,
      local: typeof v?.local === 'boolean' ? v.local : defaultPromptPrefs.local,
      ssh: typeof v?.ssh === 'boolean' ? v.ssh : defaultPromptPrefs.ssh,
      root: v?.root === true,
    };
  } catch {
    return { ...defaultPromptPrefs };
  }
}

export function savePromptPrefs(p: PromptPrefs, storage: Pick<Storage, 'setItem'> | null = safeStorage()) {
  try {
    storage?.setItem(promptKey, JSON.stringify(p));
  } catch {
    // Kept for this page only.
  }
}

/** Back to the defaults (Settings' reset). */
export function forgetPromptPrefs(storage: Pick<Storage, 'removeItem'> | null = safeStorage()) {
  try {
    storage?.removeItem(promptKey);
  } catch {
    // Nothing was stored.
  }
}

/** An SSH terminal socket's query. A style alone applies where the host's setting is on. */
export function sshPromptQuery(p: PromptPrefs = loadPromptPrefs()): Record<string, string> | undefined {
  if (p.style === 'off') return undefined;
  return { prompt: p.style, ...(p.ssh && { promptDefault: '1' }), ...(p.root && { promptRoot: '1' }) };
}

/** A local terminal socket's query; the server takes no promptDefault there. */
export function localPromptQuery(p: PromptPrefs = loadPromptPrefs()): Record<string, string> | undefined {
  return p.style === 'off' || !p.local ? undefined : { prompt: p.style };
}
