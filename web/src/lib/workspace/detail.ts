// What the detail panel says about settings: where each value comes from,
// as the server resolved it, and the own-settings object a form sends.
import type { OwnSettings, ResolvedSetting, SettingKey } from './api';
import { describe } from './move';

export const settingLabels: Record<SettingKey, string> = {
  environment: 'Environment',
  ssh_credential_profile: 'SSH credential profile',
  bmc_credential_profile: 'BMC credential profile',
  jump_host: 'Jump host',
  ssh_user: 'SSH user',
  ssh_port: 'SSH port',
  default_tags: 'Default tags',
  terminal_font_size: 'Terminal font size',
  host_stats: 'Host statistics',
  shell_prompt: 'Shell prompt',
  bmc_actions: 'BMC power and virtual media',
};

export const profileKeys: readonly SettingKey[] = ['ssh_credential_profile', 'bmc_credential_profile'];

export const profileReason = 'Only workspace admins can change credential profiles.';

/** The keys only a workspace admin changes, also by moving a host (T45, T219). */
export const adminKeys: readonly SettingKey[] = [...profileKeys, 'bmc_actions'];

export const bmcActionsReason = 'Only workspace admins can turn BMC power actions and virtual media on or off.';

/** What is selected: a host, or a folder. */
export type Subject = { host: string } | { folder: string };

/**
 * Where a resolved value comes from: the selection itself, the folder it
 * is inherited from (its path, from the server), or nowhere.
 */
export function sourceText(r: ResolvedSetting, subject: Subject): string {
  if (r.source === 'host') return 'Set on this host';
  if (r.source === 'folder') {
    if (r.sourceHidden) return 'From a parent folder';
    if ('folder' in subject && r.folderId === subject.folder) return 'Set on this folder';
    return r.path.length > 0 ? `From ${r.path.join(' / ')}` : 'From a parent folder';
  }
  if (r.source === 'workspace') return 'From the workspace settings';
  return 'Not set';
}

/** A resolved value for people; profiles by name only, never anything else about them. */
export function valueText(key: SettingKey, r: ResolvedSetting, hostName: (id: string) => string | undefined): string {
  if (r.valueHidden) return 'A host you cannot view';
  const text = describe(key, r, hostName);
  return text === 'not set' ? 'Not set' : text;
}

/** One key of a settings form: whether the selection sets it, and its value as typed. */
export interface Field {
  set: boolean;
  value: string;
}

export type Form = Record<SettingKey, Field>;

/** The form for a selection's own settings. */
export function formOf(own: OwnSettings, keys: readonly SettingKey[]): Form {
  const out = {} as Form;
  for (const key of keys) {
    const v = own[key];
    const set = v !== undefined;
    let value = '';
    if (Array.isArray(v)) value = v.join('\n');
    else if (set) value = String(v);
    out[key] = { set, value };
  }
  return out;
}

/** Bounds of terminal_font_size, as the server checks them (U1). */
export const minFontSize = 8;
export const maxFontSize = 32;
/** The terminal's font size when nothing sets one. */
export const defaultFontSize = 14;
export const fontSizeHelp = `The terminal font size must be a whole number from ${minFontSize} to ${maxFontSize}.`;

/** A typed font size, or null when it is not a whole number in bounds. */
export function fontSizeOf(text: string): number | null {
  const t = text.trim();
  if (!/^\d{1,2}$/.test(t)) return null;
  const n = Number(t);
  return n >= minFontSize && n <= maxFontSize ? n : null;
}

/**
 * The help next to host_stats (T9.1 Decision 9): why it is off by default
 * and what it runs.
 */
export const hostStatsHelp =
  'Off unless set. When on, terminals on these hosts run one fixed, read-only command every 5 s to show CPU, memory, disk ' +
  'and network. A host whose SSH key or sshd forces a command (command= in authorized_keys, ForceCommand) runs that ' +
  'command instead on every poll, and some hosts log each run. Turn it on only for hosts you know; consider leaving it ' +
  'off on prod folders.';

/** The help next to shell_prompt (R0.12). */
export const shellPromptHelp =
  'Where nothing is set, each user’s own default applies, never on prod. When on, SSH terminals whose login shell is bash ' +
  'or zsh start with the Lumarack prompt in the user’s style (none for a user who chose Off). One fixed command asks the ' +
  'host for its shell first; nothing is written on the host.';

/** The help next to bmc_actions (R0.19). */
export const bmcActionsHelp =
  'Off unless set. When on, members with the power right can switch the server on and off through its BMC and mount images. ' +
  'Terminals, and restarting over SSH, are not affected.';

/** Tags typed one per line, without blank lines. */
export function linesOf(text: string): string[] {
  return text
    .split('\n')
    .map((t) => t.trim())
    .filter((t) => t !== '');
}

/**
 * The own-settings object to send. Keys the caller may not change (fixed)
 * are sent as they were read, so a form can never change them. A port that
 * is not a whole number is refused here with a message; every other value
 * is checked by the server.
 */
export function ownOf(form: Form, before: OwnSettings, fixed: readonly SettingKey[]): OwnSettings | string {
  const out: OwnSettings = {};
  for (const [k, f] of Object.entries(form) as [SettingKey, Field][]) {
    if (fixed.includes(k)) {
      if (before[k] !== undefined) out[k] = before[k];
      continue;
    }
    if (!f.set) continue;
    if (k === 'ssh_port') {
      if (!/^\d{1,5}$/.test(f.value.trim())) return 'The SSH port must be a whole number between 1 and 65535.';
      out[k] = Number(f.value.trim());
    } else if (k === 'terminal_font_size') {
      const n = fontSizeOf(f.value);
      if (n === null) return fontSizeHelp;
      out[k] = n;
    } else if (k === 'default_tags') {
      out[k] = linesOf(f.value);
    } else if (k === 'host_stats' || k === 'shell_prompt' || k === 'bmc_actions') {
      if (f.value !== 'true' && f.value !== 'false') return `Choose on or off for ${settingLabels[k].toLowerCase()}.`;
      out[k] = f.value === 'true';
    } else {
      out[k] = f.value;
    }
  }
  return out;
}
