// What a move changes. The server resolves the settings of the moved item
// and of the destination; this only compares the two answers, the way the
// server's own check does (org.InheritedChanges): the item keeps what it
// sets itself and inherits everything else from the destination. The
// server still decides the move.
import { settingKeys, type ResolvedSetting, type ResolvedSettings, type SettingKey } from './api';

export interface Change {
  key: SettingKey;
  label: string;
  from: string;
  to: string;
  /** Whether the change needs an admin: a credential profile (T45), or BMC actions (T219). */
  profile: boolean;
}

/** What is being moved: a host, or a folder with its subtree. */
export type Moved = { host: string } | { folder: string };

const labels: Record<SettingKey, string> = {
  environment: 'environment',
  ssh_credential_profile: 'SSH credential profile',
  bmc_credential_profile: 'BMC credential profile',
  jump_host: 'jump host',
  ssh_user: 'SSH user',
  ssh_port: 'SSH port',
  default_tags: 'default tags',
  terminal_font_size: 'terminal font size',
  host_stats: 'host statistics',
  shell_prompt: 'shell prompt',
  bmc_actions: 'BMC power and virtual media',
};

const profileKeys: readonly SettingKey[] = ['ssh_credential_profile', 'bmc_credential_profile'];

/** Whether the moved item sets the key itself, so a move does not change it. */
function ownSetting(moved: Moved, r: ResolvedSetting): boolean {
  if ('host' in moved) return r.source === 'host';
  return r.source === 'folder' && r.folderId === moved.folder;
}

/**
 * Describes a value for the user. hostName names a jump host from the
 * hosts the tree has loaded; an unknown one shows its ID.
 */
export function describe(key: SettingKey, r: ResolvedSetting | null, hostName: (id: string) => string | undefined): string {
  const v = r?.value ?? null;
  // Unset host statistics (T9.1 Decision 9) and BMC actions (T219) are off.
  if (key === 'host_stats' || key === 'bmc_actions') return v === true ? 'on' : 'off';
  if (v === null) return 'not set';
  if (key === 'shell_prompt') return v === true ? 'on' : 'off';
  if (profileKeys.includes(key)) return r!.name ?? 'Unknown profile';
  if (key === 'jump_host' && typeof v === 'string') return hostName(v) ?? `host ${v}`;
  if (key === 'default_tags' && Array.isArray(v)) return v.length > 0 ? v.join(', ') : 'none';
  return String(v);
}

const fromWorkspace: ResolvedSetting = { value: true, source: 'workspace', folderId: null, path: [], name: null };

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/**
 * Lists each inherited setting whose value differs after the move. item is
 * the moved item's resolved settings; dest is the destination folder's, or
 * null for the top level or outside any folder, where only the workspace's
 * own setting of BMC actions (workspaceActions) is inherited.
 */
export function inheritedChanges(
  moved: Moved,
  item: ResolvedSettings,
  dest: ResolvedSettings | null,
  hostName: (id: string) => string | undefined = () => undefined,
  workspaceActions = false,
): Change[] {
  const out: Change[] = [];
  for (const key of settingKeys) {
    const now = item[key];
    if (ownSetting(moved, now)) continue;
    const next = dest ? dest[key] : key === 'bmc_actions' && workspaceActions ? fromWorkspace : null;
    // Unset and off are the same for BMC actions, as the server compares them.
    if (key === 'bmc_actions' ? (now.value === true) === (next?.value === true) : same(now.value, next?.value)) continue;
    out.push({
      key,
      label: labels[key],
      from: describe(key, now, hostName),
      to: describe(key, next, hostName),
      profile: profileKeys.includes(key) || key === 'bmc_actions',
    });
  }
  return out;
}

/** Whether two previews list the same changes, in the same order. */
export function sameChanges(a: Change[], b: Change[]): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * A move in progress: choosing the destination (keyboard), or its preview.
 * stale is set when the settings changed between the preview and Move, so
 * the new preview is shown instead of moving (T19, T45).
 */
export type MoveStep =
  | { phase: 'pick' }
  | { phase: 'preview'; dest: string | null; changes: Change[]; error: string; stale?: boolean };
