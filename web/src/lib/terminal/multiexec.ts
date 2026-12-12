// MultiExec (T9.4): the group protocol's words and the lines route. A
// group lives in this window's memory; each member terminal joins it over
// its own socket, and the server checks run_fleet, the user, app session
// and workspace, and the prod confirmation. Lines go through the server,
// which writes them to every member and audits them. Server words are
// checked against fixed lists; anything else is ignored.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';

/** A group ID is 16 random bytes, unpadded base64url (22 characters). */
export const groupIdChars = 22;
/** A line's bounds on the server: 1 to 4096 bytes of UTF-8, one line. */
export const maxLineBytes = 4096;
/** Live mode turns itself off after this long without input, here and on the server. */
export const liveIdleMs = 10 * 60_000;

export const groupStates = ['pending', 'joined', 'refused', 'left'] as const;
export const joinCodes = ['invalid', 'forbidden', 'error', 'not_found', 'confirm_prod', 'rate', 'workspace', 'full', 'groups'] as const;
export const leaveReasons = ['left', 'switched', 'ended', 'moved', 'revoked', 'environment_changed', 'error'] as const;
export const liveReasons = ['user', 'idle', 'empty', 'not_member', 'rate'] as const;
export const lineResults = ['sent', 'ended', 'refused', 'stalled'] as const;
export type LineResult = (typeof lineResults)[number];

/** A terminal's membership as the server last said. */
export interface GroupState {
  id: string;
  state: (typeof groupStates)[number];
  live: boolean;
  /** Why a join was refused. */
  code: string;
  /** Why the terminal left. */
  reason: string;
  /** Why live mode went off. */
  liveReason: string;
}

export function isGroupId(v: unknown): v is string {
  return typeof v === 'string' && v.length === groupIdChars && /^[A-Za-z0-9_-]+$/.test(v);
}

/** A new random group ID. */
export function newGroupId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return btoa(String.fromCharCode(...b))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/** Why a line cannot be sent, or '' when it can. */
export function lineProblem(line: string): string {
  if (line === '') return 'Type a line first.';
  if (/[\r\n\0]/.test(line)) return 'A line cannot hold a line break or a NUL character.';
  // As the server: no control character but TAB, so the text audited is what runs.
  if (/[\x01-\x08\x0b-\x1f\x7f-\x9f]/.test(line)) return 'A line cannot hold control characters.';
  if (new TextEncoder().encode(line).length > maxLineBytes) return 'A line is 4096 bytes at most.';
  return '';
}

/** Words for a refused join, shown as text. */
export const joinTexts: Record<string, string> = {
  invalid: 'The join request was not valid.',
  forbidden: 'You do not have permission to broadcast in this workspace.',
  error: 'The server could not check the join. Try again.',
  not_found: 'The host no longer exists.',
  confirm_prod: 'A prod host joins only after you type prod.',
  rate: 'Too many joins. Wait a minute and try again.',
  workspace: 'A group holds terminals of one workspace only.',
  full: 'The group is full.',
  groups: 'You have too many broadcast groups open.',
};

/** Words for a terminal that left its group, shown as text. */
export const leaveTexts: Record<string, string> = {
  left: 'Left the group.',
  switched: 'Moved to another group.',
  ended: 'The terminal ended.',
  moved: 'The pane moved to another window, so it left the group.',
  revoked: 'You no longer have permission to broadcast here.',
  environment_changed: 'The host became prod after it joined, so it was removed.',
  error: 'The server could not check the membership, so it was removed.',
};

export interface LineAnswer {
  members: { connection: string; hostId: string; result: LineResult }[];
}

function isLineAnswer(v: unknown): v is LineAnswer {
  if (!v || typeof v !== 'object' || !Array.isArray((v as LineAnswer).members)) return false;
  const ms = (v as LineAnswer).members;
  return (
    ms.length <= 16 &&
    ms.every(
      (m) =>
        m &&
        typeof m.connection === 'string' &&
        typeof m.hostId === 'string' &&
        (lineResults as readonly string[]).includes(m.result as string),
    )
  );
}

/**
 * Sends one line to every member of the group (POST …/multiexec/lines).
 * A secret line is a password: the server audits its length only.
 */
export function sendLine(
  api: Api,
  workspace: string,
  body: {
    group: string;
    line: string;
    secret: boolean;
    confirmDestructive: boolean;
    /** The macro the line was expanded from (T9.5), audited with it. */
    macro?: { id: string; revision: number };
  },
): Promise<ApiResult<LineAnswer>> {
  return api.send('POST', `/api/workspaces/${enc(workspace)}/multiexec/lines`, body, isLineAnswer);
}
