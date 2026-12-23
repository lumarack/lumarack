// Messages between the app's own windows (T9.2b). A pop-out is a
// same-origin window of /popout, opened from a click with window.open.
//
// - Tickets (T71) travel only by postMessage to the one target window, with
//   the app origin as targetOrigin, and are taken only from a message whose
//   origin is the app's and whose source is the expected window. Never by
//   BroadcastChannel, which every same-origin document receives.
// - The BroadcastChannel carries descriptors only: which window holds which
//   panes, that a window closed, and on the desktop that a handoff waits.
// - Every message is checked by shape; anything else is dropped whole.
import { teamId } from '../team/team';
import type { Environment } from '../types';
import { savedTabsOf, type SavedTab } from './layouts';
import { sessionTabsOf, type SessionTab } from './last-session';
import type { TerminalTarget } from './tabs.svelte';

/** A pane as another window sees it: where it connects, never a secret. */
export type PaneDescriptor = TerminalTarget;

/** A descriptor with the reattach ticket of its detached terminal. */
export interface PaneHandoff extends PaneDescriptor {
  ticket: string;
}

export const channelName = 'lumarack-windows';
/** The desktop main window, as a handoff target (T9.2c); never a window ID. */
export const mainWindowId = 'main';
export const popoutPath = '/popout';
/** A window's ID: the same shape the desktop window route takes (T9.2c). */
export const windowIdPattern = /^[a-z0-9]{16}$/;
/** The server's ticket: 32 random bytes, base64url without padding. */
const ticketPattern = /^[A-Za-z0-9_-]{43}$/;
const idPattern = /^[A-Za-z0-9_-]{1,64}$/;
const environments: (Environment | null)[] = ['prod', 'staging', 'lab', null];
/** A tab holds at most 8 panes; a window at most 16 (the per-user terminal cap). */
export const maxWindowPanes = 16;

/** A new window ID from crypto.getRandomValues: 16 of [a-z0-9]. */
export function newWindowId(): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const out: string[] = [];
  const b = new Uint8Array(1);
  // Rejection sampling keeps every character equally likely.
  while (out.length < 16) {
    crypto.getRandomValues(b);
    if (b[0] < 252) out.push(alphabet[b[0] % 36]);
  }
  return out.join('');
}

export const isTicket = (v: unknown): v is string => typeof v === 'string' && ticketPattern.test(v);
export const isWindowId = (v: unknown): v is string => typeof v === 'string' && windowIdPattern.test(v);

const str = (v: unknown, max: number): v is string => typeof v === 'string' && v.length > 0 && v.length <= max;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** A copy of v's descriptor fields if v is a well-formed descriptor; null otherwise. */
export function descriptorOf(v: unknown): PaneDescriptor | null {
  if (!isObj(v)) return null;
  const { workspace, hostId, hostName, environment, endpointId, endpoint } = v;
  if (typeof workspace !== 'string' || !idPattern.test(workspace)) return null;
  if (typeof hostId !== 'string' || !idPattern.test(hostId)) return null;
  if (typeof endpointId !== 'string' || !idPattern.test(endpointId)) return null;
  if (!str(hostName, 255) || !str(endpoint, 300)) return null;
  if (!environments.includes(environment as Environment | null)) return null;
  return { workspace, hostId, hostName, environment: environment as Environment | null, endpointId, endpoint };
}

/** A copy of v's descriptor and ticket if both are well-formed; null otherwise. */
export function handoffOf(v: unknown): PaneHandoff | null {
  const d = descriptorOf(v);
  return d && isObj(v) && isTicket(v.ticket) ? { ...d, ticket: v.ticket } : null;
}

/** Only the descriptor fields of p, so nothing else of a pane leaves the window. */
export const toDescriptor = (p: PaneDescriptor): PaneDescriptor => ({
  workspace: p.workspace,
  hostId: p.hostId,
  hostName: p.hostName,
  environment: p.environment,
  endpointId: p.endpointId,
  endpoint: p.endpoint,
});

// postMessage between a pop-out and its opener.

/** Pop-out → opener: "I am window w and ready for my panes." */
export interface Hello {
  type: 'lumarack.hello';
  window: string;
}
/** Opener → pop-out w: the panes to attach, with their tickets. */
export interface Panes {
  type: 'lumarack.panes';
  window: string;
  panes: PaneHandoff[];
}
/** Pop-out → opener: panes moved back, with their tickets. */
export interface Return {
  type: 'lumarack.return';
  window: string;
  panes: PaneHandoff[];
}
/**
 * Opener → pop-out w (web, T9.2d): a saved layout's tabs, to open disconnected.
 * IDs only. connect (R0.10): recovering the last session, SSH panes connect.
 */
export interface Restore {
  type: 'lumarack.restore';
  window: string;
  workspace: string;
  tabs: SavedTab[];
  connect?: true;
}
export type WindowMessage = Hello | Panes | Return | Restore;

/** v as a window message if its shape is exact; a malformed pane drops the whole message. */
export function windowMessageOf(v: unknown): WindowMessage | null {
  if (!isObj(v) || !isWindowId(v.window)) return null;
  if (v.type === 'lumarack.hello') return { type: v.type, window: v.window };
  if (v.type === 'lumarack.restore') {
    const tabs = savedTabsOf(v.tabs);
    const connect = v.connect === true;
    return tabs && Object.keys(v).length === (connect ? 5 : 4) && typeof v.workspace === 'string' && idPattern.test(v.workspace)
      ? { type: v.type, window: v.window, workspace: v.workspace, tabs, ...(connect ? { connect } : {}) }
      : null;
  }
  if (v.type !== 'lumarack.panes' && v.type !== 'lumarack.return') return null;
  if (!Array.isArray(v.panes) || v.panes.length === 0 || v.panes.length > maxWindowPanes) return null;
  const panes = v.panes.map(handoffOf);
  if (panes.some((p) => !p)) return null;
  return { type: v.type, window: v.window, panes: panes as PaneHandoff[] };
}

/**
 * A message event from the expected window of this app, or null: the
 * origin must be this page's, and the source the one window expected.
 */
export function fromWindow(e: MessageEvent, expected: (source: MessageEventSource | null) => boolean): WindowMessage | null {
  if (e.origin !== location.origin || !e.source || !expected(e.source)) return null;
  return windowMessageOf(e.data);
}

/** Sends m to the one window w, only if it shows this app's origin. */
export function post(w: Window | null, m: WindowMessage) {
  if (w && !w.closed) w.postMessage(m, location.origin);
}

// BroadcastChannel: descriptors only.

/** A pop-out's current panes, sent when they change and when asked. */
export interface WindowState {
  type: 'state';
  window: string;
  panes: PaneDescriptor[];
}
/** A pop-out closed. */
export interface WindowGone {
  type: 'gone';
  window: string;
}
/** A main window asks every pop-out to send its state. */
export interface WindowQuery {
  type: 'query';
}
/** Desktop (T9.2c): a handoff waits for window w, or the main window. Never the tickets. */
export interface HandoffWaiting {
  type: 'handoff';
  window: string;
}
/** A main window asks every pop-out for its arrangement in a workspace (saving a layout, T9.2d). */
export interface LayoutQuery {
  type: 'layout-query';
  workspace: string;
}
/** A pop-out's tabs in the asked workspace: IDs only. */
export interface LayoutReply {
  type: 'layout';
  window: string;
  tabs: SavedTab[];
}
/** A new pop-out asks whether it was opened to restore a layout (T9.2d). */
export interface RestoreAsk {
  type: 'restore-ask';
  window: string;
}
/** The main window's answer: the pop-out's saved tabs, to open disconnected. IDs only. */
export interface RestoreGive {
  type: 'restore';
  window: string;
  workspace: string;
  tabs: SavedTab[];
  connect?: true;
}
/** A pop-out's arrangement over every workspace, for the last session (R0.10): IDs only. */
export interface SessionState {
  type: 'session';
  window: string;
  tabs: SessionTab[];
}
export type ChannelMessage =
  | WindowState
  | WindowGone
  | WindowQuery
  | HandoffWaiting
  | LayoutQuery
  | LayoutReply
  | RestoreAsk
  | RestoreGive
  | SessionState;

/** The layout messages (T9.2d), by exact shape; null for anything else. */
function layoutMessageOf(v: Record<string, unknown>): ChannelMessage | null {
  const n = Object.keys(v).length;
  if (v.type === 'layout-query')
    return n === 2 && typeof v.workspace === 'string' && idPattern.test(v.workspace) ? { type: v.type, workspace: v.workspace } : null;
  if (!isWindowId(v.window)) return null;
  if (v.type === 'restore-ask') return n === 2 ? { type: v.type, window: v.window } : null;
  const tabs = savedTabsOf(v.tabs);
  if (!tabs) return null;
  if (v.type === 'layout') return n === 3 ? { type: v.type, window: v.window, tabs } : null;
  const connect = v.connect === true;
  if (v.type === 'restore' && n === (connect ? 5 : 4) && typeof v.workspace === 'string' && idPattern.test(v.workspace))
    return { type: v.type, window: v.window, workspace: v.workspace, tabs, ...(connect ? { connect } : {}) };
  return null;
}

/** v as a channel message if its shape is exact; anything with a ticket is dropped. */
export function channelMessageOf(v: unknown): ChannelMessage | null {
  if (!isObj(v)) return null;
  if (v.type === 'query') return Object.keys(v).length === 1 ? { type: 'query' } : null;
  if (v.type === 'layout-query' || v.type === 'layout' || v.type === 'restore-ask' || v.type === 'restore') return layoutMessageOf(v);
  if (v.type === 'handoff')
    return Object.keys(v).length === 2 && (v.window === mainWindowId || isWindowId(v.window)) ? { type: 'handoff', window: v.window as string } : null;
  if (!isWindowId(v.window)) return null;
  if (v.type === 'gone') return Object.keys(v).length === 2 ? { type: 'gone', window: v.window } : null;
  if (v.type === 'session') {
    const tabs = Object.keys(v).length === 3 ? sessionTabsOf(v.tabs) : null;
    return tabs && { type: 'session', window: v.window, tabs };
  }
  if (v.type !== 'state' || Object.keys(v).length !== 3 || !Array.isArray(v.panes) || v.panes.length > maxWindowPanes) return null;
  // A descriptor with any field beyond its own (a ticket, say) is not one.
  if (v.panes.some((p) => !isObj(p) || Object.keys(p).length !== 6)) return null;
  const panes = v.panes.map(descriptorOf);
  if (panes.some((p) => !p)) return null;
  return { type: 'state', window: v.window, panes: panes as PaneDescriptor[] };
}

/** The signed-in user of this page, set by the app shell. */
let channelUser = '';

/** Names the channel after the user, so that a window of another user's session is never heard (T103). */
export function setChannelUser(id: string) {
  channelUser = teamId && id ? `${teamId}:${id}` : id;
}

/** The window channel, or null where the browser has none. */
export function openChannel(): BroadcastChannel | null {
  if (typeof BroadcastChannel !== 'function') return null;
  return new BroadcastChannel(channelUser ? `${channelName}:${channelUser}` : channelName);
}
