// The window's broadcast group (T9.4): the panes asked to join, the
// picker's state, and live mode's fan-out. One group per window: it lives
// in this page's memory, and a pane moved to another window leaves it. The
// server holds the truth: each member's session says whether its terminal
// joined, and only joined terminals in a live group take mirror frames.
import type { Api, ApiResult } from '../api';
import type { Environment } from '../types';
import { isGroupId, liveIdleMs, newGroupId, sendLine, type LineAnswer } from './multiexec';
import type { TerminalSession } from './session.svelte';
import type { Pane } from './tabs.svelte';

const envOrder: (Environment | null)[] = ['prod', 'staging', 'lab', null];

/** Panes with prod first, then staging, lab and none; otherwise in their order. */
export function prodFirst<T extends { environment: Environment | null }>(xs: T[]): T[] {
  return [...xs].sort((a, b) => envOrder.indexOf(a.environment) - envOrder.indexOf(b.environment));
}

export class Broadcast {
  /** The group's ID while this window has one. */
  id = $state<string | null>(null);
  /** The workspace of the group's terminals. */
  workspace = $state('');
  /** The panes asked to join, in the order chosen. */
  members = $state<number[]>([]);
  /** The picker is open, with these panes chosen to start with. */
  picking = $state<number[] | null>(null);
  /**
   * Local terminals added on purpose (R0.11). They are no server-side
   * members: this page sends them the input itself. The session is kept, so
   * a pane opened again is not silently added again.
   */
  #locals = $state.raw<{ pane: number; session: TerminalSession }[]>([]);

  #sessions: Map<number, TerminalSession>;
  #pane: (id: number) => Pane | undefined;
  #now: () => number;
  #lastInput = 0;

  constructor(sessions: Map<number, TerminalSession>, pane: (id: number) => Pane | undefined, now: () => number = () => Date.now()) {
    this.#sessions = sessions;
    this.#pane = pane;
    this.#now = now;
  }

  /** The member's session while it is in this group (asked, joined or refused). */
  sessionOf(id: number): TerminalSession | undefined {
    const s = this.#sessions.get(id);
    return s && this.id !== null && s.group?.id === this.id ? s : undefined;
  }

  /** Panes whose terminal the server says joined. */
  get joined(): number[] {
    return this.members.filter((id) => this.sessionOf(id)?.group?.state === 'joined');
  }

  /** The added local panes whose terminal is still the one added and connected. */
  get locals(): number[] {
    return this.#locals.filter((l) => this.#sessions.get(l.pane) === l.session && l.session.phase === 'connected').map((l) => l.pane);
  }

  /** Every pane added to the group, server members first. */
  get all(): number[] {
    return [...this.members, ...this.#locals.map((l) => l.pane).filter((id) => this.#pane(id))];
  }

  /** An added local pane's session. */
  localSession(id: number): TerminalSession | undefined {
    return this.locals.includes(id) ? this.#sessions.get(id) : undefined;
  }

  /** A broadcast reaches this added local pane: a server member has joined. */
  localReached(id: number): boolean {
    return this.joined.length > 0 && this.locals.includes(id);
  }

  /** Live mode is on for the group, as the server last told a member. */
  get live(): boolean {
    return this.joined.some((id) => this.sessionOf(id)?.group?.live);
  }

  /** How the pane receives broadcast input, or null outside the group. */
  modeOf(id: number): 'line' | 'live' | null {
    if (this.localReached(id)) return this.live ? 'live' : 'line';
    const g = this.sessionOf(id)?.group;
    if (!g || g.state !== 'joined') return null;
    return g.live ? 'live' : 'line';
  }

  /** Opens the picker with these panes chosen. */
  pick(ids: number[]) {
    this.picking = ids;
  }

  /**
   * Starts a group with the panes chosen: a new ID, and each terminal joins
   * over its own socket. prodTyped is the user's typed "prod", sent only
   * for prod hosts. A group already open stops first.
   */
  start(ids: number[], workspace: string, prodTyped: boolean) {
    this.stop();
    const id = newGroupId();
    if (!isGroupId(id)) return;
    this.id = id;
    this.workspace = workspace;
    // SSH terminals only: Telnet (T9.7) and serial (T10.5b2) terminals have no MultiExec.
    this.members = ids.filter((p) => {
      const pane = this.#pane(p);
      return !!pane && pane.kind !== 'telnet' && pane.kind !== 'serial' && pane.kind !== 'local' && pane.workspace === workspace && this.#sessions.has(p);
    });
    // A group of local terminals alone is none: the server sends the lines.
    if (this.members.length === 0) {
      this.id = null;
      this.picking = null;
      return;
    }
    this.#locals = ids.flatMap((p) => {
      const pane = this.#pane(p);
      const session = this.#sessions.get(p);
      return pane?.kind === 'local' && pane.workspace === workspace && session?.phase === 'connected' ? [{ pane: p, session }] : [];
    });
    for (const l of this.#locals) l.session.watchPrompts(true);
    for (const p of this.members) {
      const prod = this.#pane(p)?.environment === 'prod';
      this.#sessions.get(p)?.joinGroup(id, prod && prodTyped);
    }
    this.picking = null;
  }

  /** Every member leaves and the group ends. */
  stop() {
    for (const p of this.members) this.sessionOf(p)?.leaveGroup();
    this.#dropLocals(this.#locals);
    this.id = null;
    this.members = [];
  }

  #dropLocals(gone: { pane: number; session: TerminalSession }[]) {
    for (const l of gone) l.session.watchPrompts(false);
    this.#locals = this.#locals.filter((l) => !gone.includes(l));
  }

  /** Takes one pane out of the group. */
  remove(id: number) {
    this.#dropLocals(this.#locals.filter((l) => l.pane === id));
    this.sessionOf(id)?.leaveGroup();
    this.members = this.members.filter((p) => p !== id);
    if (this.members.length === 0) {
      this.#dropLocals(this.#locals);
      this.id = null;
    }
  }

  /**
   * Sends a line through the server to its members and, only once the server
   * took it for at least one of them, types it into the added local panes.
   * A refused line, or one waiting for its confirmation, writes nothing.
   */
  async sendLine(api: Api, workspace: string, body: Parameters<typeof sendLine>[2]): Promise<ApiResult<LineAnswer>> {
    const added = this.#locals.filter((l) => this.locals.includes(l.pane));
    const res = await sendLine(api, workspace, body);
    if (res.ok && this.id === body.group && res.data.members.some((m) => m.result === 'sent')) {
      // Still added: one removed or closed meanwhile takes nothing.
      for (const l of added) if (this.#locals.includes(l) && this.locals.includes(l.pane)) l.session.input(body.line + '\r');
    }
    return res;
  }

  /** Turns live mode on or off through one joined member; the server tells all. */
  setLive(on: boolean) {
    const first = this.joined[0];
    if (first === undefined) return;
    this.#lastInput = this.#now();
    this.sessionOf(first)?.setLive(on);
  }

  /**
   * Live mode: what the user typed in pane from goes to every other joined
   * member as mirror frames, and to added local panes as typed input. Only user keystrokes and pastes call this,
   * never xterm's own answers to the remote's queries.
   */
  mirror(from: number, data: string | Uint8Array<ArrayBuffer>) {
    if (this.modeOf(from) !== 'live') return;
    this.#lastInput = this.#now();
    for (const p of this.joined) if (p !== from) this.sessionOf(p)?.mirror(data);
    for (const p of this.locals) if (p !== from) this.#sessions.get(p)?.input(data);
  }

  /** Turns live mode off after ten minutes without input; called on a timer. */
  idleCheck() {
    if (this.live && this.#now() - this.#lastInput >= liveIdleMs) this.setLive(false);
  }
}
