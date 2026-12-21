// The window's broadcast group (T9.4): the panes asked to join, the
// picker's state, and live mode's fan-out. One group per window: it lives
// in this page's memory, and a pane moved to another window leaves it. The
// server holds the truth: each member's session says whether its terminal
// joined, and only joined terminals in a live group take mirror frames.
import type { Environment } from '../types';
import { isGroupId, liveIdleMs, newGroupId } from './multiexec';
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

  /** Live mode is on for the group, as the server last told a member. */
  get live(): boolean {
    return this.joined.some((id) => this.sessionOf(id)?.group?.live);
  }

  /** How the pane receives broadcast input, or null outside the group. */
  modeOf(id: number): 'line' | 'live' | null {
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
      return !!pane && pane.kind !== 'telnet' && pane.kind !== 'serial' && pane.workspace === workspace && this.#sessions.has(p);
    });
    for (const p of this.members) {
      const prod = this.#pane(p)?.environment === 'prod';
      this.#sessions.get(p)?.joinGroup(id, prod && prodTyped);
    }
    this.picking = null;
  }

  /** Every member leaves and the group ends. */
  stop() {
    for (const p of this.members) this.sessionOf(p)?.leaveGroup();
    this.id = null;
    this.members = [];
  }

  /** Takes one pane out of the group. */
  remove(id: number) {
    this.sessionOf(id)?.leaveGroup();
    this.members = this.members.filter((p) => p !== id);
    if (this.members.length === 0) this.id = null;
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
   * member as mirror frames. Only user keystrokes and pastes call this,
   * never xterm's own answers to the remote's queries.
   */
  mirror(from: number, data: string | Uint8Array<ArrayBuffer>) {
    if (!this.members.includes(from) || this.modeOf(from) !== 'live') return;
    this.#lastInput = this.#now();
    for (const p of this.joined) if (p !== from) this.sessionOf(p)?.mirror(data);
  }

  /** Turns live mode off after ten minutes without input; called on a timer. */
  idleCheck() {
    if (this.live && this.#now() - this.#lastInput >= liveIdleMs) this.setLive(false);
  }
}
