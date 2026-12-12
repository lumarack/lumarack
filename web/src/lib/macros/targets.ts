// Where a macro's final text can go (T9.5 Decision 4): the focused pane,
// the window's MultiExec group (T9.4's line route) or Run Command (T9.3's
// preview). The workspace page builds them; the send dialog only calls
// them, after the user saw the final text.
import type { ApiResult } from '../api';
import type { LineAnswer } from '../terminal/multiexec';
import type { InsertResult } from '../terminal/tabs.svelte';
import type { Environment } from '../types';

/** The macro a text was expanded from, which fleet targets audit with it. */
export interface MacroRef {
  id: string;
  revision: number;
}

export interface PaneTarget {
  hostName: string;
  environment: Environment | null;
  /** The pane is in a live broadcast group: its input would reach the others. */
  live: boolean;
  /** The remote turned bracketed paste on (ESC[?2004h), so a multi-line paste waits for Enter. */
  bracketedPaste(): boolean;
  /**
   * Types text as a paste, then Enter when run. Several lines while
   * bracketed paste is off are refused ('not_bracketed') unless the user
   * confirmed that each line runs.
   */
  insert(text: string, run: boolean, linesConfirmed?: boolean): InsertResult;
}

export interface GroupTarget {
  /** Terminals that joined. */
  joined: number;
  hasProd: boolean;
  send(line: string, macro: MacroRef, confirmDestructive: boolean): Promise<ApiResult<LineAnswer>>;
}

export interface SendTargets {
  pane: PaneTarget | null;
  group: GroupTarget | null;
  /** Opens Run Command with the text filled in; null without run_fleet. */
  run: ((text: string, macro: MacroRef) => void) | null;
  /** Terminals on this page, which close when Run Command opens (another page). */
  openTerminals: number;
}
