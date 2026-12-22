// The text a macro hands to Run Command (T9.5 Decision 4): kept in this
// page's memory only, never in the URL, history or storage, and taken
// once by the Run Command screen, which fills in its command and shows it
// before any preview. A command edited there no longer names the macro.
import type { MacroRef } from './targets';

export interface Handoff {
  workspace: string;
  command: string;
  macro: MacroRef;
  name: string;
}

let pending: Handoff | null = null;

export function handOff(h: Handoff) {
  pending = { ...h, macro: { ...h.macro } };
}

/** The handed-off text for the workspace, once; null if there is none. */
export function takeHandoff(workspace: string): Handoff | null {
  const h = pending;
  pending = null;
  return h && h.workspace === workspace ? h : null;
}

/** Forgets a pending text: at sign-out, so nothing of one user reaches the next. */
export function forgetHandoff() {
  pending = null;
}
