// The text a macro hands to Run Command (T9.5 Decision 4), and what the
// assistant hands to Run Command or the runbook editor (R0.12): kept in
// this page's memory only, never in the URL, history or storage, and taken
// once by that screen, which fills it in and shows it before any preview or
// save. A command edited there no longer names the macro.
import type { MacroRef } from './targets';

export interface Handoff {
  workspace: string;
  command: string;
  /** Absent for the assistant's text, which no audit event names. */
  macro?: MacroRef;
  name?: string;
}

let pending: Handoff | null = null;

export function handOff(h: Handoff) {
  pending = { ...h, ...(h.macro ? { macro: { ...h.macro } } : {}) };
}

/** The handed-off text for the workspace, once; null if there is none. */
export function takeHandoff(workspace: string): Handoff | null {
  const h = pending;
  pending = null;
  return h && h.workspace === workspace ? h : null;
}

let draft: { workspace: string; body: string } | null = null;

export function handOffRunbook(workspace: string, body: string) {
  draft = { workspace, body };
}

/** The handed-off runbook text for the workspace, once; null if there is none. */
export function takeRunbookDraft(workspace: string): string | null {
  const d = draft;
  draft = null;
  return d && d.workspace === workspace ? d.body : null;
}

/** Forgets a pending text: at sign-out, so nothing of one user reaches the next. */
export function forgetHandoff() {
  pending = null;
  draft = null;
}
