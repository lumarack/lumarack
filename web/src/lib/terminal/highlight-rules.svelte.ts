// The user's keyword highlighting rules (T9.6 Decision 4): one list per
// user, kept by the server (GET/PUT/DELETE /api/prefs/highlight-rules),
// read once per page and shared by its terminals and players. Until the
// user saves a list, the built-in rules apply. Every answer is checked
// again: a rule that breaks the server's own bounds is dropped.
import { getContext, setContext } from 'svelte';
import { errorText, type Api } from '../api';
import { builtinRules, highlightColors, maxRules, termProblem, type HighlightColor, type HighlightRule } from './highlight';

const path = '/api/prefs/highlight-rules';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isColor = (v: unknown): v is HighlightColor => typeof v === 'string' && (highlightColors as readonly string[]).includes(v);

/** A rule from the server, or null when it breaks a bound. */
export function ruleOf(v: unknown): HighlightRule | null {
  if (!isObj(v) || typeof v.term !== 'string' || termProblem(v.term) || !isColor(v.color)) return null;
  return { term: v.term, color: v.color, wholeWord: v.wholeWord === true, caseSensitive: v.caseSensitive === true, enabled: v.enabled === true };
}

/** The server's answer: the user's rules and whether they saved any; null when malformed. */
export function rulesOf(d: unknown): { saved: boolean; rules: HighlightRule[] } | null {
  if (!isObj(d) || typeof d.saved !== 'boolean' || !Array.isArray(d.rules)) return null;
  const seen = new Set<string>();
  const rules: HighlightRule[] = [];
  for (const v of d.rules.slice(0, maxRules)) {
    const r = ruleOf(v);
    if (r && !seen.has(r.term)) {
      seen.add(r.term);
      rules.push(r);
    }
  }
  return { saved: d.saved, rules };
}

/** Why a list cannot be saved, or '' when it can. */
export function rulesProblem(rules: readonly HighlightRule[]): string {
  if (rules.length > maxRules) return `Keep at most ${maxRules} rules.`;
  const seen = new Set<string>();
  for (const r of rules) {
    const p = termProblem(r.term);
    if (p) return `“${r.term.slice(0, 64)}”: ${p}`;
    if (!isColor(r.color)) return 'Choose a colour from the list.';
    if (seen.has(r.term)) return `“${r.term}” is in the list twice.`;
    seen.add(r.term);
  }
  return '';
}

/** The page's copy of the user's rules. */
export class HighlightRules {
  rules = $state<readonly HighlightRule[]>(builtinRules);
  /** Whether the user saved their own list. */
  saved = $state(false);
  #api: Api;
  #loading: Promise<void> | null = null;
  /** Changes on sign-out, so a reply for the user before is dropped. */
  #generation = 0;

  constructor(api: Api) {
    this.#api = api;
  }

  /** Reads the user's rules once; the built-in rules stay on failure. */
  load(): Promise<void> {
    const gen = this.#generation;
    this.#loading ??= (async () => {
      const res = await this.#api.send('GET', path);
      const got = res.ok ? rulesOf(res.data) : null;
      if (gen !== this.#generation) return;
      if (got?.saved) {
        this.rules = got.rules;
        this.saved = true;
      }
    })();
    return this.#loading;
  }

  /** Saves the list; '' on success, else why not. */
  async save(rules: readonly HighlightRule[]): Promise<string> {
    const problem = rulesProblem(rules);
    if (problem) return problem;
    const clean = rules.map(({ term, color, wholeWord, caseSensitive, enabled }) => ({ term, color, wholeWord, caseSensitive, enabled }));
    const gen = this.#generation;
    const res = await this.#api.send<undefined>('PUT', path, { rules: clean });
    // Signed out meanwhile: the page belongs to the next user now.
    if (gen !== this.#generation) return '';
    if (!res.ok) return errorText(res);
    this.rules = clean;
    this.saved = true;
    return '';
  }

  /** Forgets the user's rules on sign-out; the next load reads them again. */
  forget() {
    this.#generation++;
    this.#loading = null;
    this.rules = builtinRules;
    this.saved = false;
  }

  /** Deletes the user's list, so the built-in rules apply again. */
  async reset(): Promise<string> {
    const gen = this.#generation;
    const res = await this.#api.send<undefined>('DELETE', path);
    if (gen !== this.#generation) return '';
    if (!res.ok) return errorText(res);
    this.rules = builtinRules;
    this.saved = false;
    return '';
  }
}

const key = Symbol('highlight-rules');

/** Makes the rules available to every terminal below the caller. */
export function setHighlightRules(r: HighlightRules): HighlightRules {
  return setContext(key, r);
}

/** The page's rules, or undefined outside the app shell (the built-in rules then apply). */
export function getHighlightRules(): HighlightRules | undefined {
  return getContext<HighlightRules | undefined>(key);
}

/** The context setHighlightRules creates, for rendering a component in a test. */
export function highlightContext(r: HighlightRules): Map<symbol, HighlightRules> {
  return new Map([[key, r]]);
}
