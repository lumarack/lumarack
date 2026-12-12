// One workspace's macros and the user's macro state (T9.5b): the list,
// the button bar, the shortcuts, and the last revision of each shared
// macro the user sent, kept in the T9.2d preferences store for the change
// flag. The server decides every write.
import { errorText, type Api } from '../api';
import {
  createMacro,
  deleteMacro,
  getMacroPrefs,
  listMacros,
  macroRevisions,
  putMacroPrefs,
  updateMacro,
  type MacroInput,
  type MacroPrefs,
} from './api';
import { maxPinned, type Macro, type Revision, type Scope } from './macro';

const emptyPrefs = (): MacroPrefs => ({ sent: {}, shortcuts: {}, pinned: [] });

/** What a save answers: the macro, or why it failed (and whether it changed underneath). */
export type SaveResult = { ok: true; macro: Macro } | { ok: false; message: string; changed: boolean };

export class MacroStore {
  readonly workspace: string;
  macros = $state<Macro[]>([]);
  prefs = $state<MacroPrefs>(emptyPrefs());
  phase = $state<'loading' | 'ready' | 'failed'>('loading');
  error = $state('');
  #api: Api;
  #gen = 0;

  constructor(api: Api, workspace: string) {
    this.#api = api;
    this.workspace = workspace;
  }

  async load() {
    const at = ++this.#gen;
    const [list, prefs] = await Promise.all([listMacros(this.#api, this.workspace), getMacroPrefs(this.#api, this.workspace)]);
    if (at !== this.#gen) return;
    if (!list.ok) {
      this.phase = 'failed';
      this.error = errorText(list);
      return;
    }
    this.macros = list.data;
    this.prefs = prefs.ok ? prefs.data : emptyPrefs();
    this.phase = 'ready';
    this.error = '';
  }

  byId(id: string): Macro | undefined {
    return this.macros.find((m) => m.id === id);
  }

  /** The user's shortcut for a macro: its own for personal, the preference for shared. */
  shortcutOf(m: Macro): string {
    return m.scope === 'personal' ? m.shortcut : (this.prefs.shortcuts[m.id] ?? '');
  }

  /** The macro a shortcut opens, if any. */
  byShortcut(key: string): Macro | undefined {
    return this.macros.find((m) => this.shortcutOf(m) === key);
  }

  /** The button bar's macros, in order; ones that are gone are left out. */
  get pinned(): Macro[] {
    return this.prefs.pinned.flatMap((id) => this.byId(id) ?? []);
  }

  isPinned(m: Macro): boolean {
    return this.prefs.pinned.includes(m.id);
  }

  /**
   * The revision of a shared macro the user last sent; null if never (or
   * for a personal macro, which only its owner changes).
   */
  lastSent(m: Macro): number | null {
    return m.scope === 'shared' ? (this.prefs.sent[m.id] ?? null) : null;
  }

  /** Whether sending needs the change flag first: a shared macro not sent at this revision. */
  needsReview(m: Macro): boolean {
    return m.scope === 'shared' && this.lastSent(m) !== m.revision;
  }

  async revisions(m: Macro): Promise<Revision[] | string> {
    const res = await macroRevisions(this.#api, this.workspace, m.id);
    return res.ok ? res.data : errorText(res);
  }

  /** Stores the preferences, dropping macros that are gone; '' or why it failed. */
  async #savePrefs(p: MacroPrefs): Promise<string> {
    const shared = new Set(this.macros.filter((m) => m.scope === 'shared').map((m) => m.id));
    const all = new Set(this.macros.map((m) => m.id));
    const next: MacroPrefs = {
      sent: Object.fromEntries(Object.entries(p.sent).filter(([id]) => shared.has(id))),
      shortcuts: Object.fromEntries(Object.entries(p.shortcuts).filter(([id]) => shared.has(id))),
      pinned: p.pinned.filter((id) => all.has(id)).slice(0, maxPinned),
    };
    const res = await putMacroPrefs(this.#api, this.workspace, next);
    if (!res.ok) return errorText(res);
    this.prefs = next;
    return '';
  }

  /** Remembers that the user sent a shared macro at its revision. */
  async markSent(m: Macro): Promise<void> {
    if (m.scope !== 'shared' || this.prefs.sent[m.id] === m.revision) return;
    await this.#savePrefs({ ...this.prefs, sent: { ...this.prefs.sent, [m.id]: m.revision } });
  }

  async setPinned(m: Macro, on: boolean): Promise<string> {
    const rest = this.prefs.pinned.filter((id) => id !== m.id);
    if (on && rest.length >= maxPinned) return `The button bar holds ${maxPinned} macros at most.`;
    return this.#savePrefs({ ...this.prefs, pinned: on ? [...rest, m.id] : rest });
  }

  /** Whether a shortcut is taken by another macro of the user here. */
  shortcutTaken(key: string, except: string | null): Macro | undefined {
    return key ? this.macros.find((m) => m.id !== except && this.shortcutOf(m) === key) : undefined;
  }

  /** Sets the user's shortcut for a shared macro ('' clears it). */
  async setSharedShortcut(m: Macro, key: string): Promise<string> {
    const shortcuts = { ...this.prefs.shortcuts };
    if (key) shortcuts[m.id] = key;
    else delete shortcuts[m.id];
    return this.#savePrefs({ ...this.prefs, shortcuts });
  }

  async create(scope: Scope, input: MacroInput): Promise<SaveResult> {
    const res = await createMacro(this.#api, this.workspace, scope, input);
    if (!res.ok) return { ok: false, message: errorText(res), changed: false };
    this.macros = [...this.macros, res.data];
    return { ok: true, macro: res.data };
  }

  async update(m: Macro, input: Partial<MacroInput>): Promise<SaveResult> {
    const res = await updateMacro(this.#api, this.workspace, m.scope, m.id, m.revision, input);
    if (!res.ok) {
      const changed = res.code === 'macro_changed';
      if (changed) void this.load();
      return { ok: false, message: changed ? 'Someone changed this macro since you opened it. It was reloaded: check it and save again.' : errorText(res), changed };
    }
    this.macros = this.macros.map((x) => (x.id === m.id ? res.data : x));
    return { ok: true, macro: res.data };
  }

  async remove(m: Macro): Promise<string> {
    const res = await deleteMacro(this.#api, this.workspace, m.scope, m.id);
    if (!res.ok && res.status !== 404) return errorText(res);
    this.macros = this.macros.filter((x) => x.id !== m.id);
    if (this.prefs.pinned.includes(m.id) || this.prefs.shortcuts[m.id] || this.prefs.sent[m.id]) await this.#savePrefs(this.prefs);
    return '';
  }
}
