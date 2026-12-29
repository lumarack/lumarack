// The user's own settings (R0.10): one object per user, kept by the server
// (GET/PUT/DELETE /api/prefs/settings), read once per page and shared by
// every screen. A field left out keeps its default. Every answer is checked
// again here: a value outside the server's own bounds is dropped.
import { getContext, setContext } from 'svelte';
import { errorText, type Api } from '../api';

const path = '/api/prefs/settings';

export const themes = ['system', 'light', 'dark', 'midnight', 'paper', 'contrast'] as const;
export const terminalThemes = ['app', 'dracula', 'nord', 'gruvbox-dark', 'gruvbox-light', 'tomorrow', 'tomorrow-night'] as const;
export const cursorStyles = ['block', 'bar', 'underline'] as const;
export const bells = ['off', 'visual', 'sound'] as const;
export const rdpOpens = ['inside', 'client'] as const;
export const hostClicks = ['terminal', 'details'] as const;
export const placements = ['top', 'bottom'] as const;
export const environments = ['prod', 'staging', 'lab'] as const;

export const minFontSize = 8;
export const maxFontSize = 32;
export const minScrollback = 100;
export const maxScrollback = 50_000;
export const defaultScrollback = 5000;

export type Placement = (typeof placements)[number];
export type CursorStyle = (typeof cursorStyles)[number];
export type Bell = (typeof bells)[number];

export interface Settings {
  theme?: (typeof themes)[number];
  terminalTheme?: (typeof terminalThemes)[number];
  fontSize?: number;
  cursorStyle?: CursorStyle;
  cursorBlink?: boolean;
  scrollback?: number;
  copyOnSelect?: boolean;
  rightClickPaste?: boolean;
  bell?: Bell;
  hostClick?: (typeof hostClicks)[number];
  rdpOpen?: (typeof rdpOpens)[number];
  newHostEnvironment?: (typeof environments)[number];
  newHostFolders?: Record<string, string>;
  recover?: boolean;
  reconnect?: boolean;
  statsBar?: boolean;
  statsPlacement?: Placement;
  macroBar?: boolean;
  macroBarPlacement?: Placement;
  showRecent?: boolean;
  showFavourites?: boolean;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const oneOf = (list: readonly string[]) => (v: unknown) => typeof v === 'string' && list.includes(v);
const intIn = (lo: number, hi: number) => (v: unknown) => Number.isInteger(v) && (v as number) >= lo && (v as number) <= hi;
const bool = (v: unknown) => typeof v === 'boolean';
const ref = /^[A-Za-z0-9_-]{1,64}$/;
const folders = (v: unknown) =>
  isObj(v) && Object.keys(v).length <= 32 && Object.entries(v).every(([k, f]) => ref.test(k) && typeof f === 'string' && ref.test(f));

const checks: Record<keyof Settings, (v: unknown) => boolean> = {
  theme: oneOf(themes),
  terminalTheme: oneOf(terminalThemes),
  fontSize: intIn(minFontSize, maxFontSize),
  cursorStyle: oneOf(cursorStyles),
  cursorBlink: bool,
  scrollback: intIn(minScrollback, maxScrollback),
  copyOnSelect: bool,
  rightClickPaste: bool,
  bell: oneOf(bells),
  hostClick: oneOf(hostClicks),
  rdpOpen: oneOf(rdpOpens),
  newHostEnvironment: oneOf(environments),
  newHostFolders: folders,
  recover: bool,
  reconnect: bool,
  statsBar: bool,
  statsPlacement: oneOf(placements),
  macroBar: bool,
  macroBarPlacement: oneOf(placements),
  showRecent: bool,
  showFavourites: bool,
};

/** A copy of v holding only the known fields with values within bounds. */
export function settingsOf(v: unknown): Settings {
  const out: Record<string, unknown> = {};
  if (isObj(v)) for (const [k, ok] of Object.entries(checks)) if (v[k] !== undefined && ok(v[k])) out[k] = v[k];
  return out as Settings;
}

/** The page's copy of the user's settings. */
export class UserSettings {
  values = $state<Settings>({});
  /** True once the server's settings were read (or reading failed). */
  loaded = $state(false);
  #api: Api | null;
  #loading: Promise<void> | null = null;
  /** Changes on sign-out, so a reply for the user before is dropped. */
  #generation = 0;
  /** Writes go one after another, so the last one wins on the server too. */
  #saving: Promise<unknown> = Promise.resolve();
  /** Fields changed here since the load started: the server's copy does not undo them. */
  #changed: Settings = {};
  /** Whether what the user saved was read. */
  #known = $state(false);

  /** api is null outside the app shell: settings then last for the page only. */
  constructor(api: Api | null) {
    this.#api = api;
    this.#known = !api;
  }

  load(): Promise<void> {
    const gen = this.#generation;
    this.#loading ??= (async () => {
      if (!this.#api) {
        this.loaded = true;
        return;
      }
      const res = await this.#api.send<unknown>('GET', path);
      if (gen !== this.#generation) return;
      if (res.ok && isObj(res.data)) {
        this.values = { ...settingsOf(res.data.settings), ...this.#changed };
        this.#known = true;
      }
      this.loaded = true;
    })();
    return this.#loading;
  }

  /** Merges patch and stores the whole object; '' on success, else why not. */
  async update(patch: Settings): Promise<string> {
    const clean = settingsOf(patch);
    // A key given as undefined goes back to its default.
    const cleared = Object.entries(patch)
      .filter(([, v]) => v === undefined)
      .map(([k]) => [k, undefined]);
    const next = { ...clean, ...(Object.fromEntries(cleared) as Settings) };
    this.#changed = { ...this.#changed, ...next };
    this.values = { ...this.values, ...next };
    const api = this.#api;
    if (!api) return '';
    const gen = this.#generation;
    // The whole object replaces the stored one, so what is stored is read first.
    await this.load();
    if (gen !== this.#generation) return '';
    const send = this.#saving.then(async () => {
      if (gen !== this.#generation) return '';
      const res = await api.send<undefined>('PUT', path, $state.snapshot(this.values));
      return res.ok ? '' : errorText(res);
    });
    this.#saving = send;
    return send;
  }

  /** Puts every setting back to its default, on the server too; '' on success. */
  async reset(): Promise<string> {
    const api = this.#api;
    this.#changed = {};
    this.values = {};
    if (!api) return '';
    const gen = this.#generation;
    // A load that has not answered must not bring the old values back.
    await this.load();
    if (gen !== this.#generation) return '';
    this.values = { ...this.#changed };
    const send = this.#saving.then(async () => {
      if (gen !== this.#generation) return '';
      const res = await api.send<undefined>('DELETE', path);
      return res.ok ? '' : errorText(res);
    });
    this.#saving = send;
    return send;
  }

  /** Forgets the user's settings on sign-out; the next load reads them again. */
  forget() {
    this.#generation++;
    this.#loading = null;
    this.#changed = {};
    this.values = {};
    this.#known = false;
    this.loaded = false;
  }

  get fontSize() {
    return this.values.fontSize;
  }
  get scrollback() {
    return this.values.scrollback ?? defaultScrollback;
  }
  get cursorStyle(): CursorStyle {
    return this.values.cursorStyle ?? 'block';
  }
  get cursorBlink() {
    return this.values.cursorBlink ?? false;
  }
  get bell(): Bell {
    return this.values.bell ?? 'off';
  }
  /** This and the next stay off until a saved "off" could have been read. */
  get copyOnSelect() {
    return this.values.copyOnSelect ?? this.#known;
  }
  get rightClickPaste() {
    return this.values.rightClickPaste ?? this.#known;
  }
  /** What one click on a host does; a saved choice wins over the default. */
  get hostClick(): NonNullable<Settings['hostClick']> {
    return this.values.hostClick ?? 'details';
  }
  /** Where Remote Desktop opens (R0.20A). */
  get rdpOpen(): NonNullable<Settings['rdpOpen']> {
    return this.values.rdpOpen ?? 'inside';
  }
  get recover() {
    return this.values.recover ?? true;
  }
  get reconnect() {
    return this.values.reconnect ?? true;
  }
  get showRecent() {
    return this.values.showRecent ?? true;
  }
  get showFavourites() {
    return this.values.showFavourites ?? true;
  }
  get macroBar() {
    return this.values.macroBar ?? true;
  }
  get macroBarPlacement(): Placement {
    return this.values.macroBarPlacement ?? 'top';
  }
}

const key = Symbol('user-settings');

/** Makes the settings available to every screen below the caller. */
export function setUserSettings(s: UserSettings): UserSettings {
  return setContext(key, s);
}

/** The page's settings, or undefined outside the app shell (the defaults then apply). */
export function getUserSettings(): UserSettings | undefined {
  return getContext<UserSettings | undefined>(key);
}

/** The context setUserSettings creates, for rendering a component in a test. */
export function settingsContext(s: UserSettings): Map<symbol, UserSettings> {
  return new Map([[key, s]]);
}
