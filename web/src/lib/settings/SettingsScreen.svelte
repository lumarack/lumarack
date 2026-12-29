<!--
  The user's own settings (R0.10): how the app looks and behaves for this
  user. Each change is saved at once. What a workspace or the instance
  decides is set elsewhere, linked below, and wins over anything here.
-->
<script lang="ts">
  import TeamServers from '../team/TeamServers.svelte';
  import { teamId } from '../team/team';
  import PageHeader from '../components/PageHeader.svelte';
  import LocalSetting from '../local/LocalSetting.svelte';
  import { pages } from '../pages';
  import { getShell } from '../shell';
  import ShellPromptSetting from './ShellPromptSetting.svelte';
  import AssistantSettings from '../assistant/AssistantSettings.svelte';
  import { forgetPromptPrefs } from '../terminal/prompt';
  import { statsSize, type StatsSize } from '../terminal/stats-size.svelte';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import EmptyState from '../components/EmptyState.svelte';
  import SearchIcon from '@lucide/svelte/icons/search';
  import { tick } from 'svelte';
  import { filterSettings, firstControl } from './search';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import ThirdPartyNotices from '../auth/ThirdPartyNotices.svelte';
  import { applyTerminalTheme, chooseTheme, type ThemeChoice } from '../shell';
  import { clearRecent, listFolders, listWorkspaces, type Folder, type Workspace } from '../workspace/api';
  import {
    defaultScrollback,
    getUserSettings,
    maxFontSize,
    maxScrollback,
    minFontSize,
    minScrollback,
    UserSettings,
    type Settings,
  } from './store.svelte';

  const api = getApi();
  const settings = getUserSettings() ?? new UserSettings(api);
  const uid = $props.id();
  // Account and Members are web only.
  const desktop = getShell()?.desktop?.() ?? false;
  // The assistant's configuration is the instance's: not from a team window.
  const configures = !teamId && (desktop || (getShell()?.instanceAdmin() ?? false));
  const openWorkspace = new URL(location.href).searchParams.get('w');
  const workspaceSettingsHref = openWorkspace
    ? `${pages.workspaceSettings.href}?${new URLSearchParams({ w: openWorkspace })}`
    : pages.workspaceSettings.href;
  /** Raised by a reset, so the prompt's choices are read again. */
  let resets = $state(0);

  const themeNames: [ThemeChoice, string][] = [
    ['system', 'Follow the system'],
    ['light', 'Light'],
    ['dark', 'Dark'],
    ['midnight', 'Midnight (dark)'],
    ['paper', 'Paper (light)'],
    ['contrast', 'High contrast (dark)'],
  ];
  const terminalNames = [
    ['app', 'Same as the app theme'],
    ['dracula', 'Dracula'],
    ['nord', 'Nord'],
    ['gruvbox-dark', 'Gruvbox dark'],
    ['gruvbox-light', 'Gruvbox light'],
    ['tomorrow', 'Tomorrow'],
    ['tomorrow-night', 'Tomorrow Night'],
  ] as const;
  const shortcuts = [
    ['Ctrl+K', 'Command palette: find a host or an action'],
    ['Alt+Shift+T', 'Open a terminal on the selected host'],
    ['Alt+Shift+W', 'Close the focused pane'],
    ['Alt+Shift+Left or Right', 'Switch terminal tabs'],
    ['Alt+Shift+Up', 'Leave the terminal for its tab'],
    ['Alt+Shift+= or -', 'Split the focused pane right or down'],
    ['Alt+Shift+[ or ]', 'Move to the previous or next pane'],
    ['Alt+Shift+F', 'Make the focused pane fill the window, and back'],
    ['Alt+Shift+D', 'Duplicate the tab: new sessions to the same targets'],
    ['Shift+F10 on a tab', 'The tab menu: duplicate, rename, split, close'],
    ['Ctrl+Shift+M', 'Move the selected hosts or folder in the tree'],
    ['F2 and Delete', 'Rename or delete the selected item in the tree'],
    ['Ctrl+Alt+letter or digit', 'Run the macro that has this shortcut'],
  ];

  const v = $derived(settings.values);
  let error = $state('');
  let saved = $state('');
  let confirmReset = $state(false);
  /** The last message is a reset's: it shows beside its button, at the bottom. */
  let atReset = $state(false);
  let workspaces = $state<Workspace[]>([]);
  let workspace = $state('');
  let folders = $state<Folder[]>([]);
  let gen = 0;

  /** What is typed in the search box; the filter works on what is on the page. */
  let query = $state('');
  /** How many settings match; null while nothing is searched. */
  let matches = $state<number | null>(null);
  let page = $state<HTMLElement>();
  let box = $state<HTMLInputElement>();

  $effect(() => {
    const root = page;
    const wanted = query;
    if (!root) return;
    const apply = () => (matches = filterSettings(root, wanted));
    apply();
    // Sections read from the server arrive later: they are filtered too.
    const observer = new MutationObserver(apply);
    observer.observe(root, { childList: true, subtree: true, characterData: true });
    return () => observer.disconnect();
  });

  async function clearSearch() {
    query = '';
    await tick();
    box?.focus();
  }

  function searchKey(e: KeyboardEvent) {
    if (e.key === 'Escape' && query) {
      e.preventDefault();
      query = '';
    } else if (e.key === 'ArrowDown' && page) {
      e.preventDefault();
      firstControl(page)?.focus();
    }
  }

  let clearing = $state(false);
  let recentSaid = $state('');
  let recentFailed = $state(false);

  /** Empties the recent hosts of every workspace; favourites stay. */
  async function clearRecentHosts() {
    if (clearing) return;
    clearing = true;
    recentSaid = '';
    recentFailed = false;
    const all = await listWorkspaces(api);
    if (!all.ok) {
      recentFailed = true;
      recentSaid = errorText(all);
    } else {
      const results = await Promise.all(all.data.map(async (w) => ({ w, res: await clearRecent(api, w.id) })));
      const cleared = results.filter((r) => r.res.ok).map((r) => r.w.id);
      window.dispatchEvent(new CustomEvent('lumarack:recent-cleared', { detail: cleared }));
      const failed = results.find((r) => !r.res.ok);
      if (failed && !failed.res.ok) {
        recentFailed = true;
        recentSaid = `The recent hosts of ${failed.w.name} were not cleared. ${errorText(failed.res)}`;
      } else recentSaid = 'Recent hosts are cleared.';
    }
    clearing = false;
  }

  async function save(patch: Settings) {
    atReset = false;
    saved = '';
    error = await settings.update(patch);
    if (!error) saved = 'Saved.';
  }

  async function pickTheme(choice: ThemeChoice) {
    chooseTheme(choice);
    await save({ theme: choice });
  }

  async function pickTerminal(id: NonNullable<Settings['terminalTheme']>) {
    applyTerminalTheme(id);
    await save({ terminalTheme: id });
  }

  /** A number field saves only a whole number within its bounds. */
  async function number(input: HTMLInputElement, key: 'fontSize' | 'scrollback', lo: number, hi: number) {
    const n = Number(input.value);
    if (input.value.trim() === '' || !Number.isInteger(n) || n < lo || n > hi) {
      atReset = false;
      saved = '';
      error = `Give a whole number from ${lo} to ${hi}.`;
      return;
    }
    await save({ [key]: n });
  }

  async function reset() {
    confirmReset = false;
    atReset = true;
    saved = '';
    chooseTheme('system');
    applyTerminalTheme('app');
    statsSize.set('compact');
    forgetPromptPrefs();
    resets++;
    error = await settings.reset();
    if (!error) saved = 'Every setting is back to its default.';
  }

  async function pickWorkspace(id: string) {
    workspace = id;
    folders = [];
    const at = ++gen;
    if (!id) return;
    const res = await listFolders(api, id);
    if (at !== gen) return;
    if (res.ok) folders = res.data;
    else error = errorText(res);
  }

  async function pickFolder(id: string) {
    const next = { ...(v.newHostFolders ?? {}) };
    if (id) next[workspace] = id;
    else delete next[workspace];
    await save({ newHostFolders: next });
  }

  /** A folder with its parents' names, so that two of the same name differ. */
  function folderPath(f: Folder): string {
    const names = [f.name];
    const seen = new Set([f.id]);
    let parent = f.parentId;
    while (parent && !seen.has(parent)) {
      seen.add(parent);
      const up = folders.find((x) => x.id === parent);
      if (!up) break;
      names.unshift(up.name);
      parent = up.parentId;
    }
    return names.join(' / ');
  }

  async function start() {
    await settings.load();
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    workspaces = res.data;
    if (workspaces[0]) await pickWorkspace(workspaces[0].id);
  }

  void start();
</script>

{#snippet select(id: string, label: string, value: string, options: readonly (readonly [string, string])[], change: (v: string) => void, help = '')}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-{id}">{label}</label>
    <select
      id="{uid}-{id}"
      class="lr-input"
      {value}
      disabled={!settings.loaded}
      aria-describedby={help ? `${uid}-${id}-help` : undefined}
      onchange={(e) => change(e.currentTarget.value)}
    >
      {#each options as [option, text] (option)}
        <option value={option}>{text}</option>
      {/each}
    </select>
    {#if help}<p id="{uid}-{id}-help" class="lr-field__help">{help}</p>{/if}
  </div>
{/snippet}

{#snippet check(id: string, label: string, checked: boolean, change: (v: boolean) => void)}
  <label class="check body" for="{uid}-{id}">
    <input id="{uid}-{id}" type="checkbox" {checked} disabled={!settings.loaded} onchange={(e) => change(e.currentTarget.checked)} />
    <span>{label}</span>
  </label>
{/snippet}

<main class="settings lr-page" bind:this={page}>
  <PageHeader
    title={pages.settings.label}
    icon={pages.settings.icon}
    description="These settings are yours. A workspace or instance rule always wins over them."
  />
  <div class="search">
    <label class="lr-field__label" for="{uid}-search">Search settings</label>
    <input
      id="{uid}-search"
      class="lr-input"
      type="search"
      autocomplete="off"
      spellcheck="false"
      bind:this={box}
      bind:value={query}
      onkeydown={searchKey}
    />
    <p class="small muted" role="status">
      {matches === null ? '' : matches === 0 ? 'No setting matches.' : matches === 1 ? '1 setting matches.' : `${matches} settings match.`}
    </p>
  </div>
  {#if matches === 0}
    <EmptyState icon={SearchIcon} text="Nothing matches your search.">
      <Button onclick={clearSearch}>Clear search</Button>
    </EmptyState>
  {/if}
  <p class="small muted" role="status">{atReset ? '' : saved}</p>
  {#if error && !atReset}<p class="lr-field__error" role="alert">{error}</p>{/if}

  <section aria-labelledby="{uid}-look">
    <h2 id="{uid}-look" class="heading-2">Appearance</h2>
    {@render select('theme', 'Theme', v.theme ?? 'system', themeNames, (x) => pickTheme(x as ThemeChoice))}
    {@render select('terminal-theme', 'Terminal colours', v.terminalTheme ?? 'app', terminalNames, (x) =>
      pickTerminal(x as NonNullable<Settings['terminalTheme']>),
    )}
  </section>

  <section aria-labelledby="{uid}-terminal">
    <h2 id="{uid}-terminal" class="heading-2">Terminal</h2>
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-font">Font size</label>
      <input
        id="{uid}-font"
        class="lr-input"
        type="number"
        min={minFontSize}
        max={maxFontSize}
        value={v.fontSize ?? 14}
        disabled={!settings.loaded}
        data-transient
        onchange={(e) => number(e.currentTarget, 'fontSize', minFontSize, maxFontSize)}
      />
      <p class="lr-field__help">A size set on a host or folder wins over this one.</p>
    </div>
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-scrollback">Scrollback lines</label>
      <input
        id="{uid}-scrollback"
        class="lr-input"
        type="number"
        min={minScrollback}
        max={maxScrollback}
        value={v.scrollback ?? defaultScrollback}
        disabled={!settings.loaded}
        data-transient
        onchange={(e) => number(e.currentTarget, 'scrollback', minScrollback, maxScrollback)}
      />
    </div>
    {@render select(
      'cursor',
      'Cursor',
      v.cursorStyle ?? 'block',
      [
        ['block', 'Block'],
        ['bar', 'Bar'],
        ['underline', 'Underline'],
      ],
      (x) => save({ cursorStyle: x as Settings['cursorStyle'] }),
    )}
    {@render check('blink', 'Blink the cursor', settings.cursorBlink, (x) => save({ cursorBlink: x }))}
    <div class="group">
      {@render check('copy', 'Copy what you select', settings.copyOnSelect, (x) => save({ copyOnSelect: x }))}
      {@render check('paste', 'Paste with the right mouse button', settings.rightClickPaste, (x) => save({ rightClickPaste: x }))}
      <p class="lr-field__help">
        In a program that uses the mouse itself, such as vim or tmux, hold Shift to select and to paste. A paste with line breaks always asks first.
      </p>
    </div>
    {@render select(
      'bell',
      'Bell',
      settings.bell,
      [
        ['off', 'Off'],
        ['visual', 'Flash the pane'],
        ['sound', 'Play a sound'],
      ],
      (x) => save({ bell: x as Settings['bell'] }),
    )}
  </section>

  {#key resets}
    <!-- A team window has no local terminals. -->
    <ShellPromptSetting local={desktop && !teamId} />
  {/key}

  {#if desktop}
    <LocalSetting />
    <TeamServers />
  {/if}

  {#if configures}
    <AssistantSettings />
  {/if}

  <section aria-labelledby="{uid}-hosts">
    <h2 id="{uid}-hosts" class="heading-2">Hosts</h2>
    {@render select(
      'click',
      'A click on a host',
      settings.hostClick,
      [
        ['details', 'Shows its details; a double click opens it (default)'],
        ['terminal', 'Opens its terminal or BMC panel'],
      ],
      (x) => save({ hostClick: x as Settings['hostClick'] }),
    )}
    {@render select(
      'rdp',
      'Open Remote Desktop',
      settings.rdpOpen,
      [
        ['inside', 'Inside Lumarack (default)'],
        ['client', 'In this computer’s own Remote Desktop'],
      ],
      (x) => save({ rdpOpen: x as Settings['rdpOpen'] }),
    )}
    {@render select(
      'environment',
      'Environment of a new host',
      v.newHostEnvironment ?? '',
      [
        ['', 'The folder decides'],
        ['lab', 'lab'],
        ['staging', 'staging'],
        ['prod', 'prod'],
      ],
      (x) => save({ newHostEnvironment: (x || undefined) as Settings['newHostEnvironment'] }),
    )}
    {#if workspaces.length > 0}
      {#if workspaces.length > 1}
        {@render select(
          'workspace',
          'Workspace for the default folder',
          workspace,
          workspaces.map((w) => [w.id, w.name] as const),
          (x) => pickWorkspace(x),
        )}
      {/if}
      {@render select(
        'folder',
        'Folder of a new host when none is selected',
        v.newHostFolders?.[workspace] ?? '',
        [['', 'No folder'] as const, ...folders.map((f) => [f.id, folderPath(f)] as const)],
        (x) => pickFolder(x),
      )}
    {/if}
    {@render check('show-recent', 'Show recent hosts in the host tree', settings.showRecent, (x) => save({ showRecent: x }))}
    {@render check('show-favourites', 'Show favourites in the host tree', settings.showFavourites, (x) => save({ showFavourites: x }))}
    <div class="group">
      <div>
        <Button disabled={clearing} aria-describedby="{uid}-clear-help" onclick={clearRecentHosts}>Clear recent hosts</Button>
      </div>
      <p id="{uid}-clear-help" class="lr-field__help">Empties your list of recent hosts in every workspace. Favourites stay.</p>
      <p class={recentFailed ? 'lr-field__error' : 'small muted'} role={recentFailed ? 'alert' : 'status'}>{recentSaid}</p>
    </div>
  </section>

  <section aria-labelledby="{uid}-sessions">
    <h2 id="{uid}-sessions" class="heading-2">Sessions</h2>
    {@render check('recover', 'Offer to recover the previous session', settings.recover, (x) => save({ recover: x }))}
    {@render check('reconnect', 'Reconnect SSH after a lost connection', settings.reconnect, (x) => save({ reconnect: x }))}
  </section>

  <section aria-labelledby="{uid}-bars">
    <h2 id="{uid}-bars" class="heading-2">Macro bar and statistics</h2>
    {@render check('macros', 'Show the macro bar', settings.macroBar, (x) => save({ macroBar: x }))}
    {@render select(
      'macros-place',
      'Macro bar position',
      settings.macroBarPlacement,
      [
        ['top', 'Top'],
        ['bottom', 'Bottom'],
      ],
      (x) => save({ macroBarPlacement: x as Settings['macroBarPlacement'] }),
    )}
    {@render check('stats', 'Show host statistics', v.statsBar ?? true, (x) => save({ statsBar: x }))}
    {@render select(
      'stats-place',
      'Statistics position',
      v.statsPlacement ?? 'bottom',
      [
        ['top', 'Top'],
        ['bottom', 'Bottom'],
      ],
      (x) => save({ statsPlacement: x as Settings['statsPlacement'] }),
    )}
    {@render select(
      'stats-size',
      'Statistics size',
      statsSize.value,
      [
        ['compact', 'Compact, one line'],
        ['comfortable', 'Comfortable, with graphs'],
      ],
      (x) => {
        statsSize.set(x as StatsSize);
        atReset = false;
        error = '';
        saved = 'Saved on this device.';
      },
      'This device only.',
    )}
  </section>

  <section aria-labelledby="{uid}-keys">
    <h2 id="{uid}-keys" class="heading-2">Keyboard shortcuts</h2>
    <dl data-settings-group>
      {#each shortcuts as [keys, what] (keys)}
        <div class="shortcut">
          <dt class="mono-small">{keys}</dt>
          <dd class="body">{what}</dd>
        </div>
      {/each}
    </dl>
  </section>

  <section aria-labelledby="{uid}-workspace-settings">
    <h2 id="{uid}-workspace-settings" class="heading-2">Workspace settings</h2>
    <p class="body">
      Recording, Telnet, server tools (Docker, services, cron and logs) and sudo are set for each workspace in
      <a href={workspaceSettingsHref}>Workspace settings</a>.
    </p>
  </section>

  <section aria-labelledby="{uid}-elsewhere">
    <h2 id="{uid}-elsewhere" class="heading-2">Set elsewhere</h2>
    <ul data-settings-group>
      {#if !desktop && !teamId}<li><a href="/account">Password and two-factor sign-in</a></li>{/if}
      <li><a href="/">Terminal type, font size and jump host of a host or folder</a>: its settings on the Hosts page</li>
      <li>Highlighting of terminal output: your user menu, Highlighting</li>
      <li>Macros: the Macros button above the terminals</li>
      {#if !desktop}<li><a href="/members">Members and roles of a workspace</a> (workspace admins)</li>{/if}
    </ul>
  </section>

  <section aria-labelledby="{uid}-about">
    <h2 id="{uid}-about" class="heading-2">About</h2>
    <p class="body">
      <ThirdPartyNotices />: the licences of the software Lumarack includes.
    </p>
  </section>

  <div class="reset" data-settings-section="Reset">
    <Button disabled={!settings.loaded} onclick={() => (confirmReset = true)}>{#snippet icon()}<RotateCcw />{/snippet}Reset to defaults</Button>
    <p class="small muted" role="status">{atReset ? saved : ''}</p>
    {#if error && atReset}<p class="lr-field__error" role="alert">{error}</p>{/if}
  </div>
</main>

{#if confirmReset}
  <Dialog title="Reset every setting?" onClose={() => (confirmReset = false)}>
    <p class="lr-dialog__body">Your settings go back to their defaults. Hosts, profiles and macros are not touched.</p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (confirmReset = false)}>Cancel</Button>
      <Button variant="danger" onclick={reset}>Reset</Button>
    </div>
  </Dialog>
{/if}

<style>
  .settings {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
    color: var(--ink-100);
  }

  .settings p,
  .settings h2 {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-width: 40rem;
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
    /* Sections keep their height; the page scrolls. */
    flex: none;
  }

  .reset {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    flex: none;
  }

  /* What the search leaves out stays in the page, so nothing typed is lost. */
  .settings :global([data-filtered]) {
    display: none !important;
  }

  .search,
  .group {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    max-width: 40rem;
  }

  .search {
    flex: none;
  }

  .group {
    gap: var(--space-3);
  }

  .shortcut {
    display: contents;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--space-2) var(--space-4);
    margin: 0;
  }

  dd {
    margin: 0;
  }

  ul {
    margin: 0;
    padding-left: var(--space-6);
  }

  a {
    color: var(--accent-text);
  }
</style>
