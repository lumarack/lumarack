<!--
  The command palette (Ctrl+K): a modal dialog with a combobox and a
  listbox of hosts (searched on the server), folders and smart folders
  (from the loaded tree) and actions. Focus stays in the search field; Up,
  Down, Home and End move the active option, Enter runs it, Escape closes
  and focus returns to where it was. Every name is rendered as text.
-->
<script lang="ts">
  import FolderIcon from '@lucide/svelte/icons/folder';
  import FolderSearch from '@lucide/svelte/icons/folder-search';
  import { onDestroy, onMount, untrack, type Component } from 'svelte';
  import { getApi } from '../api';
  import { addressOf } from '../hosts/find';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Folder, Host, SmartFolder } from './api';
  import HostIcon from './HostIcon.svelte';
  import { cleanQuery, HostSearch, matchActions, matchNames, maxQuery, type Action } from './palette-search.svelte';
  import type { TreeModel } from './tree-model.svelte';
  import type { Environment } from '../types';

  interface Props {
    model: TreeModel;
    actions: Action[];
    onHost: (host: Host) => void;
    onFolder: (folder: Folder) => void;
    onSmart: (smart: SmartFolder) => void;
    onClose: () => void;
  }

  let { model, actions, onHost, onFolder, onSmart, onClose }: Props = $props();

  interface Option {
    id: string;
    label: string;
    detail: string;
    /** Hosts only: shown on every host result, "no env" when unset. */
    env?: Environment | null;
    /** Hosts only. */
    host?: Host;
    icon?: Component<{ 'aria-hidden'?: 'true' }>;
    run: () => void;
  }

  interface Group {
    title: string;
    options: Option[];
  }

  const uid = $props.id();
  const listId = `${uid}-list`;
  const optionId = (i: number) => `${uid}-opt-${i}`;

  // The palette closes when the workspace changes, so its search keeps the first one.
  const search = new HostSearch(getApi(), untrack(() => model.workspace));
  let text = $state('');
  let active = $state(0);
  let input = $state<HTMLInputElement>();
  /**
   * The query for which Enter was pressed while its hosts were still being
   * searched: its first host runs when they arrive, unless the query changed
   * or another key came first, or its name does not hold the text (it was
   * found by a tag, folder or address nobody has seen). A deferred Enter never
   * runs an action.
   */
  let enterFor: string | null = null;

  const q = $derived(cleanQuery(text));
  const where = (folderId: string | null) => (folderId ? model.pathOf(folderId).join(' / ') : 'Unfiled');

  const groups = $derived.by((): Group[] => {
    const s = search.state;
    const hosts = s.phase === 'ready' ? s.hosts : [];
    const out: Group[] = [
      {
        title: 'Hosts',
        options: hosts.map((h) => ({ id: `host:${h.id}`, label: h.name, detail: [addressOf(h, q), where(h.folderId)].filter(Boolean).join(' · '), env: h.environment, host: h, run: () => onHost(h) })),
      },
      {
        title: 'Folders',
        options: matchNames(model.folders.filter((f) => !f.ancestorOnly), q).map((f) => ({
          id: `folder:${f.id}`,
          label: f.name,
          detail: f.parentId ? where(f.parentId) : 'Top level',
          icon: FolderIcon,
          run: () => onFolder(f),
        })),
      },
      {
        title: 'Smart folders',
        options: matchNames(model.smartFolders, q).map((sf) => ({ id: `smart:${sf.id}`, label: sf.name, detail: '', icon: FolderSearch, run: () => onSmart(sf) })),
      },
      {
        title: 'Actions',
        options: matchActions(actions, q).map((a) => ({ id: `action:${a.id}`, label: a.label, detail: '', icon: a.icon, run: a.run })),
      },
    ];
    return out.filter((g) => g.options.length > 0);
  });

  const options = $derived(groups.flatMap((g) => g.options));
  /** Each group's first index in options. */
  const starts = $derived(groups.map((_, i) => groups.slice(0, i).reduce((n, g) => n + g.options.length, 0)));

  const status = $derived.by(() => {
    const s = search.state;
    if (text.trim() && !q) return 'No name or address holds this text.';
    if (s.phase === 'searching') return 'Searching hosts…';
    if (s.phase === 'failed') return `Hosts could not be searched. ${s.error}`;
    if (s.phase === 'ready' && s.more) return `Showing the first ${s.hosts.length} hosts. Type more to narrow the search.`;
    if (s.phase === 'ready' && options.length === 0) return 'Nothing matches.';
    return '';
  });

  $effect(() => search.query(q));

  // A new query or new results start again at the first option.
  $effect(() => {
    void q;
    void search.state;
    active = 0;
  });

  $effect(() => {
    const s = search.state;
    if (s.phase === 'searching' || enterFor === null) return;
    const wanted = enterFor;
    enterFor = null;
    if (s.phase === 'ready' && s.hosts.length > 0 && wanted === untrack(() => q) && s.hosts[0].name.toLocaleLowerCase().includes(wanted.toLocaleLowerCase())) untrack(() => options[0]).run();
  });

  $effect(() => {
    document.getElementById(optionId(active))?.scrollIntoView?.({ block: 'nearest' });
  });

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    input?.focus();
    return () => {
      if (before?.isConnected) before.focus();
    };
  });

  onDestroy(() => search.stop());

  function keydown(event: KeyboardEvent) {
    const n = options.length;
    if (event.key !== 'Enter') enterFor = null;
    switch (event.key) {
      case 'Escape':
        onClose();
        break;
      case 'Tab':
        // The search field is the only stop; the options are reached with the arrow keys.
        break;
      case 'ArrowDown':
        if (n) active = (active + 1) % n;
        break;
      case 'ArrowUp':
        if (n) active = (active - 1 + n) % n;
        break;
      case 'Home':
        active = 0;
        break;
      case 'End':
        active = Math.max(0, n - 1);
        break;
      case 'Enter':
        if (search.state.phase === 'searching' && active === 0) enterFor = q;
        else options[active]?.run();
        break;
      default:
        return;
    }
    event.preventDefault();
    event.stopPropagation();
  }
</script>

<!-- A press on the backdrop closes the palette, so focus never lands on the page behind it. -->
<div class="lr-backdrop" role="presentation" onmousedown={(e) => e.target === e.currentTarget && onClose()}>
  <div class="lr-palette" role="dialog" aria-modal="true" aria-label="Command palette" tabindex="-1" onkeydown={keydown}>
    <label class="lr-visually-hidden" for="{uid}-input">Search hosts, folders and actions</label>
    <input
      bind:this={input}
      bind:value={text}
      id="{uid}-input"
      class="lr-input lr-palette__input"
      type="text"
      role="combobox"
      aria-expanded="true"
      aria-controls={listId}
      aria-autocomplete="list"
      aria-activedescendant={options.length ? optionId(active) : undefined}
      maxlength={maxQuery}
      autocomplete="off"
      spellcheck="false"
      placeholder="Search hosts, folders and actions"
    />
    <ul id={listId} class="lr-palette__list" role="listbox" aria-label="Results">
      {#each groups as g, gi (g.title)}
        <li role="presentation">
          <div id="{uid}-group-{gi}" class="lr-palette__heading">{g.title}</div>
          <ul role="group" aria-labelledby="{uid}-group-{gi}">
            {#each g.options as o, oi (o.id)}
              {@const i = starts[gi] + oi}
              <!-- Options are reached from the search field (aria-activedescendant); a click runs one. -->
              <!-- svelte-ignore a11y_click_events_have_key_events -->
              <li
                id={optionId(i)}
                class="lr-palette__option"
                role="option"
                tabindex="-1"
                aria-selected={i === active}
                onmousedown={(e) => e.preventDefault()}
                onmousemove={() => (active = i)}
                onclick={() => o.run()}
              >
                {#if o.host}<HostIcon icon={o.host.icon} detected={o.host.detectedIcon} />{/if}
                {#if o.icon}<o.icon aria-hidden="true" />{/if}
                <span class="lr-palette__label" class:lr-palette__label--host={o.env !== undefined}>{o.label}</span>
                {#if o.env !== undefined}<EnvironmentTag environment={o.env} />{/if}
                {#if o.detail}<span class="lr-palette__detail">{o.detail}</span>{/if}
              </li>
            {/each}
          </ul>
        </li>
      {/each}
    </ul>
    <p class="lr-palette__status" role="status">{status}</p>
  </div>
</div>
