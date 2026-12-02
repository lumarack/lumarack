<!--
  The middle pane's terminal tabs. Every tab shows its host, the
  environment word and the environment's top edge; each tab and its close
  control are real buttons. Hidden tabs keep their terminals running.
-->
<script lang="ts">
  import X from '@lucide/svelte/icons/x';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { TerminalTab, TerminalTabs } from './tabs.svelte';
  import TerminalPane from './TerminalPane.svelte';

  interface Props {
    tabs: TerminalTabs;
    isShortcut: (e: KeyboardEvent) => boolean;
    onShowHostKey: (tab: TerminalTab) => void;
  }

  let { tabs, isShortcut, onShowHostKey }: Props = $props();
</script>

<div class="terminals">
  <ul class="bar" aria-label="Terminals">
    {#each tabs.tabs as t (t.id)}
      {@const current = t.id === tabs.active}
      <li class="lr-tab lr-tab--{t.environment ?? 'none'}" class:current>
        <button
          type="button"
          class="pick"
          data-tab={t.id}
          aria-current={current ? 'true' : undefined}
          title="{t.hostName} ({t.endpoint})"
          onclick={() => (tabs.active = t.id)}
        >
          <span class="name">{t.hostName}</span>
          <EnvironmentTag environment={t.environment} />
        </button>
        <button type="button" class="close" aria-label="Close terminal on {t.hostName}" title="Close" onclick={() => tabs.close(t.id)}>
          <X size={16} aria-hidden="true" />
        </button>
      </li>
    {/each}
  </ul>
  {#each tabs.tabs as t (t.id)}
    {#key t.generation}
      <TerminalPane
        tab={t}
        visible={t.id === tabs.active}
        {isShortcut}
        onReconnect={() => tabs.reconnect(t.id)}
        onShowHostKey={() => onShowHostKey(t)}
      />
    {/key}
  {/each}
</div>

<style>
  .terminals {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
  }

  .bar {
    display: flex;
    gap: var(--space-1);
    margin: 0;
    padding: var(--space-2) var(--space-2) 0;
    list-style: none;
    overflow-x: auto;
    background: var(--bg-000);
    border-bottom: 1px solid var(--border-100);
  }

  .lr-tab {
    flex: none;
    gap: var(--space-1);
    padding: 0 var(--space-1) 0 0;
    background: var(--bg-000);
  }

  /* The active tab: the panel surface and the amber marker below. */
  .lr-tab.current {
    background: var(--bg-100);
    border-bottom: 2px solid var(--accent);
  }

  .pick,
  .close {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    border: none;
    background: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .pick {
    padding: var(--space-2) var(--space-1) var(--space-2) var(--space-3);
  }

  .close {
    padding: var(--space-1);
    color: var(--ink-200);
  }

  .close:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .pick:focus-visible,
  .close:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    max-width: 16rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
