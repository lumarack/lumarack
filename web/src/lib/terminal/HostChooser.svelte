<!--
  Choose hosts for panes (R0.10): a searchable list of the workspace's hosts
  with an SSH endpoint, prod hosts marked. Names are text.
-->
<script lang="ts">
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { HostOption } from './pane-hosts';

  interface Props {
    hosts: HostOption[];
    /** Chosen host IDs, in the order chosen. */
    chosen: string[];
    /** At most this many may be chosen. */
    max: number;
  }

  let { hosts, chosen = $bindable(), max }: Props = $props();

  const uid = $props.id();
  let query = $state('');
  const q = $derived(query.trim().toLocaleLowerCase());
  const shown = $derived(hosts.filter((h) => !q || h.name.toLocaleLowerCase().includes(q)).slice(0, 200));

  function toggle(id: string, on: boolean) {
    chosen = on ? [...chosen.filter((c) => c !== id), id].slice(-max) : chosen.filter((c) => c !== id);
  }
</script>

<div class="chooser" data-transient>
  <Input label="Search hosts" type="search" bind:value={query} maxlength={64} />
  {#if shown.length === 0}
    <p class="small muted">{hosts.length === 0 ? 'No host with an SSH endpoint.' : 'No match.'}</p>
  {:else}
    <ul aria-label="Hosts">
      {#each shown as h (h.id)}
        <li>
          <label>
            <input
              type={max === 1 ? 'radio' : 'checkbox'}
              name="{uid}-host"
              checked={chosen.includes(h.id)}
              onchange={(e) => toggle(h.id, e.currentTarget.checked)}
            />
            <span class="name">{h.name}</span>
            <EnvironmentTag environment={h.environment} />
          </label>
        </li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .chooser {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
    max-height: 16rem;
    overflow-y: auto;
  }

  label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    cursor: pointer;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
