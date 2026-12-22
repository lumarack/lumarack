<!--
  "This workspace requires two-factor login", with the way to set it up,
  wherever a workspace is opened (T1.8b). It asks the server which of the
  user's workspaces require it, again whenever one refuses a call.
-->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { getApi } from '../api';
  import { getShell } from '../shell';
  import { totpStatus } from './api';

  let { workspace }: { workspace: string | undefined } = $props();

  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  /** The requiring workspaces, only while the account lacks the second factor. */
  let blocked = $state<string[]>([]);
  /** Only the latest read counts. */
  let latest = 0;

  async function read() {
    if (desktop) return;
    const at = ++latest;
    const res = await totpStatus(api);
    if (at === latest && res.ok) blocked = res.data.enabled ? [] : res.data.requiredBy.map((w) => w.id);
  }

  $effect(() => {
    if (workspace) untrack(() => void read());
  });

  onMount(() => api.onTotpRequired?.(() => void read()));
</script>

{#if workspace && blocked.includes(workspace)}
  <div class="notice" role="alert">
    <p class="body">This workspace requires two-factor login.</p>
    <a class="lr-btn lr-btn--primary" href="/account">Set up two-factor login</a>
  </div>
{/if}

<style>
  .notice {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-3) var(--space-4);
    background: var(--bg-200);
    border-left: var(--space-1) solid var(--status-warn);
    border-radius: var(--radius-md);
  }

  p {
    margin: 0;
  }

  a {
    text-decoration: none;
  }
</style>
