<!--
  The workspace's server tools setting (R0.15): off, view only, or view and
  change. Workspace admins change it; others see it.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { failureText, getToolsPolicy, setToolsPolicy, type ToolsMode } from './api';

  let { workspace, admin }: { workspace: string; admin: boolean } = $props();
  const api = getApi();
  const uid = $props.id();

  const words: Record<ToolsMode, string> = { off: 'Off', view: 'View only', change: 'View and change' };

  let mode = $state<ToolsMode | null>(null);
  let choice = $state<ToolsMode>('off');
  let error = $state('');
  let hidden = $state(false);
  let saving = $state(false);
  let saved = $state('');

  onMount(async () => {
    const res = await getToolsPolicy(api, workspace);
    if (res.ok) mode = choice = res.data.mode;
    else if (res.status === 403) hidden = true;
    else error = failureText(res);
  });

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (saving) return;
    saving = true;
    saved = '';
    const res = await setToolsPolicy(api, workspace, choice);
    saving = false;
    if (res.ok) {
      mode = res.data.mode;
      error = '';
      saved = `Saved. Server tools: ${words[res.data.mode].toLowerCase()}.`;
    } else error = failureText(res);
  }
</script>

{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{#if hidden}
  <p class="small">The server tools setting applies to the whole workspace and is shown to members with workspace-wide access.</p>
{:else if mode && admin}
  <form onsubmit={save}>
    <fieldset>
      <legend class="small">Server tools in this workspace</legend>
      {#each ['off', 'view', 'change'] as const as m (m)}
        <label class="small"><input type="radio" name="{uid}-mode" value={m} bind:group={choice} /> {words[m]}</label>
      {/each}
    </fieldset>
    <div><Button type="submit" variant="primary" disabled={saving}>Save server tools setting</Button></div>
    {#if saved}<p class="small" role="status">{saved}</p>{/if}
  </form>
{:else if mode}
  <p class="small">Server tools are set to "{words[mode]}" in this workspace. Only workspace admins change this.</p>
{/if}

<style>
  form {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  fieldset {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    border: none;
  }

  legend {
    margin-bottom: var(--space-1);
    color: var(--ink-200);
  }

  label {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
  }

  p {
    margin: 0;
  }
</style>
