<!--
  New recovery codes, shown once: copy, download and a warning before
  leaving, until the user says they are saved. The codes stay in this
  component's memory; the downloaded file is made in the page.
-->
<script lang="ts">
  import { beforeNavigate } from '$app/navigation';
  import { onMount } from 'svelte';
  import Button from '../components/Button.svelte';
  import { getShell } from '../shell';

  let { codes, username, onDone }: { codes: string[]; username: string; onDone: () => void } = $props();

  const warning = 'These recovery codes are not shown again. Leave without saving them?';
  let note = $state('');
  let saved = $state(false);
  let heading = $state<HTMLHeadingElement>();

  const text = () => `Lumarack recovery codes for ${username}\nEach code works once.\n\n${codes.join('\n')}\n`;

  async function copy() {
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      note = 'Copied.';
    } catch {
      note = 'Copying is not available here. Select the codes or download them.';
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([text()], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'lumarack-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
    note = 'Downloaded. Keep the file somewhere safe.';
  }

  function beforeUnload(event: BeforeUnloadEvent) {
    event.preventDefault();
  }

  // In-app links; leaving the page itself is beforeUnload's.
  beforeNavigate((navigation) => {
    if (navigation.type !== 'leave' && !window.confirm(warning)) navigation.cancel();
  });

  onMount(() => {
    heading?.focus();
    return getShell()?.holdLeave?.(warning);
  });
</script>

<svelte:window onbeforeunload={beforeUnload} />

<div class="codes">
  <h3 class="body-strong" tabindex="-1" bind:this={heading}>Save your recovery codes</h3>
  <p class="body">
    Each code signs you in once if you lose your authenticator app, also while the vault is sealed. They are shown only now.
  </p>
  <ul aria-label="Recovery codes">
    {#each codes as c (c)}<li class="mono-small">{c}</li>{/each}
  </ul>
  <div class="row">
    <Button onclick={copy}>Copy codes</Button>
    <Button onclick={download}>Download codes</Button>
  </div>
  {#if note}<p class="small" role="status">{note}</p>{/if}
  <label class="check"><input type="checkbox" bind:checked={saved} /> I have saved these codes</label>
  <div class="row">
    <Button variant="primary" disabled={!saved} onclick={onDone}>Done</Button>
  </div>
</div>

<style>
  .codes {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h3,
  p,
  ul {
    margin: 0;
  }

  ul {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(14rem, 1fr));
    gap: var(--space-1) var(--space-4);
    padding: var(--space-3) var(--space-4);
    list-style: none;
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
