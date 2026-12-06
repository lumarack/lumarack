<!--
  Desktop only, instance admins only (T8.D6): asks once whether to check
  for updates, and later says that a newer release exists. It shows only
  the version, which the server checked as strict SemVer; the button asks
  the desktop to open the release page, whose URL Go builds itself. Until
  the question is answered, nothing is checked.
-->
<script lang="ts">
  import { errorText, getApi, type UpdateStatus } from '../api';
  import Button from '../components/Button.svelte';

  const api = getApi();
  let status = $state<UpdateStatus | null>(null);
  let dismissed = $state('');
  let error = $state('');
  let busy = $state(false);

  async function load() {
    const res = await api.updateStatus();
    // Silent on failure: the notice is a convenience.
    if (res.ok) status = res.data;
  }

  async function answer(enabled: boolean) {
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.setUpdate(enabled, false);
    busy = false;
    if (res.ok) status = res.data;
    else error = errorText(res);
  }

  async function open() {
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.openRelease();
    busy = false;
    if (!res.ok) error = errorText(res);
  }

  $effect(() => {
    void load();
    // The check runs in the desktop process; this only reads its result.
    const timer = setInterval(() => void load(), 5 * 60 * 1000);
    return () => clearInterval(timer);
  });
</script>

{#if status?.supported && !status.asked}
  <section class="update" aria-labelledby="update-ask-title">
    <h2 id="update-ask-title" class="body-strong">Check for updates?</h2>
    <p class="body">
      Lumarack can ask GitHub once a day whether a newer release exists and tell you here. It sends nothing about you or your
      hosts, and it never downloads or installs anything. You can change this in Administration.
    </p>
    <div class="actions">
      <Button disabled={busy} onclick={() => answer(true)}>Check once a day</Button>
      <Button disabled={busy} onclick={() => answer(false)}>Not now</Button>
    </div>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  </section>
{:else if status?.enabled && status.latest && dismissed !== status.latest}
  <section class="update" aria-labelledby="update-title">
    <h2 id="update-title" class="body-strong">Lumarack {status.latest} is available</h2>
    <p class="body">You have {status.current}. The release page has the installer and how to verify it.</p>
    <div class="actions">
      <Button variant="primary" disabled={busy} onclick={open}>Open release page</Button>
      <Button variant="ghost" onclick={() => (dismissed = status?.latest ?? '')}>Dismiss</Button>
    </div>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  </section>
{/if}

<style>
  .update {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3) var(--space-4);
    background: var(--bg-200);
    border-bottom: 1px solid var(--border-100);
    border-left: var(--space-1) solid var(--status-ok);
  }

  h2,
  p {
    margin: 0;
  }

  .actions {
    display: flex;
    gap: var(--space-2);
  }
</style>
