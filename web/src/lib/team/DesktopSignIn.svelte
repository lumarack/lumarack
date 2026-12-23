<!--
  Asks the signed-in user whether the Lumarack app on this computer may sign
  in as them. Only an explicit choice sends anything: a link alone does
  nothing, and the answer goes to this computer's loopback only.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { getShell } from '../shell';
  import { forgetGrant, keepGrant, safeRedirect, waitingGrant } from './grant';

  let { go = (url: string) => location.assign(url) }: { go?: (url: string) => void } = $props();

  const api = getApi();
  const user = getShell()?.username?.() ?? '';
  keepGrant();
  const grant = waitingGrant();
  let busy = $state(false);
  let error = $state('');
  let done = $state('');

  async function allow() {
    if (!grant || busy) return;
    busy = true;
    error = '';
    const res = await api.send('POST', '/api/desktop-grant', grant, (v): v is { redirect: string } => {
      return !!v && typeof v === 'object' && typeof (v as { redirect?: unknown }).redirect === 'string';
    });
    busy = false;
    if (!res.ok) return void (error = errorText(res));
    const to = safeRedirect(res.data.redirect, grant);
    if (!to) return void (error = 'The server sent an answer the app does not understand.');
    forgetGrant();
    done = 'Approved. You can close this tab and go back to the app.';
    go(to);
  }

  function refuse() {
    forgetGrant();
    done = 'Nothing was approved. You can close this tab.';
  }
</script>

<main class="approve">
  <h1 class="heading-1">Sign in the desktop app</h1>
  {#if done}
    <p role="status">{done}</p>
  {:else if !grant}
    <p>There is no sign-in waiting here. Start again from the app.</p>
  {:else}
    <p>
      The Lumarack app asks to sign in{user ? ` as ${user}` : ''}. It can then do what you can on this server, until you sign it out, lock it, or this
      session would have ended.
    </p>
    <p><strong>Allow this only if you have just chosen “Sign in with the browser” in the app on this computer.</strong></p>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="actions">
      <Button onclick={refuse}>Cancel</Button>
      <Button variant="primary" disabled={busy} onclick={allow}>Allow the app</Button>
    </div>
  {/if}
</main>

<style>
  .approve {
    max-width: 36rem;
    margin: 0 auto;
    padding: var(--space-6) var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    overflow: auto;
  }

  h1,
  p {
    margin: 0;
  }

  .actions {
    display: flex;
    gap: var(--space-2);
  }
</style>
