<!--
  The top bar and the start routing: a setup notice when setup is required,
  login without a session, otherwise the workspace (children). A 401 on any
  call that needs a session returns to login.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Api, errorText, setApi, type Session } from '../api';
  import lockupDark from '../../../../assets/logo/lumarack-lockup-dark.svg';
  import lockupLight from '../../../../assets/logo/lumarack-lockup-light.svg';
  import Button from '../components/Button.svelte';
  import LoginForm from './LoginForm.svelte';

  let { children }: { children: Snippet } = $props();

  type View = 'loading' | 'failed' | 'setup' | 'login' | 'workspace';

  let view = $state<View>('loading');
  let session = $state<Session | null>(null);
  let error = $state('');
  let loggingOut = $state(false);

  function signedOut() {
    session = null;
    view = 'login';
  }

  const api = setApi(new Api(signedOut));

  function signedIn(s: Session) {
    session = s;
    error = '';
    view = 'workspace';
  }

  async function start() {
    view = 'loading';
    error = '';
    const setup = await api.setupStatus();
    if (!setup.ok) {
      error = errorText(setup);
      view = 'failed';
      return;
    }
    if (setup.data.setupRequired) {
      view = 'setup';
      return;
    }
    const res = await api.session();
    if (res.ok) signedIn(res.data);
    else if (res.kind === 'unauthorized') signedOut();
    else {
      error = errorText(res);
      view = 'failed';
    }
  }

  async function logout() {
    if (loggingOut) return;
    loggingOut = true;
    error = '';
    const res = await api.logout();
    loggingOut = false;
    if (res.ok) signedOut();
    else error = `You are still signed in. ${errorText(res)}`;
  }

  void start();
</script>

<div class="shell">
  <header class="topbar">
    <picture>
      <source srcset={lockupDark} media="(prefers-color-scheme: dark)" />
      <img class="lockup" src={lockupLight} alt="Lumarack" />
    </picture>
    {#if session}
      <div class="account">
        <span class="small">{session.user.username}</span>
        <Button variant="ghost" disabled={loggingOut} onclick={logout}>Log out</Button>
      </div>
    {/if}
  </header>

  {#if view === 'workspace' && error}
    <p class="lr-field__error notice" role="alert">{error}</p>
  {/if}

  {#if view === 'loading'}
    <p class="body center" role="status">Loading…</p>
  {:else if view === 'failed'}
    <div class="center">
      <p class="lr-field__error" role="alert">{error}</p>
      <Button onclick={start}>Try again</Button>
    </div>
  {:else if view === 'setup'}
    <main class="center">
      <h1 class="heading-2">Setup required</h1>
      <p class="body">
        This instance has no admin yet. Send the setup token that the server printed to its console to
        <code class="mono">POST /api/setup</code>, then reload this page.
      </p>
    </main>
  {:else if view === 'login'}
    <main class="center"><LoginForm onLogin={signedIn} /></main>
  {:else if session}
    {@render children()}
  {/if}
</div>

<style>
  .shell {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
    padding: var(--space-2) var(--space-4);
    border-bottom: 1px solid var(--border-100);
    background: var(--bg-100);
  }

  /* The lockup scales with the type scale rather than a fixed pixel size. */
  .lockup {
    display: block;
    height: 1.5rem;
    width: auto;
  }

  .account {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    color: var(--ink-200);
  }

  .notice {
    margin: 0;
    padding: var(--space-2) var(--space-4);
    background: var(--bg-100);
  }

  .center {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-3);
    padding: var(--space-6) var(--space-4);
    overflow: auto;
  }

  .center h1,
  .center p {
    margin: 0;
  }

  .center :global(.auth-card) {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: 100%;
    max-width: 26rem;
    padding: var(--space-6);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .center :global(.auth-card h1),
  .center :global(.auth-card p) {
    margin: 0;
  }
</style>
