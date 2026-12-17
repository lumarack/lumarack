<!-- Sign in with username and password. -->
<script lang="ts">
  import { errorText, getApi, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { listProviders, startPath, type SsoProvider } from './sso';

  let { onLogin }: { onLogin: (session: Session) => void } = $props();

  const api = getApi();
  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);
  let providers = $state<SsoProvider[]>([]);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.login(username, password);
    password = '';
    busy = false;
    if (res.ok) onLogin(res.data);
    else error = errorText(res);
  }

  void listProviders(api).then((list) => (providers = list));
</script>

<form class="auth-card" onsubmit={submit} aria-labelledby="login-title">
  <h1 id="login-title" class="heading-2">Sign in</h1>
  <Input label="Username" name="username" autocomplete="username" required bind:value={username} />
  <Input
    label="Password"
    name="password"
    type="password"
    autocomplete="current-password"
    required
    bind:value={password}
  />
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <Button type="submit" variant="primary" disabled={busy}>Sign in</Button>
  {#if providers.length > 0}
    <div class="sso" role="group" aria-label="Single sign-on">
      {#each providers as p (p.id)}
        <a class="lr-btn lr-btn--secondary" href={startPath(p)}>Sign in with {p.name}</a>
      {/each}
    </div>
  {/if}
</form>

<style>
  .sso {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
