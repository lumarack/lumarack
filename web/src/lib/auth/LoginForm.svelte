<!--
  Sign in with username and password, then, for a user with two-factor
  login, the second step (T1.8b).
-->
<script lang="ts">
  import { errorText, getApi, type CodeLogin, type SecondFactor, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import SecondStep from '../totp/SecondStep.svelte';
  import { listProviders, startPath, type SsoProvider } from './sso';

  let { onLogin }: { onLogin: (session: Session, recoveryCodesLeft?: number) => void } = $props();

  const api = getApi();
  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);
  let providers = $state<SsoProvider[]>([]);
  let factor = $state<SecondFactor | null>(null);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.login(username, password);
    password = '';
    busy = false;
    if (!res.ok) error = errorText(res);
    else if (res.data.secondFactor) factor = res.data.secondFactor;
    else onLogin(res.data.session);
  }

  function restart(message: string) {
    factor = null;
    error = message;
  }

  const finish = (login: CodeLogin) => onLogin(login.session, login.recoveryCodesLeft);

  void listProviders(api).then((list) => (providers = list));
</script>

{#if factor}
  <SecondStep {factor} onLogin={finish} onRestart={restart} />
{:else}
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
{/if}

<style>
  .sso {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
