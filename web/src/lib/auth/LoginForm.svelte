<!--
  Sign in with username and password, then, for a user with two-factor
  login, the second step (T1.8b). With an LDAP directory set up (R0.13), the
  user says whose password it is, so that it is never sent to the other one.
-->
<script lang="ts">
  import { errorText, getApi, type CodeLogin, type SecondFactor, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import SecondStep from '../totp/SecondStep.svelte';
  import { directoryName, listProviders, startPath, type SsoProvider } from './sso';

  let { onLogin }: { onLogin: (session: Session, recoveryCodesLeft?: number) => void } = $props();

  const api = getApi();
  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);
  let providers = $state<SsoProvider[]>([]);
  let factor = $state<SecondFactor | null>(null);
  /** The directory's name; empty without one. */
  let directory = $state('');
  let account = $state<'directory' | 'local'>('local');
  const uid = $props.id();

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.login(username, password, directory !== '' && account === 'directory');
    password = '';
    busy = false;
    if (!res.ok) error = errorText(res);
    else if (res.data.secondFactor) factor = res.data.secondFactor;
    else onLogin(res.data.session);
  }

  let form = $state<HTMLFormElement>();
  /** The browser has filled a field in; the page may not see its value yet. */
  function filled(): boolean {
    try {
      return !!form?.querySelector('input:autofill');
    } catch {
      return false; // no such selector here
    }
  }

  function restart(message: string) {
    factor = null;
    error = message;
  }

  const finish = (login: CodeLogin) => onLogin(login.session, login.recoveryCodesLeft);

  void listProviders(api).then((list) => (providers = list));
  void directoryName(api).then((name) => {
    directory = name;
    // Not under somebody who has begun to type a Lumarack password, or for
    // whom the browser has filled in a saved one.
    if (name && username === '' && password === '' && !filled()) account = 'directory';
  });
</script>

{#if factor}
  <SecondStep {factor} onLogin={finish} onRestart={restart} />
{:else}
<form bind:this={form} class="auth-card" onsubmit={submit} aria-labelledby="login-title">
  <h1 id="login-title" class="heading-2">Sign in</h1>
  {#if directory}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-account">Account</label>
      <select id="{uid}-account" class="lr-input" bind:value={account} disabled={busy}>
        <option value="directory">{directory}</option>
        <option value="local">Lumarack account</option>
      </select>
    </div>
  {/if}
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
