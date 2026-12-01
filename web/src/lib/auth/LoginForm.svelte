<!-- Sign in with username and password. -->
<script lang="ts">
  import { errorText, getApi, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  let { onLogin }: { onLogin: (session: Session) => void } = $props();

  const api = getApi();
  let username = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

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
</form>
