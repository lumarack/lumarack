<!--
  The desktop app's team servers (R0.12): add one, sign in, open its window.
  Each server works in a window of its own, so nothing of two servers, or of a
  server and this computer, is ever on one screen. A certificate the system
  does not trust is shown and confirmed, never skipped.
-->
<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { errorText, getApi, type ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import {
    addServer,
    certificateOf,
    listServers,
    openServerWindow,
    removeServer,
    signIn,
    signInBrowser,
    signInCode,
    signOutServer,
    type Certificate,
    type TeamServer,
  } from './api';

  const api = getApi();
  const uid = $props.id();

  let servers = $state<TeamServer[]>([]);
  let error = $state('');
  let busy = $state(false);

  let name = $state('');
  let url = $state('');
  /** The certificate that has to be confirmed before the server is added. */
  let certificate = $state<Certificate | null>(null);

  let signing = $state<TeamServer | null>(null);
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let secondStep = $state(false);
  let account = $state<'local' | 'directory'>('local');
  let removing = $state<TeamServer | null>(null);

  async function load() {
    const res = await listServers(api);
    if (res.ok) servers = res.data;
    else error = errorText(res);
  }

  /** While a browser sign-in is under way, the list is read again. */
  const timer = setInterval(() => {
    if (servers.some((s) => s.waiting)) void load();
  }, 2000);
  onDestroy(() => clearInterval(timer));
  onMount(() => void load());

  async function add(pin: string) {
    busy = true;
    error = '';
    const res = await addServer(api, name.trim(), url.trim(), pin);
    busy = false;
    if (res.ok) {
      name = '';
      url = '';
      certificate = null;
      await load();
    } else if (res.code === 'team_certificate') {
      // The refusal names the certificate; ask for it again with that body.
      certificate = certificateOf(res.body);
      if (!certificate) error = res.message;
    } else {
      certificate = null;
      error = errorText(res);
    }
  }

  function startSignIn(server: TeamServer) {
    signing = server;
    username = '';
    password = '';
    code = '';
    account = 'local';
    secondStep = false;
    error = '';
  }

  function endSignIn() {
    signing = null;
    password = '';
    code = '';
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const s = signing;
    if (!s || busy) return;
    busy = true;
    error = '';
    if (secondStep) {
      const res = await signInCode(api, s.id, code.trim());
      busy = false;
      if (signing !== s) return void (await load());
      if (!res.ok) return void (error = errorText(res));
    } else {
      const typed = password;
      password = '';
      const res = await signIn(api, s.id, username.trim(), typed, account === 'directory');
      busy = false;
      // Closed meanwhile, perhaps with another server's dialog open now: the answer is not for that one (T142).
      if (signing !== s) return void (await load());
      if (!res.ok) return void (error = errorText(res));
      if (res.data.secondStep) return void (secondStep = true);
    }
    endSignIn();
    await load();
  }

  async function browser() {
    const s = signing;
    if (!s) return;
    error = '';
    const res = await signInBrowser(api, s.id);
    if (signing !== s) return void (await load());
    if (!res.ok) return void (error = errorText(res));
    endSignIn();
    await load();
  }

  async function act(call: () => Promise<ApiResult<undefined>>) {
    error = '';
    const res = await call();
    if (!res.ok) error = errorText(res);
    await load();
  }

  async function remove() {
    const s = removing;
    removing = null;
    if (s) await act(() => removeServer(api, s.id));
  }
</script>

<section aria-labelledby="{uid}-title" id="team">
  <h2 id="{uid}-title" class="heading-2">Team servers</h2>
  <p class="small muted">
    Work with the hosts of a Lumarack server your team runs. Each server has a window of its own; its passwords and keys stay on it.
  </p>
  {#if error && !signing}<p class="lr-field__error" role="alert">{error}</p>{/if}

  {#if servers.length > 0}
    <ul class="servers">
      {#each servers as s (s.id)}
        <li>
          <div class="who">
            <strong>{s.name}</strong>
            <span class="mono-small muted">{s.url}</span>
            <span class="small">{s.user ? `Signed in as ${s.user}` : s.waiting ? 'Waiting for the browser…' : 'Signed out'}{s.pin ? ', certificate confirmed by you' : ''}</span>
          </div>
          <div class="actions">
            {#if s.user}
              <Button variant="primary" onclick={() => act(() => openServerWindow(api, s.id))}>Open window</Button>
              <Button onclick={() => act(() => signOutServer(api, s.id))}>Sign out</Button>
            {:else}
              <Button variant="primary" onclick={() => startSignIn(s)}>Sign in</Button>
            {/if}
            <Button variant="ghost" onclick={() => (removing = s)}>Remove</Button>
          </div>
        </li>
      {/each}
    </ul>
  {/if}

  <form
    class="lr-formrow"
    onsubmit={(e) => {
      e.preventDefault();
      void add('');
    }}
  >
    <Input label="Name" bind:value={name} required maxlength={64} autocomplete="off" />
    <Input label="Server address" bind:value={url} mono required maxlength={300} placeholder="https://lumarack.example.com" autocomplete="off" spellcheck={false} />
    <Button type="submit" disabled={busy}>Add server</Button>
  </form>
</section>

{#if certificate}
  <Dialog title="Unknown certificate" onClose={() => (certificate = null)}>
    <p>
      This computer does not trust the certificate of <span class="mono-small">{url.trim()}</span>. Confirm it only if the fingerprint is the one
      your server’s administrator gives you: whoever answers with this key can see your password.
    </p>
    <dl class="certificate">
      <dt>Fingerprint</dt>
      <dd class="mono-small">{certificate.fingerprint}</dd>
      <dt>Issued to</dt>
      <dd class="mono-small">{certificate.subject}</dd>
      <dt>Issued by</dt>
      <dd class="mono-small">{certificate.issuer}</dd>
      <dt>Valid until</dt>
      <dd>{certificate.notAfter.slice(0, 10)}</dd>
    </dl>
    <div class="lr-dialog__actions">
      <Button onclick={() => (certificate = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={() => add(certificate?.fingerprint ?? '')}>Trust this key and add</Button>
    </div>
  </Dialog>
{/if}

{#if signing}
  <Dialog title="Sign in to {signing.name}" onClose={endSignIn}>
    <form onsubmit={submit}>
      <p class="mono-small muted">{signing.url}</p>
      {#if secondStep}
        <Input label="Two-factor code or recovery code" bind:value={code} required maxlength={64} autocomplete="one-time-code" />
      {:else}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-account">Account</label>
          <select id="{uid}-account" class="lr-input" bind:value={account} disabled={busy}>
            <option value="local">Lumarack account</option>
            <option value="directory">Account in the server’s directory (LDAP, Active Directory)</option>
          </select>
        </div>
        <Input label="Username" bind:value={username} required maxlength={256} autocomplete="off" />
        <Input label="Password" type="password" bind:value={password} required maxlength={1024} autocomplete="off" />
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        {#if !secondStep}<Button onclick={browser}>Sign in with the browser</Button>{/if}
        <Button type="submit" variant="primary" disabled={busy}>Sign in</Button>
      </div>
      {#if !secondStep}<p class="small muted">Use the browser for single sign-on.</p>{/if}
    </form>
  </Dialog>
{/if}

{#if removing}
  <Dialog title="Remove {removing.name}?" onClose={() => (removing = null)}>
    <p>You are signed out of it and it leaves this list. Nothing on the server changes.</p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (removing = null)}>Cancel</Button>
      <Button variant="danger" onclick={remove}>Remove server</Button>
    </div>
  </Dialog>
{/if}

<style>
  section,
  form {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  form.lr-formrow {
    flex-direction: row;
  }

  h2,
  p {
    margin: 0;
  }

  .servers {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .servers li {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-3);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    background: var(--bg-100);
  }

  .who {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .certificate {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-1) var(--space-3);
    margin: 0;
    overflow-wrap: anywhere;
  }

  .certificate dd {
    margin: 0;
  }
</style>
