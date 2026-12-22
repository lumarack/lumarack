<!--
  The signed-in user's account page: two-factor login (T1.8b) and linked
  sign-in (T10.3c). Linking asks for the Lumarack password, and a code from a
  user with two-factor login, sends the browser to the identity provider, and
  on return shows the verified identity for a same-origin confirmation; the
  link is written only on that confirmation (T10.3 decision 3). Unlinking is
  an admin action (Administration, Users).
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import Link from '@lucide/svelte/icons/link';
  import { onMount } from 'svelte';
  import { errorText, getApi } from '../api';
  import { getShell } from '../shell';
  import { totpStatus, type TotpStatus } from '../totp/api';
  import TwoFactor from '../totp/TwoFactor.svelte';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { confirmLink, listProviders, pendingLink, startLink, type PendingLink, type SsoProvider } from './sso';

  const api = getApi();
  const shell = getShell();
  let status = $state<TotpStatus | null>(null);
  let statusError = $state('');
  let username = $state('');
  let factor = $state('');

  async function readStatus() {
    const res = await totpStatus(api);
    if (res.ok) [status, statusError] = [res.data, ''];
    else statusError = `Two-factor login could not be read. ${errorText(res)}`;
  }
  let providers = $state<SsoProvider[] | null>(null);
  let pending = $state<PendingLink | null>(null);
  let choice = $state('');
  let password = $state('');
  let busy = $state(false);
  let error = $state('');
  let notice = $state('');

  async function load() {
    providers = await listProviders(api);
    if (!choice && providers[0]) choice = providers[0].id;
    // The callback of a link-mode attempt leaves a verified identity waiting.
    if (new URL(location.href).searchParams.get('oidc') === 'link') {
      const res = await pendingLink(api);
      if (res.ok) pending = res.data;
      else if (res.status === 404) error = 'The sign-in took too long or was already used. Start again.';
      else error = errorText(res);
    }
  }

  async function begin(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !choice) return;
    busy = true;
    error = notice = '';
    const [p, c] = [password, factor.trim()];
    password = factor = '';
    const res = await startLink(api, choice, p, status?.enabled ? c : undefined);
    busy = false;
    if (res.ok) location.assign(res.data.url);
    else error = errorText(res);
  }

  async function confirm() {
    if (busy) return;
    busy = true;
    error = '';
    const res = await confirmLink(api);
    busy = false;
    if (res.ok) {
      notice = `Your account is now linked to ${pending?.providerName ?? 'the provider'}. You can sign in with it.`;
      pending = null;
    } else error = errorText(res);
  }

  function cancel() {
    // The attempt expires on its own and the cookie is cleared by the next sign-in.
    pending = null;
    notice = 'Nothing was linked.';
  }

  onMount(() => {
    void load();
    void readStatus();
    // The recovery codes file says whose they are.
    void api.session().then((res) => {
      if (res.ok) username = res.data.user.username;
    });
  });
</script>

<main class="account">
  <PageHeader title={pages.account.label} icon={pages.account.icon} description="How you sign in." />
  {#if shell?.desktop?.()}
    <EmptyState icon={pages.account.icon} text="The desktop app has no account to manage.">
      You unlock it with the vault passphrase. Your own choices are under <a href="/settings">Settings</a>.
    </EmptyState>
  {:else}
    <TwoFactor {status} loadError={statusError} {username} reload={readStatus} />
  <section aria-labelledby="sso-title">
    <h2 id="sso-title" class="heading-2">Linked sign-in</h2>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if notice}<p class="body" role="status">{notice}</p>{/if}

    {#if pending}
      <div class="confirm" role="group" aria-labelledby="confirm-title">
        <p id="confirm-title" class="body">
          Link your Lumarack account to this {pending.providerName} identity?
        </p>
        <dl class="ident">
          {#if pending.name}<dt>Name</dt><dd>{pending.name}</dd>{/if}
          <dt>Identifier</dt><dd class="mono-small">{pending.subject}</dd>
        </dl>
        <p class="small">Check that this is your identity at the provider. Linking it lets whoever controls it sign in as you.</p>
        <div class="row">
          <Button variant="primary" disabled={busy} onclick={confirm}>Link this identity</Button>
          <Button disabled={busy} onclick={cancel}>Cancel</Button>
        </div>
      </div>
    {:else if providers === null}
      <p class="body" role="status">Loading…</p>
    {:else if providers.length === 0}
      <EmptyState icon={Link} text="No single sign-in provider is set up on this server.">
        Sign in with your password. An instance admin sets providers up on the server.
      </EmptyState>
    {:else}
      <p class="body">
        Link your account to a provider to sign in with it. This asks for your Lumarack password and then signs you in again
        at the provider. Your roles and workspaces stay as they are. To change or remove a link, ask an instance admin.
      </p>
      <form class="link" onsubmit={begin} aria-label="Link a sign-in provider">
        <div class="lr-field">
          <label class="lr-field__label" for="sso-provider">Provider</label>
          <select id="sso-provider" class="lr-input" bind:value={choice} disabled={busy}>
            {#each providers as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
          </select>
        </div>
        <Input label="Your Lumarack password" name="password" type="password" autocomplete="current-password" required bind:value={password} />
        {#if status?.enabled}
          <Input label="Code or recovery code" name="one-time-code" autocomplete="one-time-code" spellcheck="false" autocapitalize="off" maxlength={32} required bind:value={factor} />
        {/if}
        <Button type="submit" variant="primary" disabled={busy}>Link to provider</Button>
      </form>
    {/if}
  </section>
  {/if}
</main>

<style>
  .account {
    flex: 1;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    max-width: 48rem;
  }

  section,
  .confirm {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p,
  dl,
  dd {
    margin: 0;
  }

  .link {
    display: flex;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .ident {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--space-1) var(--space-3);
  }

  dt {
    color: var(--ink-200);
  }

  dd {
    overflow-wrap: anywhere;
  }

  .row {
    display: flex;
    gap: var(--space-2);
  }
</style>
