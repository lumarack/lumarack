<!--
  The Users section of the admin page (T10.3c), for instance admins: who can
  sign in and how. Every linked or provisioned user shows the provider and
  subject, so a username claimed at the provider is visibly an SSO account.
  Admins can disable or enable a user (disabling ends their sessions), link
  or unlink an identity, and set the password-login policy.
-->
<script lang="ts">
  import { errorText, getApi, type ApiResult } from '../api';
  import { getShell } from '../shell';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import {
    getPasswordLogin,
    linkIdentity,
    listProviders,
    listUsers,
    resetTotp,
    setDisabled,
    setPasswordLogin,
    unlinkIdentity,
    type AdminUser,
    type PasswordLogin,
    type SsoProvider,
  } from '../auth/sso';

  const api = getApi();
  const shell = getShell();
  /** The user whose two-factor login is about to be reset. */
  let resetting = $state<AdminUser | null>(null);
  /** A refused link of one's own enrolled account, which needs a code. */
  let linkSelf = $state(false);
  let users = $state<AdminUser[] | null>(null);
  let providers = $state<SsoProvider[]>([]);
  let policy = $state<PasswordLogin | null>(null);
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);
  let linking = $state<AdminUser | null>(null);
  let provider = $state('');
  let subject = $state('');
  let ssoOnly = $state(false);

  const nameOf = (id: string) => providers.find((p) => p.id === id)?.name ?? id;

  async function load() {
    const [res, list, p] = await Promise.all([listUsers(api), listProviders(api), getPasswordLogin(api)]);
    providers = list;
    if (p.ok) policy = p.data;
    if (res.ok) users = res.data;
    else error = `The users could not be read. ${errorText(res)}`;
  }

  async function run(done: string, call: () => Promise<ApiResult<unknown>>) {
    if (busy) return;
    busy = true;
    error = notice = '';
    const res = await call();
    busy = false;
    if (res.ok) notice = done;
    else error = errorText(res);
    await load();
  }

  const toggle = (u: AdminUser) =>
    run(u.disabled ? `${u.username} is enabled.` : `${u.username} is disabled and signed out.`, () => setDisabled(api, u.id, !u.disabled));

  const unlink = (u: AdminUser) => run(`${u.username} is unlinked and signed out.`, () => unlinkIdentity(api, u.id));

  function openLink(u: AdminUser) {
    linking = u;
    linkSelf = false;
    provider = providers[0]?.id ?? '';
    subject = '';
    ssoOnly = false;
  }

  async function submitLink(event: SubmitEvent) {
    event.preventDefault();
    const u = linking;
    if (!u || !provider || !subject.trim()) return;
    linking = null;
    await run(`${u.username} is linked.`, async () => {
      const res = await linkIdentity(api, u.id, provider, subject.trim(), ssoOnly);
      linkSelf = !res.ok && res.status === 409 && u.totpEnabled && u.id === shell?.userId?.();
      return res;
    });
  }

  async function reset() {
    const u = resetting;
    if (!u) return;
    resetting = null;
    await run(`Two-factor login of ${u.username} is reset, and they are signed out.`, () => resetTotp(api, u.id));
  }

  async function changePolicy(event: Event) {
    const mode = (event.currentTarget as HTMLSelectElement).value as PasswordLogin;
    await run('Password sign-in policy saved.', () => setPasswordLogin(api, mode));
  }

  void load();
</script>

<section class="users" aria-labelledby="users-title">
  <h2 id="users-title" class="heading-2">Users and sign-in</h2>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}
  {#if linkSelf}
    <p class="body">
      Your account has two-factor login, so link it yourself on your <a href="/account">account page</a>, which asks for a code.
    </p>
  {/if}

  {#if policy}
    <div class="lr-field">
      <label class="lr-field__label" for="password-policy">Password sign-in</label>
      <select id="password-policy" class="lr-input" value={policy} disabled={busy} onchange={changePolicy}>
        <option value="all">Everyone may use a password</option>
        <option value="admins_only">Instance admins only (others use single sign-on)</option>
      </select>
      <p class="lr-field__help">Keep at least one instance admin with a password, so a provider outage cannot lock everyone out.</p>
    </div>
  {/if}

  {#if users === null}
    <p class="body" role="status">Loading…</p>
  {:else}
    <table class="lr-hosttable">
      <caption class="lr-visually-hidden">Users</caption>
      <thead>
        <tr>
          <th scope="col">User</th>
          <th scope="col">Sign-in</th>
          <th scope="col">Status</th>
          <th scope="col"><span class="lr-visually-hidden">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each users as u (u.id)}
          <tr>
            <td>{u.username}{#if u.instanceAdmin}{' '}<span class="small">(instance admin)</span>{/if}</td>
            <td>
              {#if u.identity}
                {nameOf(u.identity.provider)}: <span class="mono-small">{u.identity.subject}</span>{u.hasPassword ? '' : ' (single sign-on only)'}
              {:else}
                Password
              {/if}
              {#if u.totpEnabled}{' '}<span class="small">(two-factor login)</span>{/if}
            </td>
            <td>{u.disabled ? 'Disabled' : 'Active'}</td>
            <td class="actions">
              <Button variant="ghost" disabled={busy} aria-label="{u.disabled ? 'Enable' : 'Disable'} {u.username}" onclick={() => toggle(u)}>
                {u.disabled ? 'Enable' : 'Disable'}
              </Button>
              {#if u.totpEnabled && u.id !== shell?.userId?.()}
                <Button variant="ghost" disabled={busy} aria-label="Reset two-factor login of {u.username}" onclick={() => (resetting = u)}>Reset 2FA…</Button>
              {/if}
              {#if u.identity}
                <Button variant="ghost" disabled={busy} aria-label="Unlink {u.username}" onclick={() => unlink(u)}>Unlink</Button>
              {:else if providers.length > 0}
                <Button variant="ghost" disabled={busy} aria-label="Link {u.username}" onclick={() => openLink(u)}>Link</Button>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}

  {#if linking}
    <form class="link" onsubmit={submitLink} aria-label="Link {linking.username} to a provider">
      <div class="lr-field">
        <label class="lr-field__label" for="link-provider">Provider</label>
        <select id="link-provider" class="lr-input" bind:value={provider}>
          {#each providers as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
        </select>
      </div>
      <Input label="Subject (the provider's identifier for the user)" name="subject" mono required bind:value={subject} />
      <label class="check"><input type="checkbox" bind:checked={ssoOnly} /> Single sign-on only (remove the password)</label>
      <Button type="submit" variant="primary" disabled={busy}>Save link</Button>
      <Button onclick={() => (linking = null)}>Cancel</Button>
    </form>
  {/if}
</section>

{#if resetting}
  <Dialog title="Reset two-factor login of {resetting.username}?" onClose={() => (resetting = null)}>
    <p class="lr-dialog__body">
      Their authenticator app and recovery codes stop working, and every session of {resetting.username} ends. They can then sign in
      with the password alone, and workspaces that require two-factor login refuse them until they set it up again.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (resetting = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={reset}>Reset and sign out</Button>
    </div>
  </Dialog>
{/if}

<style>
  .users {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .actions {
    display: flex;
    gap: var(--space-1);
    justify-content: flex-end;
  }

  .link {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-3);
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
