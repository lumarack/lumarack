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
  import OneTimePasswordDialog from './OneTimePasswordDialog.svelte';
  import { findUser, problemText, type FoundUser } from './directory';
  import {
    createUser,
    directoryName,
    directoryProvider,
    getPasswordLogin,
    linkIdentity,
    listProviders,
    listUsers,
    resetPassword,
    resetTotp,
    setDisabled,
    setInstanceAdmin,
    setPasswordLogin,
    unlinkIdentity,
    type AdminUser,
    type OneTimePassword,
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
  /** Looking a user up in the directory fills in the subject. */
  let lookup = $state('');
  let match = $state<FoundUser | null>(null);
  let lookupError = $state('');
  let ssoOnly = $state(false);
  let newName = $state('');
  /** The user whose password is about to be reset. */
  let passwordFor = $state<AdminUser | null>(null);
  /** The user whose instance admin rights are about to change. */
  let adminFor = $state<AdminUser | null>(null);
  /** A one-time password on screen; kept nowhere else and dropped when its dialog closes. */
  let issued = $state<OneTimePassword | null>(null);

  const isSelf = (u: AdminUser) => u.id === shell?.userId?.();
  /** The server keeps at least one enabled instance admin, so the only one cannot step down. */
  const lastAdmin = (u: AdminUser) => !u.disabled && !users?.some((o) => o.id !== u.id && o.instanceAdmin && !o.disabled);

  const nameOf = (id: string) => providers.find((p) => p.id === id)?.name ?? (id === directoryProvider ? 'Directory' : id);

  export async function load() {
    const [res, list, p, directory] = await Promise.all([listUsers(api), listProviders(api), getPasswordLogin(api), directoryName(api)]);
    providers = directory ? [{ id: directoryProvider, name: directory }, ...list] : list;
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

  async function issue(call: () => Promise<ApiResult<OneTimePassword>>) {
    if (busy) return false;
    busy = true;
    error = notice = '';
    const res = await call();
    busy = false;
    if (res.ok) issued = res.data;
    else error = errorText(res);
    await load();
    return res.ok;
  }

  async function addUser(event: SubmitEvent) {
    event.preventDefault();
    const name = newName.trim();
    if (!name) return;
    if (await issue(() => createUser(api, name))) newName = '';
  }

  async function confirmReset() {
    const u = passwordFor;
    if (!u) return;
    passwordFor = null;
    await issue(() => resetPassword(api, u.id));
  }

  async function confirmAdmin() {
    const u = adminFor;
    if (!u) return;
    adminFor = null;
    const done = u.instanceAdmin ? `${u.username} is no longer an instance admin.` : `${u.username} is an instance admin.`;
    await run(done, () => setInstanceAdmin(api, u.id, !u.instanceAdmin));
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
    lookup = u.username;
    match = null;
    lookupError = '';
  }

  async function find() {
    if (busy || !lookup.trim()) return;
    const u = linking;
    busy = true;
    lookupError = '';
    match = null;
    const res = await findUser(api, lookup.trim());
    busy = false;
    if (linking !== u) return;
    if (!res.ok) lookupError = errorText(res);
    else if (!res.data) lookupError = 'No user, or more than one, has this name in the directory.';
    else match = res.data;
    subject = match?.id ?? '';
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
        <option value="admins_only">Instance admins only (others use the directory or single sign-on)</option>
      </select>
      <p class="lr-field__help">Keep at least one instance admin with a password, so that you get in when the directory or provider is down.</p>
    </div>
  {/if}

  <form class="lr-formrow" onsubmit={addUser} aria-label="Add user">
    <Input label="New username" name="new-username" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength={64} required bind:value={newName} />
    <Button type="submit" disabled={busy}>Add user</Button>
  </form>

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
            <td>{u.username}{#if u.instanceAdmin}{' '}<span class="small">(instance admin)</span>{/if}{#if u.adminGroups.length > 0}{' '}<span class="small">(instance admin through {u.adminGroups.join(', ')})</span>{/if}</td>
            <td>
              {#if u.identity}
                {nameOf(u.identity.provider)}: <span class="mono-small">{u.identity.subject}</span>{u.hasPassword ? '' : ' (no Lumarack password)'}
              {:else}
                Password
              {/if}
              {#if u.totpEnabled}{' '}<span class="small">(two-factor login)</span>{/if}
            </td>
            <td>{u.disabled ? 'Disabled' : 'Active'}</td>
            <td class="actions">
              {#if !isSelf(u)}
                <Button variant="ghost" disabled={busy} aria-label="{u.disabled ? 'Enable' : 'Disable'} {u.username}" onclick={() => toggle(u)}>
                  {u.disabled ? 'Enable' : 'Disable'}
                </Button>
              {/if}
              {#if !isSelf(u) && !(u.identity && !u.hasPassword)}
                <Button variant="ghost" disabled={busy} aria-label="Reset password of {u.username}" onclick={() => (passwordFor = u)}>Reset password…</Button>
              {/if}
              {#if !u.instanceAdmin}
                <Button variant="ghost" disabled={busy} aria-label="Make {u.username} instance admin" onclick={() => (adminFor = u)}>Make instance admin</Button>
              {:else if !(isSelf(u) && lastAdmin(u))}
                <Button variant="ghost" disabled={busy} aria-label="Remove instance admin from {u.username}" onclick={() => (adminFor = u)}>Remove instance admin</Button>
              {/if}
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
    <form class="lr-formrow" onsubmit={submitLink} aria-label="Link {linking.username} to a provider">
      <div class="lr-field">
        <label class="lr-field__label" for="link-provider">Provider</label>
        <select id="link-provider" class="lr-input" disabled={busy} bind:value={provider} onchange={() => ([subject, match] = ['', null])}>
          {#each providers as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
        </select>
      </div>
      {#if provider === directoryProvider}
        <Input label="Username in the directory" name="lookup" maxlength={128} autocomplete="off" autocapitalize="off" spellcheck="false" bind:value={lookup} />
        <Button disabled={busy || !lookup.trim()} onclick={find}>Find</Button>
        <p class="small found" role="status">
          {#if match}
            {match.name || match.login}: <span class="mono-small">{match.dn}</span>{match.off ? `. ${problemText(match.off)}` : ''}
          {:else}
            Find the user first; the account is linked to their stable ID, not the name.
          {/if}
        </p>
        {#if lookupError}
          <p class="lr-field__error" role="alert">{lookupError}</p>
        {/if}
      {:else}
        <Input label="Subject (the provider's identifier for the user)" name="subject" mono required bind:value={subject} />
      {/if}
      <label class="check"><input type="checkbox" bind:checked={ssoOnly} /> Remove the Lumarack password (sign in only there)</label>
      <Button type="submit" variant="primary" disabled={busy || !subject.trim()}>Save link</Button>
      <Button onclick={() => (linking = null)}>Cancel</Button>
    </form>
  {/if}
</section>

{#if issued}
  <OneTimePasswordDialog username={issued.username} password={issued.password} onClose={() => (issued = null)} />
{/if}

{#if passwordFor}
  <Dialog title="Reset password of {passwordFor.username}?" onClose={() => (passwordFor = null)}>
    <p class="lr-dialog__body">
      Every session of {passwordFor.username} ends and the old password stops working. You get a one-time password to give them, which
      they must change when they sign in.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (passwordFor = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={confirmReset}>Reset password</Button>
    </div>
  </Dialog>
{/if}

{#if adminFor}
  <Dialog
    title={adminFor.instanceAdmin ? `Remove instance admin from ${adminFor.username}?` : `Make ${adminFor.username} an instance admin?`}
    onClose={() => (adminFor = null)}
  >
    <p class="lr-dialog__body">
      {#if !adminFor.instanceAdmin}
        Instance admins manage all users, workspaces and backups, and can join any workspace as its admin.
      {:else if isSelf(adminFor)}
        You are signed out and can no longer use Administration.
      {:else}
        Every session of {adminFor.username} ends. Their workspace memberships stay.
      {/if}
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (adminFor = null)}>Cancel</Button>
      <Button variant={adminFor.instanceAdmin ? 'danger' : 'primary'} disabled={busy} onclick={confirmAdmin}>
        {adminFor.instanceAdmin ? 'Remove instance admin' : 'Make instance admin'}
      </Button>
    </div>
  </Dialog>
{/if}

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

  td {
    padding: var(--space-2) var(--space-3);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
    justify-content: flex-end;
  }

  .found {
    flex-basis: 100%;
    overflow-wrap: anywhere;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
