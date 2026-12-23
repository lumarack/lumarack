<!--
  Sign-in with an LDAP directory or Active Directory (R0.13), for instance
  admins. A test uses what is in the form, saved or not. The service account's
  password is write-only, and the server drops it when it would go to another
  place than it was entered for (T170).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { relativeTime } from '../time';
  import {
    getDirectory,
    problemText,
    removeDirectory,
    saveDirectory,
    stepText,
    testDirectory,
    type DirectoryConfig,
    type DirectoryView,
    type TestResult,
  } from './directory';

  let { onChange }: { onChange?: () => void } = $props();

  const api = getApi();
  const uid = $props.id();

  const blank: DirectoryConfig = {
    enabled: true, name: 'Active Directory', kind: 'ad', servers: [], tls: 'ldaps', ca: '', bind: 'service', bindDn: '', upnSuffix: '',
    baseDn: '', userFilter: '', loginAttr: '', groupBase: '', provision: false, maxFailures: 3,
  };

  let stored = $state.raw<DirectoryView | null>(null);
  let open = $state(false);
  let c = $state<DirectoryConfig>({ ...blank });
  let servers = $state('');
  let failures = $state('3');
  let secret = $state('');
  let testUser = $state('');
  let testPassword = $state('');
  let result = $state<TestResult | null>(null);
  let busy = $state<'' | 'save' | 'test' | 'remove'>('');
  let error = $state('');
  let notice = $state('');
  let removing = $state(false);

  function adopt(v: DirectoryView) {
    stored = v;
    if (v.configured) {
      const { configured: _c, hasSecret: _h, check: _k, ...rest } = v;
      c = rest;
    } else c = { ...blank };
    servers = c.servers.join('\n');
    failures = String(c.maxFailures || 3);
    secret = testUser = testPassword = '';
  }

  async function load() {
    const res = await getDirectory(api);
    if (res.ok) adopt(res.data);
    else error = `The directory’s settings could not be read. ${errorText(res)}`;
  }

  const config = $derived<DirectoryConfig>({
    ...c,
    servers: servers.split(/[\s,]+/).filter((s) => s !== ''),
    maxFailures: Number(failures) || 0,
  });
  /** The stored password is for exactly these settings only. */
  const kept = $derived(
    !!stored?.hasSecret &&
      stored.servers.join('\n') === config.servers.join('\n') &&
      stored.tls === config.tls &&
      stored.ca.trim() === config.ca.trim() &&
      stored.bindDn === config.bindDn.trim(),
  );
  // A result is for the settings it was made with.
  let turn = 0;
  $effect.pre(() => {
    void JSON.stringify([config, secret]);
    turn++;
    result = null;
  });
  const needsSecret = $derived(c.bind === 'service' && !kept);

  function pickKind(event: Event) {
    c.kind = (event.currentTarget as HTMLSelectElement).value as DirectoryConfig['kind'];
    if (c.kind === 'ldap') c.bind = 'service';
    if (c.name === 'Active Directory' || c.name === 'LDAP') c.name = c.kind === 'ad' ? 'Active Directory' : 'LDAP';
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = 'save';
    error = notice = '';
    const res = await saveDirectory(api, config, secret);
    busy = '';
    if (!res.ok) return void (error = errorText(res));
    adopt(res.data);
    notice = res.data.enabled ? 'Saved. Users can sign in with the directory.' : 'Saved. Directory sign-in is off, and the sessions it opened have ended.';
    onChange?.();
  }

  async function test() {
    if (busy) return;
    busy = 'test';
    error = notice = '';
    result = null;
    const password = testPassword;
    testPassword = '';
    const at = turn;
    const res = await testDirectory(api, config, secret, testUser.trim(), password);
    busy = '';
    if (at !== turn) error = open ? 'The settings changed during the test. Test again.' : '';
    else if (res.ok) result = res.data;
    else error = errorText(res);
  }

  async function remove() {
    removing = false;
    busy = 'remove';
    error = notice = '';
    const res = await removeDirectory(api);
    busy = '';
    if (!res.ok) return void (error = errorText(res));
    notice = 'The directory is removed, and the sessions it opened have ended.';
    result = null;
    open = false;
    await load();
    onChange?.();
  }

  void load();
</script>

<section aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="heading-2">Directory (LDAP, Active Directory)</h2>
  {#if notice}<p class="body" role="status">{notice}</p>{/if}
  {#if !stored}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{:else}<p class="body" role="status">Loading…</p>{/if}
  {:else}
    <p class="body">
      {#if !stored.configured}
        Users sign in with the password they have in your directory. Nothing is set up yet.
      {:else if stored.enabled}
        On: users sign in with {stored.name} at <span class="mono-small">{stored.servers.join(', ')}</span>.
      {:else}
        Set up, but turned off.
      {/if}
    </p>
    {#if stored.check}
      <p class="small">
        Signed-in users were last checked {relativeTime(new Date(stored.check.at))}{stored.check.problem ? '' : `: ${stored.check.users}, all fine`}.
      </p>
      {#if stored.check.problem}
        <p class="lr-field__error" role="alert">
          {problemText(stored.check.problem)} Without an answer, users who signed in with the directory are signed out after half an hour.
        </p>
      {/if}
    {/if}

    {#if !open}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="row">
        <Button onclick={() => (open = true)}>{stored.configured ? 'Change directory…' : 'Set up a directory…'}</Button>
      </div>
    {:else}
      <form class="lr-dialog__form" onsubmit={save} aria-label="Directory settings">
        <label class="check"><input type="checkbox" bind:checked={c.enabled} /> Let users sign in with the directory</label>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-kind">Kind</label>
          <select id="{uid}-kind" class="lr-input" value={c.kind} onchange={pickKind}>
            <option value="ad">Active Directory (also Samba)</option>
            <option value="ldap">OpenLDAP or another LDAP directory</option>
          </select>
        </div>
        <Input label="Name on the sign-in page" bind:value={c.name} maxlength={60} required autocomplete="off" />
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-servers">Servers</label>
          <textarea id="{uid}-servers" class="lr-input lr-input--mono" rows="2" required spellcheck="false" autocomplete="off" placeholder={c.tls === 'ldaps' ? 'dc1.example.com:636' : 'dc1.example.com:389'} aria-describedby="{uid}-servers-help" bind:value={servers}></textarea>
          <p id="{uid}-servers-help" class="lr-field__help">Name and port, one per line, at most 3. They are tried in this order. Use the name in the server’s certificate.</p>
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-tls">Encryption</label>
          <select id="{uid}-tls" class="lr-input" bind:value={c.tls}>
            <option value="ldaps">LDAPS (usually port 636)</option>
            <option value="starttls">StartTLS (usually port 389)</option>
          </select>
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-ca">CA certificate (PEM)</label>
          <textarea id="{uid}-ca" class="lr-input lr-input--mono" rows="3" spellcheck="false" autocomplete="off" aria-describedby="{uid}-ca-help" bind:value={c.ca}></textarea>
          <p id="{uid}-ca-help" class="lr-field__help">For a directory with a certificate from your own CA. Empty uses the CAs this server trusts. The certificate is always checked.</p>
        </div>
        {#if c.kind === 'ad'}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-bind">How users are found</label>
            <select id="{uid}-bind" class="lr-input" aria-describedby="{uid}-bind-help" bind:value={c.bind}>
              <option value="service">With a service account</option>
              <option value="direct">With the user’s own sign-in</option>
            </select>
            <p id="{uid}-bind-help" class="lr-field__help">
              {c.bind === 'service'
                ? 'Signed-in users are checked every 5 minutes: who is disabled or leaves a group loses access then.'
                : 'Nobody can be asked about a user later, so sessions last one hour at most, and that long somebody disabled in the directory may still work.'}
            </p>
          </div>
        {/if}
        {#if c.bind === 'service'}
          <Input label="Service account" bind:value={c.bindDn} mono maxlength={2048} required autocomplete="off" spellcheck={false} help={c.kind === 'ad' ? 'Such as lumarack@example.com. It needs to read users and groups, nothing more.' : 'Such as cn=lumarack,ou=services,dc=example,dc=com. It needs to read users and groups, nothing more.'} />
          <Input
            label="Service account password"
            type="password"
            bind:value={secret}
            maxlength={1024}
            required={needsSecret}
            autocomplete="off"
            help={needsSecret && stored.hasSecret ? 'Enter it again: the server, encryption, CA or account changed.' : needsSecret ? 'Kept in the vault. Sign-in with the directory needs the vault to be unsealed.' : 'Stored. Leave empty to keep it.'}
          />
        {:else}
          <Input label="Domain" bind:value={c.upnSuffix} mono maxlength={253} required autocomplete="off" spellcheck={false} help="The part after @ in users’ sign-in names, such as example.com." />
        {/if}
        <Input label="Where users are (base DN)" bind:value={c.baseDn} mono maxlength={2048} required autocomplete="off" spellcheck={false} placeholder="dc=example,dc=com" />
        {#if c.kind === 'ldap'}
          <Input label="Attribute with the user name" bind:value={c.loginAttr} mono maxlength={64} autocomplete="off" spellcheck={false} placeholder="uid" />
          <Input label="Where groups are (base DN)" bind:value={c.groupBase} mono maxlength={2048} autocomplete="off" spellcheck={false} help="Empty uses the same place as for users." />
        {/if}
        <Input label="Who may sign in (LDAP filter)" bind:value={c.userFilter} mono maxlength={1024} autocomplete="off" spellcheck={false} help="Empty allows every user found. For one group in Active Directory: (memberOf=cn=lumarack-users,ou=groups,dc=example,dc=com)" />
        <Input label="Wrong passwords before a pause of 30 minutes" type="number" bind:value={failures} min={1} max={10} required help="Per user. Set it lower than the directory’s own lockout, so that nobody can lock accounts from here." />
        <label class="check"><input type="checkbox" bind:checked={c.provision} /> Create a Lumarack account at the first sign-in</label>
        <p class="small">A new account has no access until it gets a role, by hand or through a group.{c.provision ? '' : ' Without this, link each user under Users and sign-in.'}</p>

        <fieldset>
          <legend class="body-strong">Test these settings</legend>
          <p class="small">Nothing is saved. A user is optional; a wrong password counts in the directory.</p>
          <div class="lr-formrow">
            <Input label="User to look up" bind:value={testUser} maxlength={128} autocomplete="off" autocapitalize="off" spellcheck={false} />
            <Input label="Their password" type="password" bind:value={testPassword} maxlength={1024} autocomplete="off" />
            <Button disabled={busy !== ''} onclick={test}>{busy === 'test' ? 'Testing…' : 'Test'}</Button>
          </div>
          <div role="status">
            {#if result}
              <ul class="steps">
                {#each result.steps as s, i (i)}
                  <li>
                    <strong>{stepText(s)}:</strong>
                    {s.problem ? problemText(s.problem) : 'OK'}
                  </li>
                {/each}
                {#if c.bind === 'direct' && result.user === null && result.steps.every((s) => !s.problem)}
                  <li>Give a user and their password to test more than the connection.</li>
                {/if}
              </ul>
              {#if result.user}
                <p class="small">
                  {result.user.name || result.user.login}, <span class="mono-small">{result.user.dn}</span>{result.user.off ? `. ${problemText(result.user.off)}` : ''}.
                  In {result.groupCount} group{result.groupCount === 1 ? '' : 's'}{result.roles.length
                    ? `; with a role here: ${result.roles.map((r) => r.groupName).join(', ')}`
                    : ', none with a role here'}.
                </p>
              {/if}
            {/if}
          </div>
        </fieldset>

        {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
        <div class="row">
          <Button type="submit" variant="primary" disabled={busy !== ''}>{busy === 'save' ? 'Saving…' : 'Save directory'}</Button>
          <Button
            disabled={busy !== ''}
            onclick={() => {
              if (stored) adopt(stored);
              open = false;
              error = '';
              result = null;
            }}>Cancel</Button
          >
          {#if stored.configured}<Button variant="danger" disabled={busy !== ''} onclick={() => (removing = true)}>Remove directory…</Button>{/if}
        </div>
      </form>
    {/if}
  {/if}
</section>

{#if removing}
  <Dialog title="Remove the directory?" onClose={() => (removing = false)}>
    <p class="lr-dialog__body">
      Users who signed in with it are signed out and lose what they have through its groups. Accounts stay linked to this directory; one you
      set up later is a new one, and each user has to be linked again.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (removing = false)}>Cancel</Button>
      <Button variant="danger" onclick={remove}>Remove directory</Button>
    </div>
  </Dialog>
{/if}

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  form {
    max-width: 40rem;
  }

  h2,
  p,
  ul {
    margin: 0;
  }

  fieldset {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: var(--space-3);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    min-width: 0;
  }

  .steps {
    padding-left: var(--space-4);
  }

  .check,
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  p,
  li {
    overflow-wrap: anywhere;
  }
</style>
