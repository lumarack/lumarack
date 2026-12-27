<!--
  The credential profiles of a workspace: every member sees their names,
  kinds, usernames and usage; admins create, change, delete and reveal
  them. Controls a role cannot use are hidden; the server still decides.
  No state here holds a secret: reveals live in RevealDialog only.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import AddressNotice from './AddressNotice.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import Plus from '@lucide/svelte/icons/plus';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import { replaceState } from '$app/navigation';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { relativeTime } from '../time';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import { deleteProfile, forgetPrevious, listProfiles, profileUsage, restoreProfile, type Profile, type Usage } from './api';
  import ProfileDialog from './ProfileDialog.svelte';
  import PublicKeyDialog from './PublicKeyDialog.svelte';
  import RevealDialog from './RevealDialog.svelte';
  import TotpNotice from '../totp/Notice.svelte';

  type Open =
    | { mode: 'new' }
    | { mode: 'edit'; profile: Profile }
    | { mode: 'delete'; profile: Profile }
    | { mode: 'restore' | 'forget'; profile: Profile }
    | { mode: 'reveal'; profile: Profile }
    | { mode: 'public'; profile: Profile };

  const api = getApi();

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let profiles = $state<Profile[] | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');
  let dialog = $state<Open | null>(null);
  let dialogError = $state('');
  let inUse = $state(false);
  let busy = $state(false);
  /** Usage per expanded profile: loading, its error text, or the list. */
  let usage = $state<Record<string, 'loading' | string | Usage>>({});
  /** Changes on every workspace switch; a late answer for another one is dropped. */
  let gen = 0;

  const admin = $derived(current?.role === 'admin');

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws);
  }

  async function open(ws: Workspace) {
    const at = ++gen;
    current = ws;
    // Closing a reveal clears its secret; nothing carries over to another workspace.
    dialog = null;
    usage = {};
    profiles = null;
    error = '';
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    const res = await listProfiles(api, ws.id);
    if (at !== gen) return;
    if (res.ok) profiles = res.data;
    else error = errorText(res);
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  async function reload() {
    if (!current) return;
    const at = gen;
    const res = await listProfiles(api, current.id);
    if (at !== gen) return;
    if (res.ok) profiles = res.data;
    else error = errorText(res);
  }

  async function toggleUsage(p: Profile) {
    if (!current) return;
    if (usage[p.id] !== undefined) {
      delete usage[p.id];
      return;
    }
    const at = gen;
    usage[p.id] = 'loading';
    const res = await profileUsage(api, current.id, p.id);
    if (at !== gen || usage[p.id] === undefined) return;
    usage[p.id] = res.ok ? res.data : errorText(res);
  }

  function show(o: Open) {
    dialog = o;
    dialogError = '';
    inUse = false;
  }

  function closeDialog() {
    if (!busy) dialog = null;
  }

  async function done(generated?: Profile) {
    // A new key is of no use until a server has its public half, so show it at once.
    dialog = generated ? { mode: 'public', profile: generated } : null;
    usage = {};
    await reload();
  }

  async function remove(event: SubmitEvent) {
    event.preventDefault();
    if (dialog?.mode !== 'delete' || !current || busy) return;
    const p = dialog.profile;
    busy = true;
    const res = await deleteProfile(api, current.id, p.id);
    busy = false;
    if (res.ok) {
      await done();
      return;
    }
    dialogError = errorText(res);
    inUse = res.status === 409;
  }

  async function restore(event: SubmitEvent) {
    event.preventDefault();
    if (dialog?.mode !== 'restore' || !current || busy) return;
    busy = true;
    const res = await restoreProfile(api, current.id, dialog.profile.id, dialog.profile.revision);
    busy = false;
    if (res.ok) await done();
    else dialogError = errorText(res);
  }

  async function forget(event: SubmitEvent) {
    event.preventDefault();
    if (dialog?.mode !== 'forget' || !current || busy) return;
    busy = true;
    const res = await forgetPrevious(api, current.id, dialog.profile.id, dialog.profile.revision);
    busy = false;
    if (res.ok) await done();
    else dialogError = errorText(res);
  }

  /** From a refused delete: close the dialog and open the profile's usage. */
  function showUsage(p: Profile) {
    dialog = null;
    if (usage[p.id] === undefined) void toggleUsage(p);
  }

  const kindText = (k: Profile['kind']) => ({ ssh: 'SSH', bmc: 'BMC', vnc: 'VNC' })[k];
  const typeText = (t: Profile['secretType']) => (t === 'password' ? 'Password' : 'Private key');
  const link = (kind: 'host' | 'folder', id: string) =>
    `/?${new URLSearchParams({ w: current?.id ?? '', [kind]: id })}`;

  void start();
</script>

{#snippet when(iso: string | null, none: string)}
  {#if iso && !Number.isNaN(Date.parse(iso))}
    <time datetime={iso} title={new Date(iso).toLocaleString()}>{relativeTime(new Date(iso))}</time>
  {:else}
    <span class="muted">{none}</span>
  {/if}
{/snippet}

{#snippet usageList(title: string, kind: 'host' | 'folder', items: Usage['hosts'], total: number)}
  <h3 class="label usage-title">{title} ({total})</h3>
  {#if items.length === 0}
    <p class="small muted">None.</p>
  {:else}
    <ul class="usage-list">
      {#each items as it (it.id)}
        <li><a class="mono-small" href={link(kind, it.id)}>{it.name}</a></li>
      {/each}
    </ul>
    {#if total > items.length}<p class="small muted">Showing the first {items.length} of {total}.</p>{/if}
  {/if}
{/snippet}

<main class="credentials lr-page">
  <PageHeader
    title={pages.credentials.label}
    icon={pages.credentials.icon}
    description="The logins hosts and BMCs are reached with. Folders and hosts name the profile to use."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="cred-workspace">Workspace</label>
        <select id="cred-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}
            <option value={w.id}>{w.name} ({w.role})</option>
          {/each}
        </select>
      </div>
    {/if}
    {#snippet action()}
      {#if admin && profiles}
        <Button variant="primary" onclick={() => show({ mode: 'new' })}>{#snippet icon()}<Plus />{/snippet}New profile</Button>
      {/if}
    {/snippet}
  </PageHeader>

  <TotpNotice workspace={current?.id} />
  {#if admin && current}{#key current.id}<AddressNotice workspace={current.id} />{/key}{/if}

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.credentials.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else if error}
    <p class="lr-field__error" role="alert">{error}</p>
    {#if current}{@const ws = current}<Button onclick={() => open(ws)}>Try again</Button>{/if}
  {:else if !profiles}
    <p class="small muted" role="status">Loading profiles…</p>
  {:else if profiles.length === 0}
    <EmptyState icon={pages.credentials.icon} text="This workspace has no credential profiles yet.">
      {admin ? 'Add one with New profile, then assign it to a folder or a host.' : 'A workspace admin adds them.'}
    </EmptyState>
  {:else}
    <p class="small muted">
      Open a profile to see the folders and hosts that set it, and every host that logs in with it.
    </p>
    <table class="lr-hosttable">
      <thead>
        <tr>
          <th scope="col">Name</th>
          <th scope="col">Kind</th>
          <th scope="col">Secret type</th>
          <th scope="col">Username</th>
          <th scope="col">Created</th>
          <th scope="col">Rotated</th>
          {#if admin}<th scope="col"><span class="lr-visually-hidden">Actions</span></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each profiles as p (p.id)}
          {@const u = usage[p.id]}
          <tr>
            <td>
              <button
                type="button"
                class="lr-btn lr-btn--ghost expand"
                aria-expanded={u !== undefined}
                aria-controls="usage-{p.id}"
                onclick={() => toggleUsage(p)}
              >
                {#if u !== undefined}<ChevronDown />{:else}<ChevronRight />{/if}
                <span>{p.name}</span>
                <span class="lr-visually-hidden">: usage</span>
              </button>
            </td>
            <td>{kindText(p.kind)}</td>
            <td>{typeText(p.secretType)}{p.keyLocked ? ', asks for its passphrase' : ''}</td>
            <td class="mono-small">{p.username}</td>
            <td>{@render when(p.createdAt, 'Unknown')}</td>
            <td>{@render when(p.rotatedAt, 'Never')}</td>
            {#if admin}
              <td class="actions">
                {#if p.secretType === 'private_key'}
                  <Button variant="ghost" onclick={() => show({ mode: 'public', profile: p })}>Public key</Button>
                {/if}
                <Button variant="ghost" onclick={() => show({ mode: 'reveal', profile: p })}>Reveal</Button>
                <Button variant="ghost" onclick={() => show({ mode: 'edit', profile: p })}>Change</Button>
                {#if p.previous}
                  <Button variant="ghost" onclick={() => show({ mode: 'restore', profile: p })}>Undo change</Button>
                {/if}
                <Button variant="ghost" onclick={() => show({ mode: 'delete', profile: p })}>Delete</Button>
              </td>
            {/if}
          </tr>
          {#if u !== undefined}
            <tr id="usage-{p.id}">
              <td colspan={admin ? 7 : 6}>
                {#if u === 'loading'}
                  <p class="small muted" role="status">Loading usage…</p>
                {:else if typeof u === 'string'}
                  <p class="lr-field__error" role="alert">{u}</p>
                {:else}
                  {@render usageList('Folders', 'folder', u.folders, u.folderTotal)}
                  {@render usageList('Hosts', 'host', u.hosts, u.hostTotal)}
                  {@render usageList('All hosts that log in with it, inherited included', 'host', u.loginHosts, u.loginTotal)}
                {/if}
              </td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
  {/if}
</main>

{#if dialog && current && admin}
  {@const ws = current.id}
  {#if dialog.mode === 'reveal'}
    <RevealDialog workspace={ws} profile={dialog.profile} onClose={() => (dialog = null)} />
  {:else if dialog.mode === 'public'}
    <PublicKeyDialog workspace={ws} profile={dialog.profile} onClose={() => (dialog = null)} />
  {:else if dialog.mode === 'restore' && dialog.profile.previous}
    {@const p = dialog.profile}
    {@const old = dialog.profile.previous}
    <Dialog title="Put back the earlier login of {p.name}?" onClose={closeDialog}>
      <form class="lr-dialog__form" onsubmit={restore}>
        <p class="lr-dialog__body">
          The {p.secretType === 'private_key' ? 'key' : 'password'} used until {new Date(old.replacedAt).toLocaleString()}{#if p.kind !== 'vnc'},
            with the user <span class="mono-small">{old.username}</span>,{/if} is used again by every host with this login. The present one can be put
          back in turn. This is possible until {new Date(old.expiresAt).toLocaleString()}.
        </p>
        {#if dialogError}<p class="lr-field__error" role="alert">{dialogError}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={() => show({ mode: 'forget', profile: p })} disabled={busy}>Forget the old one now…</Button>
          <Button onclick={closeDialog} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>Put it back</Button>
        </div>
      </form>
    </Dialog>
  {:else if dialog.mode === 'forget'}
    <Dialog title="Forget the earlier login of {dialog.profile.name}?" onClose={closeDialog}>
      <form class="lr-dialog__form" onsubmit={forget}>
        <p class="lr-dialog__body">
          Its stored {dialog.profile.secretType === 'private_key' ? 'key' : 'password'} is deleted now and cannot be put back. The present
          login stays as it is.
        </p>
        {#if dialogError}<p class="lr-field__error" role="alert">{dialogError}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={closeDialog} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={busy}>Forget it</Button>
        </div>
      </form>
    </Dialog>
  {:else if dialog.mode === 'delete'}
    {@const p = dialog.profile}
    <Dialog title="Delete credential profile {p.name}?" onClose={closeDialog}>
      <form class="lr-dialog__form" onsubmit={remove}>
        <p class="lr-dialog__body">Its secret is deleted with it. This cannot be undone.</p>
        {#if dialogError}
          <p class="lr-field__error" role="alert">{dialogError}</p>
          {#if inUse}<Button onclick={() => showUsage(p)}>Show where {p.name} is used</Button>{/if}
        {/if}
        <div class="lr-dialog__actions">
          <Button onclick={closeDialog} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={busy}>Delete {p.name}</Button>
        </div>
      </form>
    </Dialog>
  {:else}
    <ProfileDialog
      workspace={ws}
      profile={dialog.mode === 'edit' ? dialog.profile : undefined}
      onDone={done}
      onClose={() => (dialog = null)}
    />
  {/if}
{/if}

<style>
  .credentials {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .credentials p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .expand {
    justify-content: flex-start;
    text-align: left;
    overflow-wrap: anywhere;
  }

  .actions {
    white-space: nowrap;
  }

  .usage-title {
    margin: var(--space-2) 0 var(--space-1);
    color: var(--ink-200);
  }

  .usage-list {
    margin: 0;
    padding-left: var(--space-6);
  }

  .usage-list a {
    color: var(--ink-100);
    text-decoration: underline;
    overflow-wrap: anywhere;
  }
</style>
