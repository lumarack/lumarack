<!--
  A workspace's members (T9.3c), for its admins: the list, each member's
  role, removal, adding a member by username, and the "Run commands on
  many hosts" grant, offered for operators only (admins hold it by role,
  viewers never). Hidden on desktop, where the local user is the only
  member. The server decides and audits every change.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import { listFolders, listWorkspaces, type Role, type Workspace } from '../workspace/api';
  import TotpNotice from '../totp/Notice.svelte';
  import RequireSetting from '../totp/RequireSetting.svelte';
  import GrantList from './GrantList.svelte';
  import ScopeFields from './ScopeFields.svelte';
  import { folderPaths, listMembers, removeGrant, removeMember, setGrant, setMember, type FolderPath, type GrantRole, type GroupRight, type Member, type MemberRole } from './api';

  const api = getApi();
  const shell = getShell();
  const desktop = shell?.desktop?.() ?? false;
  const roleText: Record<Role, string> = { admin: 'Admin', operator: 'Operator', viewer: 'Viewer' };

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');
  let members = $state<Member[] | null>(null);
  let listError = $state('');
  let actionError = $state('');
  /**
   * The username of the member being changed; one change at a time. It stays
   * set until the list was read again: that rebuilds the rows, and a click on
   * a row being replaced would be lost.
   */
  let busy = $state<string | null>(null);
  let removing = $state<Member | null>(null);
  let newName = $state('');
  /** Shown after an add whose account is a single sign-on one, so a squatted name is seen at grant time. */
  let ssoNotice = $state('');
  let newRole = $state<MemberRole>('viewer');
  let newScope = $state<'workspace' | 'folders'>('workspace');
  /** The member whose access dialog is open, and its pending choice. */
  let editing = $state<Member | null>(null);
  let editScope = $state<'workspace' | 'folders'>('workspace');
  let editRole = $state<MemberRole>('viewer');
  let folders = $state<FolderPath[]>([]);
  let gen = 0;
  /** Changes on every read, so controls a refused change left behind show the server's state again. */
  let version = $state(0);

  async function start() {
    if (desktop) return;
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data.filter((w) => w.role === 'admin');
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws);
  }

  async function open(ws: Workspace) {
    const at = ++gen;
    current = ws;
    members = null;
    folders = [];
    [listError, actionError] = ['', ''];
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    await reload(at);
  }

  async function reload(at = gen) {
    if (!current) return;
    const res = await listMembers(api, current.id);
    if (at !== gen) return;
    if (res.ok) {
      members = res.data;
      version++;
      listError = '';
      // Folder names are needed only to show and add grants.
      if (folders.length === 0 && res.data.some((m) => m.scope === 'folders' || m.groups.some((g) => g.folderId !== ''))) {
        const f = await listFolders(api, current.id);
        if (at !== gen) return;
        if (f.ok) folders = folderPaths(f.data);
        else actionError = errorText(f);
      }
    } else listError = errorText(res);
  }

  /** The server's own text; a clear fallback for a refusal that carried none. */
  function grantError(res: { status: number; message: string }) {
    if (!res.message.startsWith('The request failed')) return res.message;
    if (res.status === 409) return 'Folder grants are for folder-scoped members only, and a member can hold at most 200.';
    if (res.status === 400) return 'The grant role or the run-commands setting was refused.';
    return res.message;
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  /** Ends a change: shows why it was refused, if it was, and reads the list again. Reports whether it was made. */
  async function settle(at: number, refused: string | null) {
    if (at === gen) {
      actionError = refused ?? '';
      await reload(at);
    }
    busy = null;
    return at === gen && refused === null;
  }

  /** Sends one change, then reads the list again: the server's answer is the truth. */
  async function change(username: string, role: MemberRole, fleet?: boolean, expect?: Member['role'] | null, scope?: 'workspace' | 'folders') {
    if (!current || busy) return false;
    const at = gen;
    busy = username;
    actionError = '';
    // Read the list again first: another admin may have changed the member since (review L2, L3).
    const fresh = await listMembers(api, current.id);
    if (at !== gen) return false;
    if (!fresh.ok) {
      busy = null;
      actionError = errorText(fresh);
      return false;
    }
    const now = fresh.data.find((m) => m.username === username)?.role || null;
    if (expect !== undefined && now !== (expect || null)) {
      busy = null;
      members = fresh.data;
      version++;
      actionError =
        !expect ? `${username} is already a member; change their role in the list.` : `${username}'s role changed meanwhile. Check it and try again.`;
      return false;
    }
    const res = await setMember(api, current.id, username, role, fleet, scope);
    return settle(at, res.ok ? null : errorText(res));
  }

  /** One grant change for a scoped member, then the list again. */
  async function grant(m: Member, call: (ws: string) => ReturnType<typeof setGrant>) {
    if (!current || busy) return false;
    const at = gen;
    busy = m.username;
    actionError = '';
    const res = await call(current.id);
    return settle(at, res.ok ? null : grantError(res));
  }

  function openAccess(m: Member) {
    editing = m;
    editScope = m.scope === 'folders' ? 'folders' : 'workspace';
    editRole = m.role || 'viewer';
  }

  async function saveAccess() {
    const m = editing;
    if (!m) return;
    if (await change(m.username, editRole, undefined, m.role, editScope)) editing = null;
  }

  /** Where and what a group gives, in words. */
  function groupText(g: GroupRight) {
    const where = g.folderId ? ` in ${folders.find((f) => f.id === g.folderId)?.path ?? 'a folder you cannot see'}` : '';
    return `${roleText[g.role]}${where}${g.fleet ? ', may run commands on many hosts' : ''}, through the group`;
  }

  function roleChanged(m: Member, event: Event) {
    const role = (event.currentTarget as HTMLSelectElement).value as Role;
    if (role !== m.role) void change(m.username, role, undefined, m.role);
  }

  function fleetChanged(m: Member, event: Event) {
    void change(m.username, 'operator', (event.currentTarget as HTMLInputElement).checked, 'operator');
  }

  async function add(event: SubmitEvent) {
    event.preventDefault();
    const name = newName.trim();
    if (!name) return;
    ssoNotice = '';
    if (await change(name, newRole, undefined, null, newScope === 'folders' ? 'folders' : undefined)) {
      newName = '';
      const added = members?.find((m) => m.username === name);
      if (added?.provider) {
        ssoNotice = `${name} is ${added.provider === 'directory' ? 'an account of the directory' : `a single sign-on account (provider ${added.provider})`}, not a local one. Check that it is the person you meant; remove it if not.`;
      }
    }
  }

  async function remove() {
    if (!current || !removing || busy) return;
    const m = removing;
    const at = gen;
    busy = m.username;
    actionError = '';
    const res = await removeMember(api, current.id, m.username);
    removing = null;
    await settle(at, res.ok ? null : errorText(res));
  }

  void start();
</script>

<main class="members lr-page">
  <PageHeader
    title={pages.members.label}
    icon={pages.members.icon}
    description="Who can use this workspace, and with which role."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="members-workspace">Workspace</label>
        <select id="members-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name}</option>{/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={current?.id} />
  {#if current}<RequireSetting route="workspace" workspace={current.id} />{/if}

  {#if desktop}
    <EmptyState icon={pages.members.icon} text="The desktop app has one local user, who is admin of every workspace." />
  {:else if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.members.icon} text="Managing members needs the admin role in a workspace.">
      Ask a workspace admin to change members.
    </EmptyState>
  {:else}
    {#if actionError}<p class="lr-field__error" role="alert">{actionError}</p>{/if}
    {#if listError}
      <p class="lr-field__error" role="alert">{listError}</p>
    {:else if !members}
      <p class="small muted" role="status">Loading members…</p>
    {:else}
      <table class="lr-hosttable">
        <thead>
          <tr>
            <th scope="col">User</th>
            <th scope="col">Role</th>
            <th scope="col">Run commands on many hosts</th>
            <th scope="col"><span class="lr-visually-hidden">Actions</span></th>
          </tr>
        </thead>
        {#key version}
        <tbody>
          {#each members as m (m.username)}
            <tr>
              <td>
                <span class="mono-small">{m.username}</span>
                {#if m.provider}{' '}<span class="small sso">({m.provider === 'directory' ? 'directory account' : 'single sign-on: '}{#if m.provider !== 'directory'}<span class="mono-small">{m.provider}</span>{/if})</span>{/if}
              </td>
              <td>
                {#if m.scope === 'folders'}
                  Folders only: {m.role === 'none' ? 'no base access' : 'viewer of all folders'}
                {:else}
                <select class="lr-input" aria-label="Role of {m.username}" value={m.role} disabled={busy !== null} onchange={(e) => roleChanged(m, e)}>
                  {#if m.role === ''}<option value="">Not given here</option>{/if}
                  {#each Object.entries(roleText) as [r, text] (r)}<option value={r}>{text}</option>{/each}
                </select>
                {/if}
                {#each m.groups as g, i (i)}
                  <div class="small muted">{groupText(g)} <span class="mono-small">{g.group}</span></div>
                {/each}
              </td>
              <td>
                {#if m.scope === 'folders'}
                  <span class="small muted">Per folder grant</span>
                {:else if m.role === 'operator'}
                  <label class="check">
                    <input type="checkbox" checked={m.fleet} disabled={busy !== null} onchange={(e) => fleetChanged(m, e)} />
                    <span class="lr-visually-hidden">Let {m.username} run commands on many hosts</span>
                    <span aria-hidden="true">{m.fleet ? 'Granted' : 'Not granted'}</span>
                  </label>
                {:else if m.role === ''}
                  <span class="small muted">See the group</span>
                {:else}
                  <span class="small muted">{m.role === 'admin' ? 'By role' : 'Never for viewers'}</span>
                {/if}
              </td>
              <td>
                {#if m.role !== ''}
                <Button variant="ghost" disabled={busy !== null} onclick={() => openAccess(m)}>Access of {m.username}</Button>
                <Button variant="ghost" disabled={busy !== null} onclick={() => (removing = m)}>Remove {m.username}</Button>
                {/if}
              </td>
            </tr>
            {#if m.scope === 'folders'}
              <tr>
                <td colspan="4">
                  <GrantList
                    username={m.username}
                    grants={m.grants}
                    {folders}
                    disabled={busy !== null}
                    onset={(id, role: GrantRole, fleet) => grant(m, (ws) => setGrant(api, ws, m.username, id, role, fleet))}
                    onremove={(id) => grant(m, (ws) => removeGrant(api, ws, m.username, id))}
                  />
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
        {/key}
      </table>
      <p class="small muted">
        Run Command opens SSH sessions to many hosts at once as the member. Operators get it only from this checkbox; changing an
        operator's role clears it.
      </p>
      {#if ssoNotice}<p class="small sso" role="status">{ssoNotice}</p>{/if}
      <form class="add" onsubmit={add}>
        <Input label="Username to add" bind:value={newName} autocomplete="off" spellcheck={false} />
        <ScopeFields id="members-new" bind:scope={newScope} bind:role={newRole} />
        <Button type="submit" disabled={busy !== null || !newName.trim()}>Add member</Button>
      </form>
    {/if}
  {/if}
</main>

{#if editing}
  {@const m = editing}
  {@const wasScoped = m.scope === 'folders'}
  <Dialog title="Access of {m.username}" onClose={() => busy === null && (editing = null)}>
    <ScopeFields id="members-edit" bind:scope={editScope} bind:role={editRole} disabled={busy !== null} />
    {#if wasScoped && editScope === 'workspace'}
      <p class="lr-dialog__body" role="alert">
        Making {m.username} workspace-wide removes their {m.grants.length} folder grant{m.grants.length === 1 ? '' : 's'}. This cannot be undone.
      </p>
    {:else if !wasScoped && editScope === 'folders'}
      <p class="lr-dialog__body" role="alert">
        {m.username}'s current role ({roleText[m.role as Role]}) is replaced. They reach folders only through grants.
      </p>
    {/if}
    <div class="lr-dialog__actions">
      <Button disabled={busy !== null} onclick={() => (editing = null)}>Cancel</Button>
      <Button
        variant={wasScoped && editScope === 'workspace' ? 'danger' : 'primary'}
        disabled={busy !== null || (editScope === (wasScoped ? 'folders' : 'workspace') && editRole === m.role)}
        onclick={saveAccess}>{wasScoped && editScope === 'workspace' ? 'Remove grants and save' : 'Save'}</Button
      >
    </div>
  </Dialog>
{/if}

{#if removing}
  {@const m = removing}
  <Dialog title="Remove {m.username}?" onClose={() => busy === null && (removing = null)}>
    <p class="lr-dialog__body">
      {m.username} loses access to this workspace{m.fleet ? ' and the grant to run commands on many hosts' : ''}. Their runs and
      recordings stay.
      {#if m.groups.length > 0}What they have through a group stays: an instance admin changes that under Administration.{/if}
    </p>
    <div class="lr-dialog__actions">
      <Button disabled={busy !== null} onclick={() => (removing = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy !== null} onclick={remove}>Remove</Button>
    </div>
  </Dialog>
{/if}

<style>
  .members {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .members p {
    margin: 0;
  }

  .muted,
  .sso {
    color: var(--ink-200);
  }

  /* The scope choice is tall, so this form reads from top to bottom. */
  .add {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    max-width: 32rem;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }
</style>
