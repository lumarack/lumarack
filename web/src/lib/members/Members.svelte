<!--
  A workspace's members (T9.3c), for its admins: the list, each member's
  role, removal, adding a member by username, and the "Run commands on
  many hosts" grant, offered for operators only (admins hold it by role,
  viewers never). Hidden on desktop, where the local user is the only
  member. The server decides and audits every change.
-->
<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import { listWorkspaces, type Role, type Workspace } from '../workspace/api';
  import { listMembers, removeMember, setMember, type Member } from './api';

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
  /** The username of the member being changed; one change at a time. */
  let busy = $state<string | null>(null);
  let removing = $state<Member | null>(null);
  let newName = $state('');
  let newRole = $state<Role>('viewer');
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
    } else listError = errorText(res);
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  /** Sends one change, then reads the list again: the server's answer is the truth. */
  async function change(username: string, role: Role, fleet?: boolean, expect?: Role | null) {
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
    const now = fresh.data.find((m) => m.username === username)?.role ?? null;
    if (expect !== undefined && now !== expect) {
      busy = null;
      members = fresh.data;
      version++;
      actionError =
        expect === null ? `${username} is already a member; change their role in the list.` : `${username}'s role changed meanwhile. Check it and try again.`;
      return false;
    }
    const res = await setMember(api, current.id, username, role, fleet);
    busy = null;
    if (at !== gen) return false;
    if (!res.ok) actionError = errorText(res);
    await reload(at);
    return res.ok;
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
    if (await change(name, newRole, undefined, null)) newName = '';
  }

  async function remove() {
    if (!current || !removing || busy) return;
    const m = removing;
    const at = gen;
    busy = m.username;
    actionError = '';
    const res = await removeMember(api, current.id, m.username);
    busy = null;
    removing = null;
    if (at !== gen) return;
    if (!res.ok) actionError = errorText(res);
    await reload(at);
  }

  void start();
</script>

<main class="members">
  <header class="head">
    <h1 class="heading-1">Members</h1>
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="members-workspace">Workspace</label>
        <select id="members-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name}</option>{/each}
        </select>
      </div>
    {/if}
  </header>

  {#if desktop}
    <p class="small muted">The desktop app has one local user, who is admin of every workspace.</p>
  {:else if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <p class="small muted">Managing members needs the admin role in a workspace.</p>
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
              <td class="mono-small">{m.username}</td>
              <td>
                <select class="lr-input" aria-label="Role of {m.username}" value={m.role} disabled={busy !== null} onchange={(e) => roleChanged(m, e)}>
                  {#each Object.entries(roleText) as [r, text] (r)}<option value={r}>{text}</option>{/each}
                </select>
              </td>
              <td>
                {#if m.role === 'operator'}
                  <label class="check">
                    <input type="checkbox" checked={m.fleet} disabled={busy !== null} onchange={(e) => fleetChanged(m, e)} />
                    <span class="lr-visually-hidden">Let {m.username} run commands on many hosts</span>
                    <span aria-hidden="true">{m.fleet ? 'Granted' : 'Not granted'}</span>
                  </label>
                {:else}
                  <span class="small muted">{m.role === 'admin' ? 'By role' : 'Never for viewers'}</span>
                {/if}
              </td>
              <td><Button variant="ghost" disabled={busy !== null} onclick={() => (removing = m)}>Remove {m.username}</Button></td>
            </tr>
          {/each}
        </tbody>
        {/key}
      </table>
      <p class="small muted">
        Run Command opens SSH sessions to many hosts at once as the member. Operators get it only from this checkbox; changing an
        operator's role clears it.
      </p>
      <form class="inline" onsubmit={add}>
        <Input label="Username to add" bind:value={newName} autocomplete="off" spellcheck={false} />
        <div class="lr-field">
          <label class="lr-field__label" for="members-new-role">Role</label>
          <select id="members-new-role" class="lr-input" bind:value={newRole}>
            {#each Object.entries(roleText) as [r, text] (r)}<option value={r}>{text}</option>{/each}
          </select>
        </div>
        <Button type="submit" disabled={busy !== null || !newName.trim()}>Add member</Button>
      </form>
    {/if}
  {/if}
</main>

{#if removing}
  {@const m = removing}
  <Dialog title="Remove {m.username}?" onClose={() => busy === null && (removing = null)}>
    <p class="lr-dialog__body">
      {m.username} loses access to this workspace{m.fleet ? ' and the grant to run commands on many hosts' : ''}. Their runs and
      recordings stay.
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

  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-4);
    align-self: stretch;
  }

  .head h1 {
    margin: 0;
    flex: 1;
  }

  .muted {
    color: var(--ink-200);
  }

  .inline {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-3);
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
