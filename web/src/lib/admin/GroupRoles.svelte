<!--
  Roles for groups of the directory or of a single sign-on provider (R0.13).
  A group's members have its role while they are in the group; what was given
  to a user by hand is separate and stays (T171, T172).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { folderPaths, type FolderPath } from '../members/api';
  import { listFolders } from '../workspace/api';
  import { createMapping, deleteMapping, findGroups, listMappings, type FoundGroup, type GroupMapping, type Mappings } from './directory';
  import { listAllWorkspaces, type AdminWorkspace } from './workspaces-api';

  const api = getApi();
  const uid = $props.id();
  const roleText = { viewer: 'Viewer', operator: 'Operator', admin: 'Workspace admin', instance_admin: 'Instance admin' } as const;

  let data = $state.raw<Mappings | null>(null);
  let workspaces = $state.raw<AdminWorkspace[]>([]);
  let folders = $state.raw<FolderPath[]>([]);
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);

  let provider = $state('');
  let search = $state('');
  let found = $state.raw<FoundGroup[] | null>(null);
  let groupKey = $state('');
  let claim = $state('');
  let role = $state<GroupMapping['role']>('viewer');
  let workspace = $state('');
  let folder = $state('');
  /** The chosen workspace's folders are read before a role can be given, so that a whole workspace is never given for want of them. */
  let reading = $state<'' | 'busy' | 'refused'>('');
  let fleet = $state(false);
  let confirming = $state(false);
  let removing = $state<GroupMapping | null>(null);

  const directory = $derived(provider === 'directory');
  const name = (id: string) => data?.providers.find((p) => p.id === id)?.name ?? id;
  const chosen = $derived(
    directory ? (found?.find((g) => g.key === groupKey) ?? null) : claim.trim() ? { key: claim.trim(), name: claim.trim(), dn: '' } : null,
  );
  const ready = $derived(!!chosen && (role === 'instance_admin' || (workspace !== '' && reading !== 'busy')));

  /** Reads the list; the page calls it too when the directory changed. */
  export async function load() {
    const [res, ws] = await Promise.all([listMappings(api), listAllWorkspaces(api)]);
    if (ws.ok) workspaces = ws.data;
    if (!res.ok) return void (error = `The group roles could not be read. ${errorText(res)}`);
    data = res.data;
    if (!data.providers.some((p) => p.id === provider)) provider = data.providers[0]?.id ?? '';
  }

  async function find(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = notice = '';
    const res = await findGroups(api, search.trim());
    busy = false;
    if (!res.ok) return void (error = errorText(res));
    found = res.data;
    groupKey = found[0]?.key ?? '';
  }

  async function pickWorkspace() {
    folder = '';
    folders = [];
    reading = '';
    const at = workspace;
    if (!at) return;
    reading = 'busy';
    // Refused when the admin is not a member there: then only the whole
    // workspace can be chosen.
    const res = await listFolders(api, at);
    if (at !== workspace) return;
    reading = res.ok ? '' : 'refused';
    if (res.ok) folders = folderPaths(res.data);
  }

  async function add() {
    if (!chosen || busy) return;
    const admin = role === 'instance_admin';
    if (admin && !confirming) return void (confirming = true);
    confirming = false;
    const place = admin
      ? 'on this server'
      : `in ${workspaces.find((w) => w.id === workspace)?.name ?? workspace}${folder && role !== 'admin' ? ` / ${folders.find((f) => f.id === folder)?.path ?? folder}` : ''}`;
    const given = `${chosen.name} is now ${roleText[role]} ${place}.`;
    busy = true;
    error = notice = '';
    const res = await createMapping(
      api,
      {
        provider,
        groupKey: chosen.key,
        groupName: chosen.name,
        workspaceId: admin ? '' : workspace,
        folderId: admin || role === 'admin' ? '' : folder,
        role,
        fleet: role === 'operator' && fleet,
      },
      admin,
    );
    busy = false;
    if (!res.ok) return void (error = errorText(res));
    notice = directory
      ? `${given} Signed-in members get it within a minute, the others when they sign in.`
      : `${given} Members get it the next time they sign in.`;
    await load();
  }

  async function remove() {
    const m = removing;
    removing = null;
    if (!m) return;
    busy = true;
    error = notice = '';
    const res = await deleteMapping(api, m.id);
    busy = false;
    if (res.ok) notice = `The role of ${m.groupName} is removed.`;
    else error = errorText(res);
    await load();
  }

  const where = (m: GroupMapping) => (m.role === 'instance_admin' ? 'This server' : m.folderId ? `${m.workspace} / ${m.folder}` : m.workspace);

  void load();
</script>

<section aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="heading-2">Roles for groups</h2>
  <p class="body">
    Members of a group get its role while they are in the group, groups inside groups included. Roles you give a user by hand stay as they are.
  </p>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  {#if data && data.mappings.length > 0}
    <table class="lr-hosttable">
      <caption class="lr-visually-hidden">Roles for groups</caption>
      <thead>
        <tr><th scope="col">Group</th><th scope="col">Role</th><th scope="col">Where</th><th scope="col">Users now</th><th scope="col"><span class="lr-visually-hidden">Actions</span></th></tr>
      </thead>
      <tbody>
        {#each data.mappings as m (m.id)}
          <tr>
            <td><span title={m.groupKey}>{m.groupName}</span> <span class="small">({name(m.provider)})</span></td>
            <td class="word">{roleText[m.role]}{m.fleet ? ', may run commands on many hosts' : ''}</td>
            <td>{where(m)}</td>
            <td>{m.inactive ? 'Not in use: this group is from an earlier setup of the provider' : m.holders}</td>
            <td><Button variant="ghost" disabled={busy} aria-label="Remove the role of {m.groupName} ({where(m)})" onclick={() => (removing = m)}>Remove</Button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}

  {#if data && data.providers.length === 0}
    <p class="small">Set up a directory above, or a single sign-on provider that sends groups, to give a group a role.</p>
  {:else if data}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-provider">Groups from</label>
      <select id="{uid}-provider" class="lr-input" bind:value={provider} disabled={busy}>
        {#each data.providers as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
      </select>
    </div>
    {#if directory}
      <form class="lr-formrow" onsubmit={find} aria-label="Find a group">
        <Input label="Part of the group’s name" bind:value={search} minlength={2} maxlength={100} required autocomplete="off" spellcheck={false} />
        <Button type="submit" disabled={busy}>Find groups</Button>
      </form>
      {#if found?.length === 0}<p class="small" role="status">No group’s name contains this.</p>{/if}
    {/if}
    {#if !directory || (found && found.length > 0)}
      <form
        class="lr-formrow"
        aria-label="Give a group a role"
        onsubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        {#if directory}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-group">Group</label>
            <select id="{uid}-group" class="lr-input" bind:value={groupKey} disabled={busy}>
              {#each found ?? [] as g (g.key)}<option value={g.key}>{g.name} ({g.dn})</option>{/each}
            </select>
          </div>
        {:else}
          <Input label="Group, exactly as the provider sends it" bind:value={claim} mono maxlength={255} required autocomplete="off" spellcheck={false} placeholder="/ops" />
        {/if}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-role">Role</label>
          <select id="{uid}-role" class="lr-input" bind:value={role} disabled={busy}>
            {#each Object.entries(roleText) as [r, text] (r)}<option value={r}>{text}</option>{/each}
          </select>
        </div>
        {#if role !== 'instance_admin'}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-workspace">Workspace</label>
            <select id="{uid}-workspace" class="lr-input" bind:value={workspace} onchange={pickWorkspace} disabled={busy} required>
              <option value="">Choose a workspace</option>
              {#each workspaces as w (w.id)}<option value={w.id}>{w.name}</option>{/each}
            </select>
          </div>
        {/if}
        {#if workspace && (role === 'viewer' || role === 'operator')}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-folder">Folder</label>
            <select id="{uid}-folder" class="lr-input" bind:value={folder} disabled={busy || reading === 'busy'}>
              <option value="">{reading === 'busy' ? 'Reading the folders…' : 'The whole workspace'}</option>
              {#each folders as f (f.id)}<option value={f.id}>{f.path}</option>{/each}
            </select>
          </div>
        {/if}
        {#if role === 'operator'}
          <label class="check"><input type="checkbox" bind:checked={fleet} disabled={busy} /> Run commands on many hosts</label>
        {/if}
        <Button type="submit" variant="primary" disabled={busy || !ready}>Give role</Button>
        {#if role === 'admin'}
          <p class="small wide">A workspace admin manages its hosts, members and stored logins, and can reveal the stored passwords.</p>
        {:else if role !== 'instance_admin' && workspace && reading === 'refused'}
          <p class="small wide">Its folders could not be read, so the role is for the whole workspace.</p>
        {/if}
      </form>
    {/if}
  {/if}
</section>

{#if confirming && chosen}
  <Dialog title="Make {chosen.name} instance admins?" onClose={() => (confirming = false)}>
    <p class="lr-dialog__body">
      Everyone in this group, now and later, manages all users, workspaces and backups of this server. Whoever can add members to the group
      in {name(provider)} can then make themself an instance admin here.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (confirming = false)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={add}>Make instance admins</Button>
    </div>
  </Dialog>
{/if}

{#if removing}
  <Dialog title="Remove the role of {removing.groupName}?" onClose={() => (removing = null)}>
    <p class="lr-dialog__body">
      {removing.holders === 1 ? '1 user loses' : `${removing.holders} users lose`} what this gives them at once, unless they also have it by hand or
      through another group.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (removing = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={remove}>Remove role</Button>
    </div>
  </Dialog>
{/if}

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .wide {
    flex-basis: 100%;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  td {
    padding: var(--space-2) var(--space-3);
  }

  td,
  p {
    overflow-wrap: anywhere;
  }

  td:last-child,
  td.word {
    overflow-wrap: normal;
  }

  select {
    max-width: 100%;
  }
</style>
