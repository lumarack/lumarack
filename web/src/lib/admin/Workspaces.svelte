<!--
  The Workspaces section of the admin page, for instance admins: every
  workspace, also those they are not a member of, with create, rename and
  delete (R0.14, R0.15). On a server also their own membership and the
  two-factor requirement (T1.8b), and a workspace they create they join as
  its admin, so hosts can be added to it. The desktop app has no membership
  routes: the server makes its one user the admin of a new workspace.
-->
<script lang="ts">
  import { tick } from 'svelte';
  import { replaceState } from '$app/navigation';
  import EmptyState from '../components/EmptyState.svelte';
  import Folder from '@lucide/svelte/icons/folder';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import RequireSetting from '../totp/RequireSetting.svelte';
  import { listWorkspaces } from '../workspace/api';
  import WorkspaceDialogs from './WorkspaceDialogs.svelte';
  import { createWorkspace, joinAsAdmin, listAllWorkspaces, type AdminWorkspace } from './workspaces-api';

  const api = getApi();
  const shell = getShell();
  const desktop = shell?.desktop?.() ?? false;
  let workspaces = $state<AdminWorkspace[] | null>(null);
  /** The IDs of the workspaces the user is a member of; null while unknown. */
  let mine = $state<Set<string> | null>(null);
  let name = $state('');
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);
  let changing = $state<{ action: 'rename' | 'delete'; workspace: AdminWorkspace } | null>(null);
  let heading = $state<HTMLHeadingElement>();

  async function load() {
    const [all, own] = await Promise.all([listAllWorkspaces(api), desktop ? null : listWorkspaces(api)]);
    if (all.ok) workspaces = all.data;
    else error = `The workspaces could not be read. ${errorText(all)}`;
    if (!own) return;
    if (own.ok) mine = new Set(own.data.map((w) => w.id));
    else {
      mine = null;
      error = `Your memberships could not be read. ${errorText(own)}`;
    }
  }

  /** Joins the workspace; returns why it failed, or ''. */
  async function join(w: AdminWorkspace): Promise<string> {
    const me = shell?.username?.();
    if (!me) return 'Reload the page and try again.';
    const res = await joinAsAdmin(api, w.id, me);
    if (!res.ok) return errorText(res);
    shell?.membershipChanged?.();
    return '';
  }

  async function create(event: SubmitEvent) {
    event.preventDefault();
    const wanted = name.trim();
    if (busy || !wanted) return;
    busy = true;
    error = notice = '';
    const res = await createWorkspace(api, wanted);
    if (!res.ok) error = errorText(res);
    else if (desktop) {
      name = '';
      notice = `${res.data.name} was created.`;
      shell?.membershipChanged?.();
      await load();
    } else {
      name = '';
      const failed = await join(res.data);
      if (failed) error = `${res.data.name} was created, but you could not join it. ${failed} Use "Join as admin" to try again.`;
      else notice = `${res.data.name} was created, and you are its admin.`;
      await load();
    }
    busy = false;
  }

  async function joinExisting(w: AdminWorkspace) {
    if (busy) return;
    busy = true;
    error = notice = '';
    const failed = await join(w);
    if (failed) error = `You could not join ${w.name}. ${failed}`;
    else notice = `You are now an admin of ${w.name}.`;
    await load();
    busy = false;
  }

  async function renamed(from: AdminWorkspace, to: AdminWorkspace) {
    changing = null;
    error = '';
    notice = `${from.name} was renamed to ${to.name}.`;
    shell?.membershipChanged?.();
    await load();
  }

  async function deleted(w: AdminWorkspace) {
    changing = null;
    error = '';
    notice = `${w.name} was deleted.`;
    // A deleted workspace must not stay the open one.
    const url = new URL(location.href);
    if (url.searchParams.get('w') === w.id) {
      url.searchParams.delete('w');
      replaceState(url, {});
    }
    shell?.membershipChanged?.();
    await load();
    // The button that opened the dialog is gone with its row.
    await tick();
    heading?.focus();
  }

  void load();
</script>

<section class="workspaces" aria-labelledby="workspaces-title">
  <h2 id="workspaces-title" class="heading-2" tabindex="-1" bind:this={heading}>Workspaces</h2>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  <form class="lr-formrow" onsubmit={create} aria-label="Create workspace">
    <Input label="New workspace name" name="workspace-name" autocomplete="off" maxlength={128} required bind:value={name} />
    <Button type="submit" variant="primary" disabled={busy}>Create workspace</Button>
  </form>

  {#if workspaces}
    <ul aria-label="All workspaces">
      {#each workspaces as w (w.id)}
        <li>
          <div class="row">
            <h3 class="body-strong">{w.name}</h3>
            {#if mine}
              {#if mine.has(w.id)}
                <span class="small">You are a member</span>
              {:else}
                <span class="small">You are not a member</span>
                <Button disabled={busy} aria-label="Join {w.name} as admin" onclick={() => joinExisting(w)}>Join as admin</Button>
              {/if}
            {/if}
            <Button disabled={busy} aria-label="Rename {w.name}" onclick={() => (changing = { action: 'rename', workspace: w })}>Rename</Button>
            <Button disabled={busy} aria-label="Delete {w.name}" onclick={() => (changing = { action: 'delete', workspace: w })}>Delete</Button>
          </div>
          {#if !desktop}<RequireSetting route="admin" workspace={w.id} name={w.name} />{/if}
        </li>
      {:else}
        <li>
          <EmptyState icon={Folder} text="There are no workspaces yet.">
            Enter a name above and choose Create workspace.
          </EmptyState>
        </li>
      {/each}
    </ul>
  {/if}
</section>

{#if changing}
  {@const { action, workspace } = changing}
  <WorkspaceDialogs
    {action}
    {workspace}
    {desktop}
    last={workspaces?.length === 1}
    onClose={() => (changing = null)}
    onRenamed={(to) => void renamed(workspace, to)}
    onDeleted={() => void deleted(workspace)}
  />
{/if}

<style>
  .workspaces,
  ul,
  li {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  li {
    gap: var(--space-1);
  }

  h2,
  h3,
  p,
  ul {
    margin: 0;
  }

  ul {
    padding: 0;
    list-style: none;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }
</style>
