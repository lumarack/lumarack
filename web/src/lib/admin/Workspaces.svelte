<!--
  The Workspaces section of the admin page, for instance admins of a server:
  every workspace, also those they are not a member of, with their own
  membership and the two-factor requirement (T1.8b). A workspace they create
  they also join as its admin, so hosts can be added to it.
-->
<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  import Folder from '@lucide/svelte/icons/folder';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import RequireSetting from '../totp/RequireSetting.svelte';
  import { listWorkspaces } from '../workspace/api';
  import { createWorkspace, joinAsAdmin, listAllWorkspaces, type AdminWorkspace } from './workspaces-api';

  const api = getApi();
  const shell = getShell();
  let workspaces = $state<AdminWorkspace[] | null>(null);
  /** The IDs of the workspaces the user is a member of; null while unknown. */
  let mine = $state<Set<string> | null>(null);
  let name = $state('');
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);

  async function load() {
    const [all, own] = await Promise.all([listAllWorkspaces(api), listWorkspaces(api)]);
    if (all.ok) workspaces = all.data;
    else error = `The workspaces could not be read. ${errorText(all)}`;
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
    else {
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

  void load();
</script>

<section class="workspaces" aria-labelledby="workspaces-title">
  <h2 id="workspaces-title" class="heading-2">Workspaces</h2>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  <form class="create" onsubmit={create} aria-label="Create workspace">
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
          </div>
          <RequireSetting route="admin" workspace={w.id} name={w.name} />
        </li>
      {:else}
        <li>
          <EmptyState icon={Folder} text="There are no workspaces yet.">Enter a name above and choose Create workspace.</EmptyState>
        </li>
      {/each}
    </ul>
  {/if}
</section>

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

  .create,
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .create {
    align-items: flex-end;
  }

  .row {
    align-items: center;
  }
</style>
