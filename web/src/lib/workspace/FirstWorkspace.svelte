<!--
  The first thing a new admin sees (R0.18): one field that makes a workspace
  and joins it as its admin. Where workspaces exist already that this admin
  is in none of, Administration lists them.
-->
<script lang="ts">
  import { createWorkspace, joinAsAdmin, listAllWorkspaces } from '../admin/workspaces-api';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import Input from '../components/Input.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import { pages } from '../pages';
  import { getShell } from '../shell';

  let { onCreated }: { onCreated: () => void } = $props();

  const api = getApi();
  const shell = getShell();
  const desktop = shell?.desktop?.() ?? false;
  let none = $state(false);
  let name = $state('');
  let error = $state('');
  let busy = $state(false);

  if (shell?.instanceAdmin()) {
    void listAllWorkspaces(api).then((res) => (none = res.ok && res.data.length === 0));
  }

  async function create(event: SubmitEvent) {
    event.preventDefault();
    const wanted = name.trim();
    if (busy || !wanted) return;
    busy = true;
    error = '';
    const made = await createWorkspace(api, wanted);
    if (!made.ok) error = errorText(made);
    else {
      // The desktop makes its one user the admin by itself.
      const me = shell?.username?.();
      const joined = desktop ? null : me ? await joinAsAdmin(api, made.data.id, me) : false;
      if (joined === null || (joined && joined.ok)) {
        shell?.membershipChanged?.();
        onCreated();
      } else error = `${made.data.name} was created, but you could not join it. Join it under Administration.`;
    }
    busy = false;
  }
</script>

{#if none}
  <EmptyState icon={pages.hosts.icon} text="Create your first workspace" heading>
    A workspace holds hosts, their logins and the people who may use them. One is enough for most teams; more of them keep clients or sites apart.
    {#snippet action()}
      <form class="lr-formrow" onsubmit={create} aria-label="Create workspace">
        <Input label="Name" name="workspace-name" placeholder="Such as Data center Berlin" autocomplete="off" maxlength={128} required bind:value={name} />
        <Button type="submit" variant="primary" disabled={busy || !name.trim()}>Create workspace</Button>
      </form>
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {/snippet}
  </EmptyState>
{:else}
  <EmptyState icon={pages.hosts.icon} text="No workspace yet" heading><NoWorkspace ask /></EmptyState>
{/if}
