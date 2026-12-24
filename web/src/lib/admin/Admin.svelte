<!--
  The admin page. Its sections are for instance admins only: anyone else
  who reaches the URL sees no section and the server refuses its routes.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import { getShell } from '../shell';
  import Backups from './Backups.svelte';
  import Directory from './Directory.svelte';
  import GroupRoles from './GroupRoles.svelte';
  import Keychain from './Keychain.svelte';
  import Updates from './Updates.svelte';
  import Users from './Users.svelte';
  import Vault from './Vault.svelte';
  import Workspaces from './Workspaces.svelte';

  const shell = getShell();
  const admin = shell?.instanceAdmin() ?? false;
  const desktop = shell?.desktop?.() ?? false;
  let users = $state<Users>();
  let roles = $state<GroupRoles>();
</script>

<main class="admin lr-page">
  <PageHeader
    title={pages.admin.label}
    icon={pages.admin.icon}
    description={desktop ? 'Vault, keychain, updates, workspaces and backups of this computer.' : 'Users, workspaces, sign-in, vault and backups of this server.'}
  />
  {#if admin}
    {#if desktop}<Keychain />{/if}
    {#if desktop}<Updates />{/if}
    {#if !desktop}<Users bind:this={users} />{/if}
    <Workspaces />
    {#if !desktop}
      <Directory
        onChange={() => {
          void users?.load();
          void roles?.load();
        }}
      />
      <GroupRoles bind:this={roles} />
    {/if}
    <Vault />
    <Backups />
  {:else}
    <EmptyState icon={pages.admin.icon} text="Only instance admins can use this page.">
      Ask an instance admin to make the change.
    </EmptyState>
  {/if}
</main>

<style>
  .admin {
    flex: 1;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    --page-max: 64rem;
  }
</style>
