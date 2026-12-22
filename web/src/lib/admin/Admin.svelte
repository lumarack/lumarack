<!--
  The admin page. Its sections are for instance admins only: anyone else
  who reaches the URL sees no section and the server refuses its routes.
-->
<script lang="ts">
  import { getShell } from '../shell';
  import Backups from './Backups.svelte';
  import Keychain from './Keychain.svelte';
  import Updates from './Updates.svelte';
  import Users from './Users.svelte';
  import WorkspaceSecurity from './WorkspaceSecurity.svelte';

  const shell = getShell();
  const admin = shell?.instanceAdmin() ?? false;
  const desktop = shell?.desktop?.() ?? false;
</script>

<main class="admin">
  <h1 class="heading-2">Administration</h1>
  {#if admin}
    {#if desktop}<Keychain />{/if}
    {#if desktop}<Updates />{/if}
    {#if !desktop}<Users />{/if}
    {#if !desktop}<WorkspaceSecurity />{/if}
    <Backups />
  {:else}
    <p class="body">Only instance admins can use this page.</p>
  {/if}
</main>

<style>
  .admin {
    flex: 1;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6) var(--space-4);
    max-width: 64rem;
  }

  h1,
  p {
    margin: 0;
  }
</style>
