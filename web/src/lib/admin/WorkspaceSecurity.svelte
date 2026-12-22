<!--
  The two-factor requirement of every workspace, for instance admins (T1.8b),
  also those they are not a member of.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import RequireSetting from '../totp/RequireSetting.svelte';

  const api = getApi();
  let workspaces = $state<{ id: string; name: string }[] | null>(null);
  let error = $state('');

  const isList = (data: unknown): data is { workspaces: { id: string; name: string }[] } =>
    !!data &&
    typeof data === 'object' &&
    'workspaces' in data &&
    Array.isArray(data.workspaces) &&
    data.workspaces.every((w) => !!w && typeof w.id === 'string' && w.id !== '' && typeof w.name === 'string');

  async function load() {
    const res = await api.send('GET', '/api/admin/workspaces', undefined, isList);
    if (res.ok) workspaces = res.data.workspaces;
    else error = `The workspaces could not be read. ${errorText(res)}`;
  }

  void load();
</script>

<section aria-labelledby="workspace-security-title">
  <h2 id="workspace-security-title" class="heading-2">Workspace sign-in requirements</h2>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if workspaces}
    {#each workspaces as w (w.id)}
      <RequireSetting route="admin" workspace={w.id} name={w.name} />
    {:else}
      <p class="body">There are no workspaces yet.</p>
    {/each}
  {/if}
</section>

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
</style>
