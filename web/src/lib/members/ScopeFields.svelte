<!--
  The scope choice for a member (T10.1c): workspace-wide, or folders only.
  A radio group in a fieldset, then the role that fits the scope. Changing
  the scope resets the role to that scope's safest default.
-->
<script lang="ts">
  import type { MemberRole } from './api';

  type Scope = 'workspace' | 'folders';
  let { id, scope = $bindable(), role = $bindable(), disabled = false }: { id: string; scope: Scope; role: MemberRole; disabled?: boolean } = $props();

  const workspaceRoles: [MemberRole, string][] = [['admin', 'Admin'], ['operator', 'Operator'], ['viewer', 'Viewer']];
  const folderRoles: [MemberRole, string][] = [['none', 'No base access'], ['viewer', 'Viewer of all folders']];

  function choose(next: Scope) {
    if (next === scope) return;
    scope = next;
    role = next === 'folders' ? 'none' : 'viewer';
  }
</script>

<fieldset class="scope">
  <legend class="lr-field__label">Access scope</legend>
  <label class="opt">
    <input type="radio" name="{id}-scope" checked={scope === 'workspace'} {disabled} onchange={() => choose('workspace')} />
    Workspace-wide
  </label>
  <label class="opt">
    <input type="radio" name="{id}-scope" checked={scope === 'folders'} {disabled} onchange={() => choose('folders')} />
    Folders only
  </label>
  <p class="lr-field__help">
    {#if scope === 'workspace'}
      The role applies to every folder and host in the workspace.
    {:else}
      Limited access: the member reaches only the folders you grant them.
      {role === 'viewer' ? 'As viewer of all folders they also see every other folder, read-only.' : 'With no base access they see nothing else.'}
    {/if}
  </p>
  <div class="lr-field">
    <label class="lr-field__label" for="{id}-role">{scope === 'folders' ? 'Base access' : 'Role'}</label>
    <select id="{id}-role" class="lr-input" bind:value={role} {disabled}>
      {#each scope === 'folders' ? folderRoles : workspaceRoles as [r, text] (r)}<option value={r}>{text}</option>{/each}
    </select>
  </div>
</fieldset>

<style>
  .scope {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }

  .opt {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    color: var(--ink-100);
  }

  .scope p {
    margin: 0;
  }
</style>
