<!--
  What a screen says to a user without a workspace, inside the screen's own
  paragraph. An instance admin of a server can make one; the desktop app has
  no Workspaces section.
-->
<script lang="ts">
  import { getShell } from '../shell';

  /** Whether to tell others to ask an instance admin. */
  let { ask = false }: { ask?: boolean } = $props();

  const shell = getShell();
  const admin = (shell?.instanceAdmin() ?? false) && !(shell?.desktop?.() ?? false);
</script>

You are not a member of any workspace yet.
{#if admin}
  Create or join one under <a href="/admin">Administration</a>.
{:else if ask}
  Ask an instance admin to add you to one.
{/if}
