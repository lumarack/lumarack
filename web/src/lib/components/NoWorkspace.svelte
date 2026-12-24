<!--
  What a screen says to a user without a workspace, inside the screen's own
  paragraph. An instance admin can make one under Administration; the desktop
  app also makes one when it starts, after the last one was deleted.
-->
<script lang="ts">
  import { getShell } from '../shell';

  /** Whether to tell others to ask an instance admin. */
  let { ask = false }: { ask?: boolean } = $props();

  const shell = getShell();
  const desktop = shell?.desktop?.() ?? false;
  const admin = shell?.instanceAdmin() ?? false;
</script>

{#if desktop}
  There is no workspace. Create one, or close Lumarack and start it again to get an empty one.
{:else}
  You are not a member of any workspace yet.
{/if}
{#if admin}
  {desktop ? 'Create one' : 'Create or join one'} under <a href="/admin">Administration</a>.
{:else if ask && !desktop}
  Ask an instance admin to add you to one.
{/if}
