<!--
  The environment word in its colour. The word is always shown; colour alone
  never marks an environment. A host that no level sets an environment for
  shows "no env" in the neutral colour, so the tag is never missing.
-->
<script lang="ts">
  import type { Environment } from '../types';

  interface Props {
    environment: Environment | null;
  }

  let { environment }: Props = $props();
</script>

{#if environment}
  <span class="lr-env lr-env--{environment}">{environment}</span>
{:else}
  <span class="lr-env lr-env--none">no env</span>
{/if}
