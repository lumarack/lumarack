<!--
  The environment word in its colour. The word is always shown; colour alone
  never marks an environment. A host that no level sets an environment for
  shows "no env" in the neutral colour, so the tag is never missing.
-->
<script lang="ts">
  import type { Environment } from '../types';

  interface Props {
    environment: Environment | null;
    /** In a tab: a narrow inactive one shows only the first letter. */
    letter?: boolean;
  }

  let { environment, letter = false }: Props = $props();
</script>

{#if environment && letter}
  <span class="lr-env lr-env--{environment}" title={environment}
    >{environment}<span class="lr-env__letter" aria-hidden="true">{environment[0].toUpperCase()}</span></span
  >
{:else if environment}
  <span class="lr-env lr-env--{environment}">{environment}</span>
{:else}
  <span class="lr-env lr-env--none">no env</span>
{/if}
