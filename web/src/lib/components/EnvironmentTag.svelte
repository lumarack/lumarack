<!-- The environment word in its colour. The word is always shown; colour alone never marks an environment. -->
<script lang="ts">
  import type { Environment } from '../types';

  interface Props {
    environment: Environment;
  }

  let { environment }: Props = $props();
</script>

<span class="lr-env lr-env--{environment}">{environment}</span>
