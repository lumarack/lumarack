<!-- A status dot beside a short label. The word carries the meaning; the dot only adds colour. -->
<script lang="ts">
  import type { Status } from '../types';

  interface Props {
    status: Status;
    label: string;
  }

  let { status, label }: Props = $props();
</script>

<span class="lr-badge lr-badge--{status}">
  <span class="lr-badge__dot" aria-hidden="true"></span>{label}
</span>
