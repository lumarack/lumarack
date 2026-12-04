<!--
  A host's Redfish status in the tree: one small icon whose shape names the
  case, coloured by status, with the words in a visually hidden span (part
  of the row's accessible name) and in the tooltip. Colour never carries
  the meaning alone. Nothing here is a live region: a refresh is silent.
-->
<script lang="ts">
  import CircleQuestionMark from '@lucide/svelte/icons/circle-question-mark';
  import Clock from '@lucide/svelte/icons/clock';
  import OctagonExclamationPoint from '@lucide/svelte/icons/octagon-exclamation-point';
  import PlugZap from '@lucide/svelte/icons/plug-zap';
  import Power from '@lucide/svelte/icons/power';
  import PowerOff from '@lucide/svelte/icons/power-off';
  import TriangleExclamationPoint from '@lucide/svelte/icons/triangle-exclamation-point';
  import { indicatorStatus, type HostStatus } from '../redfish/summary';

  interface Props {
    status: HostStatus;
  }

  let { status }: Props = $props();
</script>

<span class="lr-status lr-status--{indicatorStatus[status.indicator]}" data-indicator={status.indicator} title="Redfish: {status.text}">
  <span class="lr-status__icon" aria-hidden="true">
    {#if status.indicator === 'failing'}<PlugZap />
    {:else if status.indicator === 'critical'}<OctagonExclamationPoint />
    {:else if status.indicator === 'warning'}<TriangleExclamationPoint />
    {:else if status.indicator === 'stale'}<Clock />
    {:else if status.indicator === 'pending'}<CircleQuestionMark />
    {:else if status.indicator === 'off'}<PowerOff />
    {:else}<Power />{/if}
  </span>
  <span class="lr-visually-hidden">Redfish: {status.text}</span>
</span>
