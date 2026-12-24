<!--
  A cron job's last run (R0.16). Cron writes down that it started a job, but
  seldom how it ended, so this never says that a job went well.
-->
<script lang="ts">
  import type { LastRun } from './api';
  import { serverTime } from './format';

  let { last }: { last?: LastRun } = $props();
</script>

{#if !last || last.state === 'unknown'}
  <span class="st-muted" title="This login cannot read cron's messages, or the host keeps none in its journal.">Unknown</span>
{:else if last.state === 'none'}
  <span class="st-muted">Not since {serverTime(last.since)}</span>
{:else if last.state === 'failed'}
  <span class="st-state"><span class="st-dot st-dot--crit" aria-hidden="true"></span>Failed, {serverTime(last.at)}</span>
  <span class="small st-muted st-block">Exit code {last.exit}</span>
{:else}
  <span class="st-state"><span class="st-dot" aria-hidden="true"></span>Started, {serverTime(last.at)}</span>
  <span class="small st-muted st-block">Cron does not record how it ended</span>
{/if}
