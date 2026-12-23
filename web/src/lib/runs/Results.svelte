<!--
  A run's results grid (T9.3c): each host's result, exit code, duration
  and the first lines of its output, as text with control characters
  escaped, filtered by result. Full output opens in the viewer or
  downloads; both reads are audited on the server.
-->
<script lang="ts">
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Download from '../save/Download.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { outputHref, type RunHost } from './api';
  import { firstLines } from './text';
  import { bytesText, duration, hostStatusText, reasonText, resultBadge, resultOf, resultText, type Result } from './words';

  interface Props {
    workspace: string;
    run: string;
    hosts: RunHost[];
    onView: (h: RunHost) => void;
  }

  let { workspace, run, hosts, onView }: Props = $props();

  let filter = $state<Result | 'all'>('all');
  const uid = $props.id();

  const counts = $derived.by(() => {
    const c: Record<Result, number> = { ok: 0, failed: 0, not_run: 0, active: 0 };
    for (const h of hosts) c[resultOf(h)]++;
    return c;
  });
  const shown = $derived(filter === 'all' ? hosts : hosts.filter((h) => resultOf(h) === filter));
</script>

<div class="results">
  <div class="bar">
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-filter">Show</label>
      <select id="{uid}-filter" class="lr-input" bind:value={filter}>
        <option value="all">All hosts ({hosts.length})</option>
        {#each Object.entries(resultText) as [r, text] (r)}
          <option value={r}>{text} ({counts[r as Result]})</option>
        {/each}
      </select>
    </div>
    <p class="small" role="status">
      {counts.ok} succeeded, {counts.failed} failed, {counts.not_run} did not run, {counts.active} in progress.
    </p>
  </div>

  {#if shown.length === 0}
    <p class="small muted">No host has this result.</p>
  {:else}
    <table class="lr-hosttable">
      <thead>
        <tr>
          <th scope="col">Host</th>
          <th scope="col">Result</th>
          <th scope="col">Exit code</th>
          <th scope="col">Duration</th>
          <th scope="col">First lines</th>
          <th scope="col"><span class="lr-visually-hidden">Output</span></th>
        </tr>
      </thead>
      <tbody>
        {#each shown as h (h.hostId)}
          {@const result = resultOf(h)}
          <tr>
            <td><span class="mono-small">{h.hostName}</span> <EnvironmentTag environment={h.environment} /></td>
            <td>
              <Badge status={resultBadge[result]} label={h.status === 'done' ? resultText[result] : hostStatusText[h.status]} />
              {#if h.reason && h.status !== 'done'}<span class="small reason">{reasonText(h.reason)}</span>{/if}
            </td>
            <td class="mono-small">{h.exitCode ?? ''}</td>
            <td class="small">{duration(h.startedAt, h.endedAt)}</td>
            <td>
              {#if h.head}
                <pre class="mono-small head">{firstLines(h.head).join('\n')}</pre>
              {/if}
              {#if h.outputBytes > 0}
                <span class="small muted">{bytesText(h.outputBytes)}{h.outputTruncated ? ', cut at the limit' : ''}</span>
              {/if}
            </td>
            <td class="actions">
              {#if h.outputBytes > 0}
                <Button variant="ghost" onclick={() => onView(h)}>View output <span class="lr-visually-hidden">of {h.hostName}</span></Button>
                <Download from={outputHref(workspace, run, h.hostId)} name="run-{run}-{h.hostId}.txt">Download <span class="lr-visually-hidden">output of {h.hostName}</span></Download>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>

<style>
  .results {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    align-self: stretch;
    min-width: 0;
  }

  .results p {
    margin: 0;
  }

  .bar {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-4);
  }

  .muted {
    color: var(--ink-200);
  }

  .reason {
    display: block;
    color: var(--ink-200);
  }

  .head {
    margin: 0;
    max-width: 40rem;
    overflow: hidden;
    white-space: pre;
    text-overflow: ellipsis;
  }

  .actions {
    white-space: nowrap;
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }
</style>
