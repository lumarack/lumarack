<!--
  A runbook run's results (T10.2c): one row per host, one column per step.
  A step with no entry is pending; while a host runs every started step reads
  running; once it ends every step has an entry, skipped ones included.
  Names, heads and output are the admin's and the hosts' text: shown as
  literal text with control and bidi characters escaped, never as HTML.
  Heads load on demand per host; a step's whole output opens in the shared
  viewer (audited on the server) and copy steps have none.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getHostSteps, type RunbookInfo, type RunHost, type RunStep } from '../runs/api';
  import OutputViewer from '../runs/OutputViewer.svelte';
  import { escapeControls, firstLines } from '../runs/text';
  import { bytesText, duration, hostStatusText, reasonText, resultBadge, resultOf } from '../runs/words';
  import type { Status } from '../types';

  interface Props {
    workspace: string;
    run: string;
    runbook: RunbookInfo;
    hosts: RunHost[];
  }

  let { workspace, run, runbook, hosts }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  /** Heads by host ID, as last read; a host's entry is dropped when hidden. */
  let heads = $state<Record<string, RunStep[]>>({});
  let headError = $state<Record<string, string>>({});
  let loading = $state<Record<string, boolean>>({});
  let viewing = $state<{ host: RunHost; step: { index: number; name: string; outputBytes: number; outputTruncated: boolean } } | null>(null);

  const stepText: Record<string, string> = { running: 'Running', done: 'Done', failed: 'Failed', timeout: 'Timed out', skipped: 'Skipped', cancelled: 'Cancelled' };
  const stepBadge: Record<string, Status> = { done: 'ok', failed: 'crit', timeout: 'crit', skipped: 'warn', cancelled: 'warn', running: 'unknown' };

  const entry = (h: RunHost, index: number): RunStep | undefined => h.steps.find((s) => s.index === index);

  async function showHeads(h: RunHost) {
    if (loading[h.hostId]) return;
    loading[h.hostId] = true;
    delete headError[h.hostId];
    const res = await getHostSteps(api, workspace, run, h.hostId);
    loading[h.hostId] = false;
    if (res.ok) heads[h.hostId] = res.data.steps;
    else headError[h.hostId] = errorText(res);
  }

  function hideHeads(h: RunHost) {
    delete heads[h.hostId];
    delete headError[h.hostId];
  }

  /** Steps of one host that have a head to show. */
  const withHead = (h: RunHost) => (heads[h.hostId] ?? []).filter((s) => s.head !== '');
  const nameOf = (index: number) => runbook.steps.find((s) => s.index === index)?.name ?? `step ${index + 1}`;
  const colspan = $derived(runbook.steps.length + 2);
</script>

<div class="results">
  <p class="small muted">
    Runbook <span class="mono-small">{escapeControls(runbook.name)}</span>, revision {runbook.revision}: batches of {runbook.batchSize}; stops when more than
    {runbook.maxFailPercent}% of the hosts finished so far failed.
  </p>
  <div class="scroll">
    <table class="lr-hosttable" aria-label="Results of each step on each host">
      <thead>
        <tr>
          <th scope="col">Host</th>
          {#each runbook.steps as s (s.index)}
            <th scope="col"><span class="mono-small">{s.index + 1}. {escapeControls(s.name)}</span> <span class="small muted">{s.kind === 'copy' ? 'copy' : 'run'}</span></th>
          {/each}
          <th scope="col"><span class="lr-visually-hidden">Heads</span></th>
        </tr>
      </thead>
      <tbody>
        {#each hosts as h (h.hostId)}
          <tr>
            <th scope="row" class="host">
              <span class="mono-small">{escapeControls(h.hostName)}</span> <EnvironmentTag environment={h.environment} />
              <div>
                <Badge status={resultBadge[resultOf(h)]} label={hostStatusText[h.status]} />
                {#if h.reason && h.status !== 'done'}<span class="small">{reasonText(h.reason)}</span>{/if}
              </div>
            </th>
            {#each runbook.steps as s (s.index)}
              {@const e = entry(h, s.index)}
              <td>
                {#if !e}
                  <Badge status="unknown" label="Pending" />
                {:else}
                  <Badge status={stepBadge[e.status] ?? 'unknown'} label={stepText[e.status] ?? 'Unknown'} />
                  {#if e.reason && e.status !== 'done' && e.status !== 'running'}<span class="small">{reasonText(e.reason)}</span>{/if}
                  <div class="small">
                    {#if e.exitCode !== null}<span class="mono-small">exit {e.exitCode}</span>{/if}
                    {#if e.startedAt && e.endedAt}{duration(e.startedAt, e.endedAt)}{/if}
                  </div>
                  {#if s.kind === 'run' && e.outputBytes > 0}
                    <div class="small muted">{bytesText(e.outputBytes)}{e.outputTruncated ? ', cut at the limit' : ''}</div>
                    <Button variant="ghost" onclick={() => (viewing = { host: h, step: { index: s.index, name: s.name, outputBytes: e.outputBytes, outputTruncated: e.outputTruncated } })}>
                      View output <span class="lr-visually-hidden">of step {s.index + 1}, {escapeControls(s.name)}, on {escapeControls(h.hostName)}</span>
                    </Button>
                  {/if}
                {/if}
              </td>
            {/each}
            <td>
              {#if heads[h.hostId]}
                <Button variant="ghost" onclick={() => hideHeads(h)}>Hide heads <span class="lr-visually-hidden">of {escapeControls(h.hostName)}</span></Button>
              {:else}
                <Button variant="ghost" disabled={loading[h.hostId]} onclick={() => showHeads(h)}>
                  {loading[h.hostId] ? 'Loading…' : 'Show heads'} <span class="lr-visually-hidden">of {escapeControls(h.hostName)}</span>
                </Button>
              {/if}
            </td>
          </tr>
          {#if headError[h.hostId] || heads[h.hostId]}
            <tr class="heads">
              <td {colspan}>
                {#if headError[h.hostId]}<p class="lr-field__error" role="alert">{headError[h.hostId]}</p>{/if}
                {#if heads[h.hostId] && withHead(h).length === 0}<p class="small muted">No step of {escapeControls(h.hostName)} has output yet.</p>{/if}
                {#each withHead(h) as s (s.index)}
                  <p class="small strong">{s.index + 1}. {escapeControls(nameOf(s.index))}</p>
                  <pre class="mono-small head" aria-label="Head of step {s.index + 1} on {h.hostName}">{escapeControls(firstLines(s.head).join('\n'))}</pre>
                {/each}
              </td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if viewing}
  <OutputViewer {workspace} {run} host={viewing.host} step={viewing.step} onClose={() => (viewing = null)} />
{/if}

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

  .scroll {
    overflow-x: auto;
  }

  .muted {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }

  th.host {
    text-align: left;
    font-weight: inherit;
  }

  td,
  th.host {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .head {
    margin: var(--space-1) 0 var(--space-2);
    padding: var(--space-3);
    max-height: 10rem;
    overflow: auto;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
