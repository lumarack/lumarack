<!-- What a cron job does, in words: when it runs next and what to watch for (R0.15). -->
<script lang="ts">
  import Info from '@lucide/svelte/icons/info';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import type { JobLine } from './api';
  import { serverTime } from './format';

  let { job, runs = true }: { job: JobLine; runs?: boolean } = $props();

  const notes: Record<string, string> = {
    skipped: 'the clock skips this time that day, so it runs right after the change',
    first: 'this time comes twice that day, and the job runs the first time only',
    twice: 'this time comes twice that day, and the job runs both times',
  };
</script>

{#if job.words}<p class="st-words">{job.words}</p>{/if}
{#if job.command !== undefined}
  <p class="mono-small st-command">{job.command}</p>
  {#if job.input}<p class="small">Sent to it as input (after %): <span class="mono-small st-command">{job.input}</span></p>{/if}
{/if}
{#if job.user}<p class="small">Runs as <span class="mono-small">{job.user}</span></p>{/if}
{#if job.spec}<p class="small st-muted mono-small">{job.spec}</p>{/if}
{#if runs && job.runs.length}
  <p class="small st-muted">{job.kind === 'off' ? 'Would run next:' : 'Next runs:'}</p>
  <ol class="st-runs small">
    {#each job.runs as r (r.at)}
      <li>{serverTime(r.at)} <span class="st-muted">{r.zone}</span>{#if r.note}: {notes[r.note] ?? r.note}{/if}</li>
    {/each}
  </ol>
{/if}
{#each job.warnings as w, i (i)}
  <p class="small st-warning st-warning--{w.level === 'warn' ? 'warn' : 'info'}">
    {#if w.level === 'warn'}<TriangleAlert size={16} aria-hidden="true" /><strong>Warning:</strong>{:else}<Info size={16} aria-hidden="true" /><strong>Note:</strong>{/if}
    <span>{w.text}</span>
  </p>
{/each}
{#if job.problem}<p class="lr-field__error">{job.problem}</p>{/if}
