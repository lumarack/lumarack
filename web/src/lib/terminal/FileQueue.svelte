<!--
  The queue of a files pane: the browser's uploads and the copies the app or
  server runs, with progress, cancel, retry and clear. Names are text.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import { failureWords, formatSize, type Job } from './files';
  import { isActive, type Jobs } from './file-jobs.svelte';
  import type { UploadItem, Uploads } from './file-uploads.svelte';

  interface Props {
    uploads: Uploads;
    jobs: Jobs;
    /** A host's name by its ID, as far as this pane knows it. */
    hostName: (id: string) => string;
    onRetryUpload: (id: number) => void;
    onRetryJob: (id: string) => void;
  }

  let { uploads, jobs, hostName, onRetryUpload, onRetryJob }: Props = $props();

  const finished = $derived(
    uploads.items.some((i) => i.state !== 'waiting' && i.state !== 'running') || jobs.list.some((j) => !isActive(j)),
  );
  const states = { waiting: 'Waiting', running: 'Uploading', done: 'Done', skipped: 'Skipped', failed: 'Failed', cancelled: 'Cancelled' } as const;
  const jobWords = { queued: 'Waiting', running: 'Copying', done: 'Done', failed: 'Failed', cancelled: 'Cancelled' } as const;

  const percent = (i: UploadItem) => (i.total > 0 ? Math.floor((i.sent / i.total) * 100) : 0);

  function what(j: Job): string {
    const names = j.info.names.length === 1 ? j.info.names[0] : `${j.info.names.length} items`;
    const here = `${hostName(j.info.host)}:${j.info.dir}`;
    const there = j.info.peerHost ? `${hostName(j.info.peerHost)}:${j.info.peerDir}` : `this computer${j.info.peerDir ? `: ${j.info.peerDir}` : ''}`;
    return j.info.receive ? `${names} from ${there} to ${here}` : `${names} from ${here} to ${there}`;
  }

  function clear() {
    uploads.clear();
    if (jobs.list.some((j) => !isActive(j))) void jobs.clear();
  }
</script>

{#if uploads.items.length > 0 || jobs.list.length > 0 || uploads.notice || jobs.error}
  <section class="queue small" aria-label="Transfers">
    <div class="row">
      <h3 class="label">Transfers</h3>
      {#if uploads.active}<Button onclick={() => uploads.cancelAll()}>Cancel all uploads</Button>{/if}
      {#if finished}<Button onclick={clear}>Clear finished</Button>{/if}
    </div>
    {#if uploads.notice}<p class="notice" role="alert">{uploads.notice}</p>{/if}
    {#if jobs.error}<p class="notice" role="alert">{jobs.error}</p>{/if}
    <ul>
      {#each uploads.items as i (i.id)}
        <li class="row">
          <span class="name">{i.label} to {i.hostName}</span>
          {#if i.state === 'running'}
            <progress max={i.total || 1} value={i.sent} aria-label="Upload of {i.label}"></progress>
            <span>{percent(i)}%</span>
          {/if}
          <span role="status">{states[i.state]}</span>
          {#if i.message}<span class="message">{i.message}</span>{/if}
          {#if i.state === 'waiting' || i.state === 'running'}
            <Button aria-label="Cancel upload of {i.label}" onclick={() => uploads.cancel(i.id)}>Cancel</Button>
          {:else if i.state === 'failed' || i.state === 'cancelled'}
            <Button aria-label="Retry upload of {i.label}" onclick={() => onRetryUpload(i.id)}>Retry</Button>
          {/if}
        </li>
      {/each}
      {#each jobs.list as j (j.id)}
        <li class="row">
          <span class="name">{what(j)}</span>
          {#if j.state === 'running'}
            <progress max={j.bytes || 1} value={Math.min(j.bytesDone, j.bytes || 1)} aria-label="Copy of {what(j)}"></progress>
            <span>{j.filesDone} of {j.files} files, {formatSize(j.bytesDone)} of {formatSize(j.bytes)}</span>
          {/if}
          <span role="status">{jobWords[j.state]}</span>
          {#if j.current}<span class="message">{j.current}</span>{/if}
          {#if j.skipped > 0}<span>{j.skipped} skipped</span>{/if}
          {#if j.failed > 0}<span>{j.failed} failed</span>{/if}
          {#if j.code}<span class="message">{failureWords(j.code, j.left)}</span>{/if}
          {#if isActive(j)}
            <Button aria-label="Cancel copy of {what(j)}" onclick={() => jobs.cancel(j.id)}>Cancel</Button>
          {:else if j.state !== 'done' && jobs.canRetry(j.id)}
            <Button aria-label="Retry copy of {what(j)}" onclick={() => onRetryJob(j.id)}>Retry</Button>
          {/if}
          {#if j.failures.length > 0}
            <ul class="failures" aria-label="Failed in {what(j)}">
              {#each j.failures as f, n (n)}<li><span class="name">{f.name}</span>: {failureWords(f.code, f.left)}</li>{/each}
            </ul>
          {/if}
        </li>
      {/each}
    </ul>
  </section>
{/if}

<style>
  .queue {
    flex: 0 1 auto;
    max-height: 40%;
    min-height: 6rem;
    overflow: auto;
    border-top: 1px solid var(--border-100);
    background: var(--bg-200);
    color: var(--ink-100);
    padding: var(--space-2) var(--space-3);
  }

  h3,
  p,
  ul {
    margin: 0;
  }

  ul {
    padding: 0;
    list-style: none;
  }

  .row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-1) 0;
  }

  .name,
  .message {
    overflow-wrap: anywhere;
    min-width: 0;
  }

  progress {
    flex: 1;
    min-width: 6rem;
    accent-color: var(--accent);
  }

  .failures {
    flex-basis: 100%;
    padding-left: var(--space-4);
  }
</style>
