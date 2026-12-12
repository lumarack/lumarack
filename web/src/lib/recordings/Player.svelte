<!--
  Plays one recording in a read-only xterm (T8.D3 Decision 8): play and
  pause, restart, speed, and a seek slider. Output goes to xterm only and
  never becomes HTML (T21); seeking replays the output up to that point.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import Button from '../components/Button.svelte';
  import { getHighlightRules } from '../terminal/highlight-rules.svelte';
  import type { XtermPlayer } from '../terminal/xterm';
  import { advance, clockText, type Cast } from './cast';

  interface Props {
    cast: Cast;
    /** Says the recording's end is not authenticated (incomplete). */
    note?: string;
  }

  let { cast, note = '' }: Props = $props();

  let screen = $state<HTMLDivElement>();
  let failure = $state('');
  let ready = $state(false);
  let playing = $state(false);
  let position = $state(0);
  let speed = $state(1);
  let term = $state.raw<XtermPlayer | null>(null);
  /** The user's highlighting rules (T9.6), read-only here. */
  const highlightRules = getHighlightRules();
  $effect(() => {
    const rules = highlightRules?.rules;
    if (term && rules) term.setHighlightRules(rules);
  });
  let next = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let lastTick = 0;

  const tickMs = 50;

  function apply(to: number) {
    const r = advance(cast, next, to);
    next = r.next;
    for (const s of r.steps) {
      if ('data' in s) term?.write(s.data);
      else term?.resize(s.cols, s.rows);
    }
  }

  function stop() {
    if (timer !== null) clearTimeout(timer);
    timer = null;
    playing = false;
  }

  function tick() {
    const now = performance.now();
    position = Math.min(cast.duration, position + ((now - lastTick) / 1000) * speed);
    lastTick = now;
    apply(position);
    if (position >= cast.duration) {
      stop();
      return;
    }
    timer = setTimeout(tick, tickMs);
  }

  function play() {
    if (!ready) return;
    if (position >= cast.duration) seek(0);
    playing = true;
    lastTick = performance.now();
    timer = setTimeout(tick, tickMs);
  }

  /** Replays from the start up to `to`, then goes on from there. */
  function seek(to: number) {
    if (!term) return;
    term.reset();
    term.resize(cast.cols, cast.rows);
    next = 0;
    position = Math.max(0, Math.min(to, cast.duration));
    apply(position);
    lastTick = performance.now();
  }

  onMount(() => {
    let gone = false;
    void highlightRules?.load();
    (async () => {
      const { createPlayer, webglSupported } = await import('../terminal/xterm');
      if (gone) return;
      if (!webglSupported()) {
        failure = 'This browser cannot draw the terminal: WebGL 2 is turned off or not available.';
        return;
      }
      const t = await createPlayer(screen!, cast.cols, cast.rows);
      if (gone) {
        t.dispose();
        return;
      }
      term = t;
      ready = true;
      apply(0);
    })().catch(() => {
      if (!gone) failure = 'The player could not be loaded. Reload the page and try again.';
    });
    return () => {
      gone = true;
      stop();
      term?.dispose();
      term = null;
    };
  });
</script>

<div class="player">
  <div class="controls">
    {#if playing}
      <Button onclick={stop}>Pause</Button>
    {:else}
      <Button variant="primary" onclick={play} disabled={!ready}>Play</Button>
    {/if}
    <Button onclick={() => seek(0)} disabled={!ready}>Restart</Button>
    <label class="small">
      Speed
      <select class="lr-input" bind:value={speed} aria-label="Playback speed">
        <option value={1}>1×</option>
        <option value={2}>2×</option>
        <option value={4}>4×</option>
      </select>
    </label>
    <input
      class="seek"
      type="range"
      aria-label="Position in the recording"
      min="0"
      max={Math.max(cast.duration, 0.001)}
      step="0.1"
      value={position}
      disabled={!ready}
      oninput={(e) => seek(Number(e.currentTarget.value))}
    />
    <span class="mono-small time">{clockText(position)} / {clockText(cast.duration)}</span>
  </div>
  {#if note}
    <p class="small note" role="note">{note}</p>
  {/if}
  {#if failure}
    <p class="small" role="alert">{failure}</p>
  {/if}
  <div class="screen" bind:this={screen} aria-label="Recorded terminal output" role="img"></div>
  <p class="small muted">Idle gaps longer than 2 seconds play as 2 seconds.</p>
</div>

<style>
  .player {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .controls {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .controls label {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    color: var(--ink-200);
  }

  .seek {
    flex: 1;
    min-width: 8rem;
  }

  .time,
  .muted {
    color: var(--ink-200);
  }

  .note {
    margin: 0;
    color: var(--ink-100);
  }

  .screen {
    min-height: 16rem;
    overflow: auto;
    padding: var(--space-2);
    background: var(--terminal-bg);
    border-radius: var(--radius-md);
  }

  .screen :global(.xterm .xterm-scrollable-element > .scrollbar > .slider) {
    background: var(--border-200);
  }
</style>
