<!--
  A log: the journal of the system or a service, or a container's (R0.15).
  Following asks again every few seconds for what came after the last line;
  nothing runs on the host in between. It stops on an error, when the pane is
  hidden and after half an hour.
-->
<script module lang="ts">
  export const followEveryMs = 3000;
  export const followForMs = 30 * 60_000;
  export const maxLines = 5000;
  /** Below the shortest idle limit of a session, which following must not outlast. */
  export const unattendedMs = 10 * 60_000;
</script>

<script lang="ts">
  import { onDestroy, tick, untrack } from 'svelte';
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import { failureText, type JournalQuery, type Log, type LogLine } from './api';
  import { localTime, localZone, priorityClass, priorityWord } from './format';

  interface Props {
    label: string;
    /** The journal has a time range and priorities; a container's log has not. */
    journal?: boolean;
    visible: boolean;
    load: (q: Omit<JournalQuery, 'unit' | 'source'>) => Promise<ApiResult<Log>>;
    /** A text to begin with. */
    find?: string;
    /** Follow from the start: something is writing it now. */
    live?: boolean;
  }

  let { label, journal = false, visible, load, find = '', live = false }: Props = $props();
  const uid = $props.id();

  let range = $state('60');
  let from = $state('');
  let to = $state('');
  /** The levels on show. The host leaves out what is below the least one; the rest is hidden here. */
  let levels = $state({ info: true, warn: true, crit: true });
  const levelNames = [
    ['info', 'Info'],
    ['warn', 'Warning'],
    ['crit', 'Error'],
  ] as const;
  const priority = $derived(levels.info ? 7 : levels.warn ? 4 : 3);
  let count = $state('200');
  let typed = $state(untrack(() => find));
  let search = $state(untrack(() => find));

  let lines = $state.raw<(LogLine & { key: number })[]>([]);
  let cut = $state(false);
  let error = $state('');
  let loading = $state(false);
  let following = $state(false);
  let note = $state('');
  let box = $state<HTMLDivElement>();
  let copied = $state('');

  let next = '';
  let key = 0;
  /** Raised by every new reading, and by every start and stop of following. */
  let reading = 0;
  let loop = 0;
  let since = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const iso = (value: string) => {
    const d = new Date(value);
    return value && !Number.isNaN(d.getTime()) ? d.toISOString() : undefined;
  };
  /** A range that has ended gets no new lines. */
  const closed = $derived(journal && range === 'custom' && to !== '');

  function query(after: string): Omit<JournalQuery, 'unit' | 'source'> {
    const q = { priority: journal ? priority : 0, lines: Number(count), after, search };
    if (!journal || after) return q;
    if (range === 'custom') return { ...q, since: iso(from), until: iso(to) };
    return { ...q, since: new Date(Date.now() - Number(range) * 60_000).toISOString() };
  }

  const keyed = (list: LogLine[]) => list.map((l) => ({ ...l, key: key++ }));

  const shown = $derived(journal ? lines.filter((l) => l.priority < 0 || levels[priorityClass(l.priority) as keyof typeof levels]) : lines);

  function toggle(level: keyof typeof levels) {
    const before = priority;
    levels[level] = !levels[level];
    if (priority !== before) void reload();
  }

  async function toEnd(wanted: boolean) {
    if (!wanted) return;
    await tick();
    if (box) box.scrollTop = box.scrollHeight;
  }

  async function reload() {
    const mine = ++reading;
    pause();
    [lines, cut, error, next, loading, copied] = [[], false, '', '', true, ''];
    const res = await load(query(''));
    if (mine !== reading) return;
    loading = false;
    if (!res.ok) {
      error = failureText(res);
      if (following) stop('Following stopped because of the error above.');
      return;
    }
    lines = keyed(res.data.lines.slice(-maxLines));
    cut = res.data.cut;
    next = res.data.next;
    void toEnd(true);
    if (following) schedule();
  }

  function pause() {
    loop++;
    clearTimeout(timer);
  }

  function schedule(after = followEveryMs) {
    pause();
    timer = setTimeout(step, after);
  }

  let lastInput = Date.now();
  const used = () => (lastInput = Date.now());

  async function step() {
    if (Date.now() - lastInput >= unattendedMs) return stop('Following stopped because nobody used the page for 10 minutes.');
    if (box?.closest('[hidden]')) return stop('Following stopped while the pane was hidden.');
    if (Date.now() - since >= followForMs) return stop('Following stopped after 30 minutes.');
    const mine = loop;
    const after = next;
    const res = await load(query(after));
    if (mine !== loop) return;
    if (!res.ok) {
      error = failureText(res);
      return stop('Following stopped because of the error above.');
    }
    const atEnd = !box || box.scrollHeight - box.scrollTop - box.clientHeight < 8;
    // Without a place to continue from, the answer is the whole log again.
    if (!after) lines = keyed(res.data.lines.slice(-maxLines));
    else if (res.data.lines.length) lines = [...lines, ...keyed(res.data.lines)].slice(-maxLines);
    cut = after ? cut || res.data.cut : res.data.cut;
    next = res.data.next;
    void toEnd(atEnd);
    schedule();
  }

  function start() {
    error = '';
    note = '';
    following = true;
    since = Date.now();
    used();
    if (!loading) schedule();
  }

  function stop(why = '') {
    following = false;
    note = why;
    pause();
  }

  $effect(() => {
    if (!visible) untrack(() => following && stop('Following stopped while the pane was hidden.'));
  });

  onDestroy(() => {
    reading++;
    pause();
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    search = typed;
    void reload();
  }

  async function copy() {
    const text = shown.map((l) => [localTime(l.time), l.source, priorityWord(l.priority), l.text].filter(Boolean).join(' ')).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      copied = `${shown.length} lines copied.`;
    } catch {
      copied = 'The lines could not be copied.';
    }
  }

  untrack(() => {
    if (live) start();
    void reload();
  });
</script>

<svelte:window onpointermove={used} onkeydown={used} onwheel={used} />

<div class="st-log" role="group" aria-label={label}>
  <form class="st-bar" onsubmit={submit}>
    {#if journal}
      <label class="st-pick" for="{uid}-range">Time
        <select id="{uid}-range" class="lr-input" bind:value={range} onchange={() => range !== 'custom' && void reload()}>
          <option value="15">Last 15 minutes</option>
          <option value="60">Last hour</option>
          <option value="1440">Last day</option>
          <option value="10080">Last 7 days</option>
          <option value="custom">Custom</option>
        </select>
      </label>
      {#if range === 'custom'}
        <label class="st-pick">From <input type="datetime-local" class="lr-input" bind:value={from} /></label>
        <label class="st-pick">To <input type="datetime-local" class="lr-input" bind:value={to} /></label>
      {/if}
      <div class="st-bar" role="group" aria-label="Levels">
        {#each levelNames as [id, name] (id)}
          <Button aria-pressed={levels[id]} onclick={() => toggle(id)}><span class="st-dot st-dot--{id}" aria-hidden="true"></span>{name}</Button>
        {/each}
      </div>
    {/if}
    <label class="st-pick" for="{uid}-count">Lines
      <select id="{uid}-count" class="lr-input" bind:value={count} onchange={() => void reload()}>
        <option value="200">200</option>
        <option value="500">500</option>
        <option value="2000">2000</option>
      </select>
    </label>
    <label class="st-pick">Text <input type="search" class="lr-input" maxlength="200" bind:value={typed} /></label>
    <Button type="submit">{journal && range === 'custom' ? 'Show' : 'Search'}</Button>
    <Button
      aria-pressed={following}
      disabled={closed && !following}
      disabledReason="A range with an end gets no new lines."
      onclick={() => (following ? stop() : start())}>{following ? 'Pause' : 'Follow'}</Button
    >
    <Button disabled={shown.length === 0} onclick={() => void copy()}>Copy visible lines</Button>
  </form>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if note}
    <p class="st-note small" role="status">{note} <Button onclick={start}>Continue</Button></p>
  {/if}
  {#if cut}<p class="small st-muted">Only the newest {count} lines are shown.</p>{/if}
  <p class="small st-muted">Times are in your time zone ({localZone()}); point at a time for UTC.</p>
  {#if following}<p class="small st-muted" role="status">Following: new lines appear at the bottom.</p>{/if}
  {#if copied}<p class="small" role="status">{copied}</p>{/if}
  <!-- svelte-ignore a11y_no_noninteractive_tabindex (a scrolling region the keyboard must reach) -->
  <div class="st-lines mono-small" bind:this={box} tabindex="0" role="region" aria-label="Lines of {label}">
    {#each shown as l (l.key)}
      <div class="st-line {priorityClass(l.priority)}">
        {#if l.time}<time datetime={l.time} title="{l.time} (UTC)">{localTime(l.time)}</time>{/if}
        {#if l.priority >= 0}<span class="st-priority">{priorityWord(l.priority)}</span>{/if}
        {#if l.source}<span class="st-muted">{l.source}</span>{/if}
        <span class="st-text">{l.text}</span>
      </div>
    {:else}
      <p class="st-muted">{loading ? 'Reading the log…' : error ? '' : 'No lines match.'}</p>
    {/each}
  </div>
</div>
