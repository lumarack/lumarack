<!--
  The login's crontab, explained job by job, and the system's, shown only
  (R0.15). Every change shows the old and new line first.
-->
<script lang="ts">
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount } from 'svelte';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { diffLines } from '../runbooks/diff';
  import { escapeControls } from '../runs/text';
  import {
    editCrontab,
    failureText,
    readCrontab,
    systemCron,
    undoCrontab,
    type Confirm,
    type Crontab,
    type JobLine,
    type SystemCron,
  } from './api';
  import ConfirmStep from './ConfirmStep.svelte';
  import { whyNot, type Outcome, type ToolsContext } from './context';
  import { turnedOn } from './cron-form';
  import CronDialog from './CronDialog.svelte';
  import { serverTime } from './format';
  import JobExplain from './JobExplain.svelte';
  import LastRun from './LastRun.svelte';

  let { ctx }: { ctx: ToolsContext } = $props();

  let view = $state<'mine' | 'system'>('mine');
  let tab = $state.raw<Crontab | null>(null);
  let system = $state.raw<SystemCron | null>(null);
  let error = $state('');
  let notice = $state('');
  let plain = $state(false);
  let editing = $state<{ line: JobLine | null; tab: Crontab; prod: boolean } | null>(null);
  /** A change being confirmed, with the crontab it was asked for: a later read does not swap it. */
  type Change = { tab: Crontab; prod: boolean } & ({ kind: 'remove' | 'off' | 'on'; line: JobLine } | { kind: 'undo' });
  let change = $state.raw<Change | null>(null);
  let pending = $state(false);
  let result: Crontab | null = null;
  let reading = 0;

  const available = $derived(ctx.overview.cron.available);
  /** A crontab is the login's own: it never needs root. */
  const refused = $derived(whyNot(ctx, false) || (tab && !tab.editable ? 'This crontab can only be edited in a terminal.' : ''));

  async function refresh(): Promise<Crontab | null> {
    const mine = ++reading;
    error = '';
    const res = await readCrontab(ctx.api, ctx.target);
    if (mine !== reading) return null;
    if (!res.ok) {
      error = failureText(res);
      return null;
    }
    tab = res.data;
    return res.data;
  }

  async function showSystem() {
    view = 'system';
    error = '';
    const res = await systemCron(ctx.api, ctx.target);
    if (res.ok) system = res.data;
    else error = failureText(res);
  }

  async function edit(line: JobLine | null) {
    notice = '';
    const mine = question();
    const prod = await ctx.prod();
    if (tab && mine()) editing = { line, tab, prod };
  }

  async function ask(kind: 'remove' | 'off' | 'on', line: JobLine) {
    notice = '';
    const mine = question();
    const prod = await ctx.prod();
    if (tab && mine()) change = { kind, line, tab, prod };
  }

  async function askUndo() {
    notice = '';
    const mine = question();
    const prod = await ctx.prod();
    if (tab && mine()) change = { kind: 'undo', tab, prod };
  }

  async function apply(confirm: Confirm) {
    const c = change!;
    const t = c.tab;
    const res =
      c.kind === 'undo'
        ? await undoCrontab(ctx.api, ctx.target, t.hash, t.previousHash, confirm)
        : await editCrontab(ctx.api, ctx.target, { hash: t.hash, op: c.kind, index: c.line.index, old: c.line.raw, new: '' }, confirm);
    if (res.ok) result = res.data;
    return res;
  }

  const atStart = (l: JobLine) => (l.spec ?? '').toLowerCase() === '@reboot';

  /** What a finished write leaves behind: the new crontab, or a fresh read. */
  function settle(next: Crontab | null, message: string) {
    notice = message;
    // A refresh that began before the change shows the old crontab.
    reading++;
    if (next) tab = next;
    else void refresh();
  }

  function done(outcome: Outcome) {
    change = null;
    settle(outcome.kind === 'ok' ? result : null, outcome.message);
    result = null;
  }

  const newLine = (kind: 'remove' | 'off' | 'on', raw: string) => (kind === 'remove' ? null : kind === 'off' ? `# ${raw}` : turnedOn(raw));
  const diff = $derived(
    change && change.tab.previous !== null
      ? diffLines(change.tab.lines.map((l) => l.raw).join('\n'), change.tab.previous.replace(/\n$/, ''))
      : [],
  );
  const signs = { same: ' ', add: '+', del: '-' };
  const titles = { remove: 'Delete this cron job?', off: 'Turn this cron job off?', on: 'Turn this cron job on?', undo: 'Undo the last change?' };
  const submits = { remove: 'Delete job', off: 'Turn off', on: 'Turn on', undo: 'Undo change' };

  onMount(() => {
    if (available) void refresh();
  });
</script>

{#if !ctx.overview.cron.installed}
  <p class="st-note small" role="alert">cron itself was not found on this host; jobs may never run.</p>
{/if}
<div class="st-bar" role="group" aria-label="Which cron jobs">
  <Button aria-pressed={view === 'mine'} onclick={() => (view = 'mine')}>My jobs</Button>
  <Button aria-pressed={view === 'system'} onclick={() => void showSystem()}>System jobs</Button>
</div>
{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{#if notice}<p class="st-note small" role="status">{notice}</p>{/if}

{#if view === 'mine'}
  {#if !available}
    <p class="small">The crontab command was not found on this host.</p>
  {:else if !tab}
    {#if !error}<p class="small st-muted" role="status">Reading the crontab…</p>{:else}<Button onclick={() => void refresh()}>Try again</Button>{/if}
  {:else if !tab.allowed}
    <p class="small">This host does not let <span class="mono-small">{tab.user}</span> have a crontab.</p>
  {:else}
    <div class="st-bar">
      <Button variant="primary" disabled={refused !== ''} disabledReason={refused} onclick={() => void edit(null)}>Add job</Button>
      {#if tab.previous !== null}
        <Button disabled={refused !== ''} disabledReason={refused} onclick={() => void askUndo()}>Undo last change</Button>
      {/if}
      <Button onclick={() => void refresh()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
      <label class="small"><input type="checkbox" bind:checked={plain} /> Show the plain file</label>
    </div>
    <p class="small st-muted">
      The crontab of <span class="mono-small">{tab.user}</span>. Times are the server's: {tab.zone}.
      {#if tab.zoneFixed}Only today's offset is known, so summer time changes are not considered.{/if}
    </p>
    {#if !tab.editable}
      <p class="st-note small">This crontab holds something that cannot be edited here without loss. Edit it in a terminal.</p>
    {/if}
    {#if plain}
      <pre class="mono-small st-plain">{tab.lines.map((l) => l.text).join('\n')}</pre>
    {:else if tab.lines.length === 0}
      <p class="small st-muted">No jobs yet.</p>
    {:else}
      {@const jobs = tab.lines.filter((l) => l.kind === 'job' || l.kind === 'off')}
      {@const strange = tab.lines.filter((l) => l.kind === 'unknown')}
      {#if jobs.length}
        <div class="st-cq">
          <table class="lr-hosttable st-table st-table--wide">
            <thead>
              <tr><th scope="col">Job</th><th scope="col">When</th><th scope="col">Next run</th><th scope="col">Last run</th><th scope="col"><span class="lr-visually-hidden">Actions</span></th></tr>
            </thead>
            <tbody>
              {#each jobs as l (l.index)}
                <tr>
                  <th scope="row">
                    {#if l.name}<span class="st-name">{l.name}</span>{/if}
                    <span class="mono-small st-command">{l.command}</span>
                  </th>
                  <td data-label="When">
                    <span class="st-block">{l.words}</span>
                    <span class="mono-small st-muted">{l.spec}</span>
                    <JobExplain job={{ ...l, words: undefined, spec: undefined, command: undefined }} runs={false} />
                  </td>
                  <td data-label="Next run">
                    {#if l.kind === 'off'}
                      Turned off
                    {:else if l.runs.length === 0}
                      <span class="st-muted">{atStart(l) ? 'When the server starts' : 'None found'}</span>
                    {:else}
                      <details>
                        <summary>{serverTime(l.runs[0].at)} <span class="st-muted">{l.runs[0].zone}</span></summary>
                        <JobExplain job={{ ...l, words: undefined, spec: undefined, command: undefined, warnings: [] }} />
                      </details>
                    {/if}
                  </td>
                  <td data-label="Last run"><LastRun last={l.last} /></td>
                  <td class="st-actions">
                    <Button aria-label="Edit job: {l.name || l.command}" disabled={refused !== ''} disabledReason={refused} onclick={() => void edit(l)}>Edit</Button>
                    <Button
                      aria-label="{l.kind === 'job' ? 'Turn off' : 'Turn on'} job: {l.name || l.command}"
                      disabled={refused !== ''}
                      disabledReason={refused}
                      onclick={() => void ask(l.kind === 'job' ? 'off' : 'on', l)}>{l.kind === 'job' ? 'Turn off' : 'Turn on'}</Button
                    >
                    <Button aria-label="Delete job: {l.name || l.command}" disabled={refused !== ''} disabledReason={refused} onclick={() => void ask('remove', l)}>Delete</Button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="small st-muted">No jobs yet.</p>
      {/if}
      {#if refused}<p class="small st-muted">Changes are off. {refused}</p>{/if}
      {#if strange.length}
        <h3 class="label">Lines that are not understood</h3>
        <ul class="st-jobs">
          {#each strange as l (l.index)}
            <li class="st-other st-muted">
              <span class="mono-small st-command">{l.text}</span>
              <p class="small">{l.problem}</p>
              <div class="st-bar">
                <Button aria-label="Edit line: {l.text}" disabled={refused !== ''} disabledReason={refused} onclick={() => void edit(l)}>Edit</Button>
                <Button aria-label="Delete line: {l.text}" disabled={refused !== ''} disabledReason={refused} onclick={() => void ask('remove', l)}>Delete</Button>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  {/if}
{:else if !system}
  {#if !error}<p class="small st-muted" role="status">Reading the system's cron…</p>{/if}
{:else}
  <p class="small st-muted">
    These are shown only: editing the system's cron is not offered. Times are the server's: {system.zone}.
    {#if ctx.overview.zoneFixed}Summer time changes are not considered.{/if}
  </p>
  {#if system.cut}<p class="small">There is more than is shown.</p>{/if}
  {#each system.files as f (f.path)}
    <section aria-label={f.path}>
      <h3 class="label mono-small">{f.path}</h3>
      {#if !f.readable}
        <p class="small">This login cannot read the file.</p>
      {:else}
        {#if f.cut}<p class="small">Only the beginning of the file is shown.</p>{/if}
        <ul class="st-jobs">
          {#each f.lines as l (l.index)}
            {#if l.kind === 'job' || l.kind === 'off'}
              <li class="st-job" class:st-job--off={l.kind === 'off'}>
                {#if l.kind === 'off'}<p class="label">Turned off</p>{/if}
                <JobExplain job={l} />
              </li>
            {:else if l.kind !== 'blank'}
              <li class="st-other st-muted"><span class="mono-small st-command">{l.text}</span></li>
            {/if}
          {/each}
        </ul>
      {/if}
    </section>
  {/each}
  <h3 class="label">Scripts run by the hourly, daily, weekly and monthly directories</h3>
  {#if system.scripts.length}
    <ul class="mono-small">
      {#each system.scripts as s, i (i)}<li class="st-command">{s}</li>{/each}
    </ul>
  {:else}
    <p class="small st-muted">None.</p>
  {/if}
{/if}

{#if editing}
  <CronDialog
    {ctx}
    tab={editing.tab}
    line={editing.line}
    prod={editing.prod}
    reload={refresh}
    onSaved={(next, message) => {
      editing = null;
      settle(next, message);
    }}
    onClose={() => (editing = null)}
  />
{/if}

{#if change}
  {@const c = change}
  <Dialog title={titles[c.kind]} onClose={() => (change = null)} dirty={false} locked={pending} wide>
    <ConfirmStep
      {ctx}
      object="crontab of {c.tab.user}"
      command="The crontab is written with the crontab command as {c.tab.user}, without sudo. The previous content is kept on the host as ~/.lumarack-crontab.previous."
      prod={c.prod}
      submit={submits[c.kind]}
      run={apply}
      onDone={done}
      bind:pending
      onCancel={() => (change = null)}
    >
      {#if c.kind === 'undo'}
        <p class="small">Lines with - go away, lines with + come back.</p>
        <pre class="mono-small st-plain" aria-label="Changes">{#each diff as d, i (i)}<span class="st-diff--{d.kind}">{signs[d.kind]} {escapeControls(d.text)}
</span>{/each}</pre>
      {:else}
        {@const next = newLine(c.kind, c.line.raw)}
        <div class="st-compare">
          <div>
            <h3 class="label">Old line</h3>
            <p class="mono-small st-command">{#if c.kind === 'remove' && c.line.name}{`# Name: ${escapeControls(c.line.name)}\n`}{/if}{escapeControls(c.line.raw)}</p>
          </div>
          <div>
            <h3 class="label">New line</h3>
            <p class="mono-small st-command">{next === null ? 'None: the line is deleted.' : escapeControls(next)}</p>
          </div>
        </div>
      {/if}
    </ConfirmStep>
  </Dialog>
{/if}
