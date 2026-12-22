<!--
  The workspace's scheduled scans (T9.8b). Edit members see them; admins
  create, change, pause, resume and delete them. Times are shown and taken
  in the browser's local time; the server keeps them in UTC. The server
  checks the range and the role on every write and again at every run.
-->
<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  import CalendarClock from '@lucide/svelte/icons/calendar-clock';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import { relativeTime } from '../time';
  import {
    createSchedule,
    deleteSchedule,
    listSchedules,
    maxSchedules,
    pauseSchedule,
    resumeSchedule,
    updateSchedule,
    type Frequency,
    type Schedule,
    type SkipReason,
  } from './api';
  import { checkScan } from './cidr';
  import { describeSchedule, toLocal, toUtc, weekdays } from './schedule';

  interface Props {
    workspace: string;
    admin: boolean;
    /** The allowed ranges, for the form's check; the server checks again. */
    ranges: string[];
    /** Shows a run of the page's results. */
    onShowRun: (id: string) => void;
  }

  let { workspace, admin, ranges, onShowRun }: Props = $props();

  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  const uid = $props.id();

  let schedules = $state<Schedule[] | null>(null);
  let loadError = $state('');
  let error = $state('');
  let busy = $state(false);

  /** The schedule being edited; null for a new one. */
  let editing = $state<Schedule | null>(null);
  let formOpen = $state(false);
  let cidr = $state('');
  let frequency = $state<Frequency>('daily');
  let weekday = $state(1);
  let time = $state('02:00');
  let formError = $state('');

  const check = $derived(cidr.trim() ? checkScan(cidr, ranges) : null);

  const skipText: Record<Exclude<SkipReason, ''>, string> = {
    outside_ranges: 'Skipped: the range is no longer allowed',
    busy: 'Skipped: another scan held the workspace for 30 minutes',
    missed: 'Skipped: the server or app was not running at the time',
    limit: 'Skipped: the daily limit of scheduled runs was reached',
    too_large: 'Skipped: the range is too large',
    no_addresses: 'Skipped: the range holds no address that may be scanned',
    error: 'Skipped: the server could not start it',
  };

  function stateText(s: Schedule) {
    if (s.paused) return s.pauseReason === 'creator_revoked' ? 'Paused: its creator is no longer a workspace admin' : 'Paused';
    if (s.blocked) return 'Blocked: the range is no longer allowed';
    return s.lastSkip ? skipText[s.lastSkip] : 'Active';
  }

  /** Changes on every load; a late answer for an earlier workspace is dropped. */
  let gen = 0;

  async function load() {
    const at = ++gen;
    const ws = workspace;
    const res = await listSchedules(api, ws);
    if (at !== gen) return;
    if (res.ok) {
      schedules = res.data;
      loadError = '';
    } else loadError = errorText(res);
  }

  $effect(() => {
    void workspace;
    schedules = null;
    formOpen = false;
    error = '';
    void load();
  });

  function openForm(s: Schedule | null) {
    editing = s;
    formError = '';
    if (s) {
      const l = toLocal(s.time, s.weekday) ?? { time: s.time, weekday: s.weekday };
      [cidr, frequency, weekday, time] = [s.cidr, s.frequency, l.weekday, l.time];
    } else [cidr, frequency, weekday, time] = ['', 'daily', 1, '02:00'];
    formOpen = true;
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !check?.ok) return;
    const u = toUtc(time, weekday);
    if (!u) {
      formError = 'Enter a time such as 02:30.';
      return;
    }
    const input = { cidr: check.cidr, frequency, weekday: frequency === 'weekly' ? u.weekday : 0, time: u.time };
    busy = true;
    formError = '';
    const ws = workspace;
    const res = editing ? await updateSchedule(api, ws, editing.id, input) : await createSchedule(api, ws, input);
    busy = false;
    if (ws !== workspace) return;
    if (!res.ok) {
      formError = errorText(res);
      return;
    }
    formOpen = false;
    await load();
  }

  async function act(s: Schedule, what: 'pause' | 'resume' | 'delete') {
    if (busy) return;
    if (what === 'delete' && !confirm(`Delete the schedule of ${s.cidr}?`)) return;
    busy = true;
    error = '';
    const ws = workspace;
    const res =
      what === 'pause'
        ? await pauseSchedule(api, ws, s.id)
        : what === 'resume'
          ? await resumeSchedule(api, ws, s.id)
          : await deleteSchedule(api, ws, s.id);
    if (ws === workspace) {
      if (!res.ok) error = errorText(res);
      await load();
    }
    busy = false;
  }
</script>

{#snippet when(iso: string | null)}
  {#if iso}<time datetime={iso} title={new Date(iso).toLocaleString()}>{new Date(iso).toLocaleString()} ({relativeTime(new Date(iso))})</time>{/if}
{/snippet}

<section aria-labelledby="{uid}-head">
  <h2 id="{uid}-head" class="heading-2">Scheduled scans</h2>
  <p class="small muted">
    A schedule scans its range daily or weekly, within five minutes of the time set, with the same probes and limits as a
    scan started here. It marks devices that are new or changed since its last complete run and adds nothing to the
    inventory. Times are in your local time; the server keeps them in UTC.
    {#if desktop}In the desktop app, schedules run only while the app is open and unlocked; a time missed is skipped, not caught up.{/if}
  </p>
  {#if loadError}
    <p class="lr-field__error" role="alert">{loadError}</p>
  {:else if !schedules}
    <p class="small muted" role="status">Loading schedules…</p>
  {:else if schedules.length === 0}
    <EmptyState icon={CalendarClock} text="No scan is scheduled in this workspace.">
      {admin ? 'Choose Schedule a scan to repeat one daily or weekly.' : 'A workspace admin schedules scans.'}
    </EmptyState>
  {:else}
    <table class="lr-hosttable">
      <thead>
        <tr>
          <th scope="col">Range</th>
          <th scope="col">When</th>
          <th scope="col">Next run</th>
          <th scope="col">State</th>
          <th scope="col">Last run</th>
          {#if admin}<th scope="col"><span class="lr-visually-hidden">Actions</span></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each schedules as s (s.id)}
          <tr>
            <td class="mono-small">{s.cidr}</td>
            <td>{describeSchedule(s)}</td>
            <td>{#if s.paused}—{:else}{@render when(s.nextRunAt)}{/if}</td>
            <td>{stateText(s)}</td>
            <td>
              {#if s.lastRunId}
                <Button variant="ghost" onclick={() => onShowRun(s.lastRunId)}>
                  Show<span class="lr-visually-hidden">: the last run of {s.cidr}</span>
                </Button>
              {:else}—{/if}
            </td>
            {#if admin}
              <td class="actions">
                <Button variant="ghost" disabled={busy} onclick={() => openForm(s)}>
                  Edit<span class="lr-visually-hidden">: the schedule of {s.cidr}</span>
                </Button>
                {#if s.paused}
                  <Button variant="ghost" disabled={busy} onclick={() => act(s, 'resume')}>
                    Resume<span class="lr-visually-hidden">: the schedule of {s.cidr}</span>
                  </Button>
                {:else}
                  <Button variant="ghost" disabled={busy} onclick={() => act(s, 'pause')}>
                    Pause<span class="lr-visually-hidden">: the schedule of {s.cidr}</span>
                  </Button>
                {/if}
                <Button variant="danger" disabled={busy} onclick={() => act(s, 'delete')}>
                  Delete<span class="lr-visually-hidden">: the schedule of {s.cidr}</span>
                </Button>
              </td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}

  {#if admin && schedules}
    {#if formOpen}
      <form class="form" onsubmit={save} aria-label={editing ? 'Edit schedule' : 'New schedule'}>
        <Input
          label="Range to scan"
          mono
          bind:value={cidr}
          placeholder="10.0.0.0/24"
          autocomplete="off"
          error={check && !check.ok ? check.reason : undefined}
        />
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-freq">Repeat</label>
          <select id="{uid}-freq" class="lr-input" bind:value={frequency}>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </select>
        </div>
        {#if frequency === 'weekly'}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-day">Day</label>
            <select id="{uid}-day" class="lr-input" bind:value={weekday}>
              {#each weekdays as d, i (d)}<option value={i}>{d}</option>{/each}
            </select>
          </div>
        {/if}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-time">Local time</label>
          <input id="{uid}-time" class="lr-input" type="time" required bind:value={time} />
        </div>
        <div class="buttons">
          <Button type="submit" variant="primary" disabled={busy || !check?.ok || !time}>
            {editing ? 'Save schedule' : 'Add schedule'}
          </Button>
          <Button variant="ghost" onclick={() => (formOpen = false)}>Cancel</Button>
        </div>
        {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
        {#if editing}
          <p class="small muted">Saving makes you the admin this schedule acts for.</p>
        {/if}
      </form>
    {:else if schedules.length < maxSchedules}
      <Button onclick={() => openForm(null)} disabled={ranges.length === 0}>Schedule a scan</Button>
    {:else}
      <p class="small muted">A workspace holds at most {maxSchedules} schedules.</p>
    {/if}
  {/if}
</section>

<style>
  section {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }

  .form {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: var(--space-3);
  }

  .buttons {
    display: flex;
    gap: var(--space-2);
    align-self: flex-end;
  }
</style>
