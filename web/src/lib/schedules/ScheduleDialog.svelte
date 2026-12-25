<!--
  Makes a schedule from a preview the user has read, or changes one (R0.17,
  T207). Without a preview only the name, the time and the messages change.
  A preview is used once: after most refusals the user previews again. The
  server checks everything again; this dialog is a guard for people.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { escapeControls } from '../runs/text';
  import { defaultForm, formOf, specOf, weekdays } from '../servertools/cron-form';
  import { allowedHosts, allowHosts, explain, saveSchedule, type Schedule } from './api';

  interface Host {
    hostId: string;
    hostName: string;
    address: string;
    port: number;
  }

  interface Props {
    workspace: string;
    /** What the schedule will run; null keeps what it runs. */
    preview: { previewId: string; hosts: Host[]; prod: boolean; destructive: boolean } | null;
    /** The command or steps, shown with a preview. */
    command?: string;
    /** The schedule to change; null makes one. */
    replace?: { id: string; name: string; cron: string; once: string; zone: string; notify: boolean; prod: boolean; destructive?: boolean; state?: string; reason?: string } | null;
    admin: boolean;
    /** The preview is used up, saved or not. */
    onUsed?: () => void;
    onSaved: (s: Schedule) => void;
    onClose: () => void;
  }

  let { workspace, preview, command = '', replace = null, admin, onUsed, onSaved, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  const zones: string[] = (Intl as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone') ?? [];

  type Every = 'once' | 'daily' | 'weekdays' | 'weekly' | 'monthly' | 'cron';

  // The dialog belongs to what it was opened with.
  // svelte-ignore state_referenced_locally
  const run = preview;
  // svelte-ignore state_referenced_locally
  const old = replace;
  const form = old && !old.once ? formOf(old.cron) : defaultForm();
  const workdays = (d: number[]) => d.join(',') === '1,2,3,4,5';
  const first: Every = old?.once
    ? 'once'
    : !form
    ? 'cron'
    : form.every === 'daily' || form.every === 'monthly'
      ? form.every
      : form.every === 'weekly' && workdays(form.days)
        ? 'weekdays'
        : form.every === 'weekly' && form.days.length === 1
          ? 'weekly'
          : 'cron';

  const two = (n: number) => String(n).padStart(2, '0');

  let name = $state(old?.name ?? '');
  let every = $state<Every>(first);
  /** Tomorrow on this computer's calendar. */
  const tomorrow = () => {
    const d = new Date();
    d.setDate(d.getDate() + 1);
    return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
  };
  let date = $state(old?.once ? old.once.slice(0, 10) : tomorrow());
  let at = $state(old?.once ? old.once.slice(11) : form ? `${two(form.hour)}:${two(form.minute)}` : '04:00');
  let weekday = $state(String(form?.days[0] ?? 1));
  let day = $state(String(form?.day ?? 1));
  let line = $state(old?.cron || '0 4 * * *');
  let zone = $state(old?.zone ?? (Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'));
  let tell = $state(old?.notify ?? true);
  let typed = $state('');
  let destroys = $state(false);
  let pending = $state(false);
  let used = $state(false);
  let error = $state('');
  let explained = $state<{ words: string; next: string[] } | null>(null);
  let timeError = $state('');
  let allowed = $state<Set<string> | null>(null);
  /** Hosts the server named when it refused. */
  let refused = $state<string[]>([]);
  let allowing = $state(false);

  const prod = !!run?.prod || !!old?.prod;
  // Without a preview only where saving turns one on again that Lumarack turned off.
  const destructive = run ? run.destructive : !!old?.destructive && (old.state === 'stopped' || (old.state === 'paused' && !!old.reason));

  const once = $derived.by(() => {
    if (every !== 'once' || !/^\d{4}-\d\d-\d\d$/.test(date)) return '';
    const m = /^\d\d:\d\d/.exec(at);
    return m ? `${date}T${m[0]}` : '';
  });

  const cron = $derived.by(() => {
    if (every === 'once') return '';
    if (every === 'cron') return line.trim();
    const m = /^(\d\d):(\d\d)/.exec(at);
    if (!m) return '';
    const f = { ...defaultForm(), hour: Number(m[1]), minute: Number(m[2]) };
    if (every === 'daily') return specOf({ ...f, every: 'daily' });
    if (every === 'weekdays') return specOf({ ...f, every: 'weekly', days: [1, 2, 3, 4, 5] });
    if (every === 'weekly') return specOf({ ...f, every: 'weekly', days: [Number(weekday)] });
    return specOf({ ...f, every: 'monthly', day: Number(day) });
  });

  const missing = $derived(run && allowed ? run.hosts.filter((h) => !allowed!.has(h.hostId)) : []);
  const notAllowed = $derived(missing.length ? missing.map((h) => h.hostName) : refused);
  const ready = $derived(
    !used && name.trim() !== '' && (cron !== '' || once !== '') && !timeError && missing.length === 0 && (!prod || typed === 'prod') && (!destructive || destroys),
  );

  let asked = 0;
  $effect(() => {
    const [time, z] = [{ cron, once }, zone.trim()];
    const n = ++asked;
    explained = null;
    timeError = '';
    if (!(time.cron || time.once) || !z) return;
    const timer = setTimeout(async () => {
      const res = await explain(api, workspace, time, z);
      if (n !== asked) return;
      if (res.ok) explained = res.data;
      else timeError = errorText(res);
    }, 250);
    return () => clearTimeout(timer);
  });

  async function loadAllowed() {
    if (!run) return;
    const res = await allowedHosts(api, workspace);
    // Who may not read the list learns it from the server's refusal.
    if (res.ok) allowed = new Set(res.data.map((h) => h.id));
  }

  async function allow() {
    if (!run) return;
    const names = new Set(notAllowed);
    const ids = missing.length ? missing.map((h) => h.hostId) : run.hosts.filter((h) => names.has(h.hostName)).map((h) => h.hostId);
    if (!ids.length) return;
    allowing = true;
    error = '';
    const res = await allowHosts(api, workspace, ids, true);
    allowing = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    refused = [];
    await loadAllowed();
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !ready) return;
    pending = true;
    error = '';
    refused = [];
    const res = await saveSchedule(api, workspace, old?.id ?? null, {
      previewId: run?.previewId ?? '',
      name: name.trim(),
      cron,
      once,
      zone: zone.trim(),
      notify: tell,
      confirm: { environment: prod ? typed : '', destructive: destructive && destroys },
    });
    pending = false;
    if (res.ok) {
      if (run) onUsed?.();
      onSaved(res.data as Schedule);
      return;
    }
    error = res.code === 'host_not_allowed' ? 'A workspace admin must allow schedules on these hosts first.' : errorText(res);
    refused = res.hosts;
    // The server checks the time and the name before it uses the preview up.
    if (run && !['invalid', 'invalid_time', 'past', 'too_often'].includes(res.code ?? '')) {
      used = true;
      onUsed?.();
    }
  }

  void loadAllowed();
</script>

<Dialog title={old ? `Change schedule ${old.name}` : 'Schedule this'} onClose={() => !pending && onClose()} wide>
  <form class="lr-dialog__form" onsubmit={save} novalidate>
    <ul class="lr-dialog__body rules">
      <li>The schedule runs with your rights and stops when you lose them.</li>
      <li>It runs exactly this command on exactly these hosts. If the hosts, their addresses, keys or logins, or the runbook change, it stops until you confirm it again.</li>
      <li>{every === 'once' ? 'If Lumarack is closed or locked at that time, it does not run later by itself: it is shown as missed.' : 'Missed times are not made up. It runs at most every 15 minutes.'}</li>
      <li>It has no sudo password.</li>
    </ul>
    {#if run}
      <pre class="mono-small command" aria-label="What it runs">{escapeControls(command)}</pre>
      <ul class="lr-dialog__list hosts" aria-label="Hosts it runs on">
        {#each run.hosts as h (h.hostId)}<li class="mono-small">{h.hostName} <span class="muted">{h.address}{h.port ? `:${h.port}` : ''}</span></li>{/each}
      </ul>
    {/if}
    <Input label="Name" bind:value={name} maxlength={128} autocomplete="off" />
    <div class="lr-formrow">
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-every">When</label>
        <select id="{uid}-every" class="lr-input" bind:value={every}>
          <option value="once">Once</option>
          <option value="daily">Every day</option>
          <option value="weekdays">On weekdays</option>
          <option value="weekly">Weekly</option>
          <option value="monthly">Monthly</option>
          <option value="cron">A cron line</option>
        </select>
      </div>
      {#if every === 'once'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-date">Date</label>
          <input id="{uid}-date" class="lr-input" type="date" required bind:value={date} />
        </div>
      {:else if every === 'weekly'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-weekday">Day of the week</label>
          <select id="{uid}-weekday" class="lr-input" bind:value={weekday}>
            {#each weekdays as w, i (w)}<option value={String(i)}>{w}</option>{/each}
          </select>
        </div>
      {:else if every === 'monthly'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-day">Day of the month</label>
          <input id="{uid}-day" class="lr-input" type="number" min="1" max="31" bind:value={day} />
        </div>
      {/if}
      {#if every === 'cron'}
        <Input label="Cron line" help="Minute, hour, day, month, weekday." mono bind:value={line} autocomplete="off" spellcheck={false} />
      {:else}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-at">Time</label>
          <input id="{uid}-at" class="lr-input" type="time" bind:value={at} />
        </div>
      {/if}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-zone">Time zone</label>
        <input id="{uid}-zone" class="lr-input" list="{uid}-zones" autocomplete="off" spellcheck="false" bind:value={zone} />
        <datalist id="{uid}-zones">{#each zones as z (z)}<option value={z}></option>{/each}</datalist>
      </div>
    </div>
    {#if timeError}<p class="lr-field__error" role="alert">{timeError}</p>{/if}
    {#if explained}
      <div class="small" role="status">
        <p>{explained.words}{every === 'once' ? ', in the time of ' + zone.trim() + '.' : '. The next times:'}</p>
        {#if every !== 'once'}
        <ul>
          {#each explained.next as t (t)}<li class="mono-small">{t.slice(0, 16).replace('T', ' ')}</li>{/each}
        </ul>
        {/if}
      </div>
    {/if}
    <label class="choice small"><input type="checkbox" bind:checked={tell} /> Tell the alert channels when a run fails</label>
    {#if prod}
      <p class="lr-dialog__body">A host is in <EnvironmentTag environment="prod" />.</p>
      <Input label="Type prod to confirm" help="Type prod exactly." mono autocomplete="off" spellcheck={false} bind:value={typed} />
    {/if}
    {#if destructive}
      <p class="small"><Badge status="crit" label="Destructive" /> The command matches a pattern that can destroy data or stop hosts.</p>
      <label class="choice small"><input type="checkbox" bind:checked={destroys} /> Run the destructive command at these times</label>
    {/if}
    {#if notAllowed.length}
      <div role="alert">
        <p class="lr-field__error">A workspace admin must allow schedules on these hosts first:</p>
        <ul class="lr-dialog__list hosts" aria-label="Hosts not allowed">
          {#each notAllowed as n, i (i)}<li class="mono-small">{n}</li>{/each}
        </ul>
        {#if admin}
          <Button disabled={allowing} onclick={allow}>Allow schedules on {notAllowed.length === 1 ? 'this host' : `these ${notAllowed.length} hosts`}</Button>
        {/if}
      </div>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if used}<p class="small" role="status">The preview is used up. Close this, preview again, and then schedule it.</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>{used ? 'Close' : 'Cancel'}</Button>
      <Button type="submit" variant={prod || destructive ? 'danger' : 'primary'} disabled={pending || !ready}>{old ? 'Save schedule' : 'Create schedule'}</Button>
    </div>
  </form>
</Dialog>

<style>
  .rules,
  ul {
    margin: 0;
    padding-left: var(--space-4);
  }

  p {
    margin: 0;
  }

  .command {
    margin: 0;
    padding: var(--space-3);
    max-height: 12rem;
    overflow: auto;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .hosts {
    max-height: 8rem;
    overflow: auto;
    overflow-wrap: anywhere;
  }

  .choice {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
