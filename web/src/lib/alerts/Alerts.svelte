<!--
  The alerts of a workspace (R0.17), for its admins: whether Lumarack looks at
  hosts by itself, at which, what it tells about, when it keeps quiet and
  where messages go. The server decides every permission.
-->
<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import { refusal, utc } from '../audit/api';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import { pages } from '../pages';
  import { getShell } from '../shell';
  import LeaveGuard from '../totp/LeaveGuard.svelte';
  import TotpNotice from '../totp/Notice.svelte';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import AddTargets from './AddTargets.svelte';
  import {
    chooseTargets,
    getAlerts,
    getProblems,
    kinds,
    levels,
    saveAlerts,
    type Change,
    type Problem,
    type Rules,
    type Settings,
    type Target,
  } from './api';
  import Channels from './Channels.svelte';
  import { endText, kindAbout, kindName, kindNames, levelLabels, pauseText } from './words';

  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  const zones: string[] = (Intl as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone') ?? [];
  const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const leaving = 'Leave without saving your changes to the alerts?';

  interface Form {
    enabled: boolean;
    rules: Record<string, { on: boolean; level: string }>;
    quiet: boolean;
    from: string;
    to: string;
    zone: string;
  }

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let startError = $state('');
  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let saved = $state.raw<Settings | null>(null);
  let form = $state<Form | null>(null);
  /** The form as it was filled, to know whether something changed. */
  let filled = $state('');
  let error = $state('');
  let message = $state('');
  let saving = $state(false);
  let adding = $state(false);
  let problems = $state<Problem[] | null>(null);
  let problemsError = $state('');
  let gen = 0;

  const admin = $derived(!!current && current.role === 'admin' && !current.limited);
  const dirty = $derived(!!form && JSON.stringify(form) !== filled);
  const link = (href: string, extra: Record<string, string> = {}) => `${href}?${new URLSearchParams({ w: current?.id ?? '', ...extra })}`;

  const clock = (minute: number) => `${String(Math.floor(minute / 60)).padStart(2, '0')}:${String(minute % 60).padStart(2, '0')}`;
  function minutes(text: string): number {
    const m = /^(\d\d):(\d\d)/.exec(text);
    return m ? Number(m[1]) * 60 + Number(m[2]) : -1;
  }

  function levelOk(k: (typeof kinds)[number], text: string) {
    const l = levels[k];
    return !l || (/^\d{1,3}$/.test(String(text)) && Number(text) >= l.least && Number(text) <= l.most);
  }

  const quietOk = $derived(!form?.quiet || (minutes(form.from) >= 0 && minutes(form.to) >= 0 && form.from !== form.to));
  const valid = $derived(!!form && quietOk && form.zone.trim() !== '' && kinds.every((k) => levelOk(k, form!.rules[k].level)));

  function formOf(s: Settings): Form {
    const quiet = s.quietFrom >= 0 && s.quietTo >= 0;
    return {
      enabled: s.enabled,
      rules: Object.fromEntries(kinds.map((k) => [k, { on: s.rules[k].on, level: String(s.rules[k].level) }])),
      quiet,
      from: quiet ? clock(s.quietFrom) : '22:00',
      to: quiet ? clock(s.quietTo) : '07:00',
      // Settings nobody saved yet say UTC; the browser's zone is the better start.
      zone: !quiet && (s.zone === 'UTC' || !s.zone) ? browserZone : s.zone,
    };
  }

  function fill(s: Settings) {
    form = formOf(s);
    filled = JSON.stringify(form);
  }

  function changeOf(f: Form): Change {
    return {
      enabled: f.enabled,
      rules: Object.fromEntries(kinds.map((k) => [k, { on: f.rules[k].on, level: levels[k] ? Number(f.rules[k].level) : 0 }])) as Rules,
      quietFrom: f.quiet ? minutes(f.from) : -1,
      quietTo: f.quiet ? minutes(f.to) : -1,
      zone: f.zone.trim(),
    };
  }

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      startError = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces.find((w) => w.role === 'admin' && !w.limited) ?? workspaces[0];
    if (ws) open(ws);
  }

  function open(ws: Workspace) {
    current = ws;
    saved = null;
    form = null;
    problems = null;
    [error, message, problemsError] = ['', '', ''];
    adding = false;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    gen++;
    if (ws.role === 'admin' && !ws.limited) {
      void load(true);
      void loadProblems();
    }
  }

  /** Reads the settings; the form is filled again unless it holds changes. */
  async function load(refill: boolean) {
    if (!current) return;
    const at = gen;
    const res = await getAlerts(api, current.id);
    if (at !== gen) return;
    if (!res.ok) {
      error = refusal(res, 'alerts');
      return;
    }
    const keep = !refill && dirty;
    saved = res.data;
    if (!keep) fill(res.data);
  }

  async function loadProblems() {
    if (!current) return;
    const at = gen;
    const res = await getProblems(api, current.id);
    if (at !== gen) return;
    if (res.ok) problems = res.data;
    else problemsError = errorText(res);
  }

  function pick(event: Event) {
    const select = event.currentTarget as HTMLSelectElement;
    const ws = workspaces.find((w) => w.id === select.value);
    if (!ws) return;
    if (dirty && !window.confirm(leaving)) {
      select.value = current?.id ?? '';
      return;
    }
    open(ws);
  }

  async function send(change: Change, done: string) {
    if (!current || saving) return;
    const at = gen;
    saving = true;
    [error, message] = ['', ''];
    const res = await saveAlerts(api, current.id, change);
    saving = false;
    if (at !== gen) return;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    message = done;
    await load(true);
  }

  function save(event: SubmitEvent) {
    event.preventDefault();
    if (form && valid) void send(changeOf(form), 'Saved. The checks run on behalf of you.');
  }

  /** Saves what is saved again: whoever saves is the one the checks run for. */
  function takeOver() {
    if (!saved) return;
    const { enabled, rules, quietFrom, quietTo, zone } = saved;
    void send({ enabled, rules, quietFrom, quietTo, zone }, 'The checks now run on behalf of you.');
  }

  async function remove(t: Target) {
    if (!current) return;
    const at = gen;
    error = '';
    const res = await chooseTargets(api, current.id, t.hostId ? [t.hostId] : [], t.folderId ? [t.folderId] : [], false);
    if (at !== gen) return;
    if (!res.ok) error = errorText(res);
    await load(false);
  }

  function added() {
    adding = false;
    void load(false);
  }

  void start();
</script>

<main class="alerts lr-page">
  <PageHeader title={pages.alerts.label} icon={pages.alerts.icon} description="Lumarack looks at chosen hosts and tells you when something is wrong.">
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="alerts-workspace">Workspace</label>
        <select id="alerts-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name} ({w.role})</option>{/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{startError}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.alerts.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else if current && !admin}
    <p class="small">
      Only workspace admins set up alerts. <a href={link(pages.overview.href)}>{pages.overview.label}</a> shows what the checks found.
    </p>
  {:else if current}
    <p class="small"><a href={link(pages.overview.href)}>See the state of all hosts</a></p>
    <section class="box" aria-labelledby="alerts-what">
      <h2 class="heading-2" id="alerts-what">What this does</h2>
      <ul class="small">
        <li>Lumarack logs in by itself with the saved login of the chosen hosts, about every 5 minutes.</li>
        <li>It only reads, and never uses sudo.</li>
        <li>It accepts no new host key.</li>
        <li>A refused login is not tried again until the login changes.</li>
        <li>It works only while Lumarack runs and the vault is unlocked.</li>
        {#if desktop}
          <li>This desktop app checks only while it is open and unlocked. For checks at night you need a team server.</li>
        {/if}
      </ul>
    </section>

    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if message}<p class="small" role="status">{message}</p>{/if}

    {#if saved && form}
      {@const s = saved}
      <section aria-labelledby="alerts-owner">
        <h2 class="lr-visually-hidden" id="alerts-owner">Who the checks run for</h2>
        {#if s.pausedReason}
          <p class="box small" role="status">
            {pauseText(s.pausedReason)}
            {#if s.pausedSince}Since <time datetime={s.pausedSince}>{utc(s.pausedSince)}</time>.{/if}
          </p>
        {/if}
        {#if s.owner}
          <p class="small">
            Checks run on behalf of <span class="mono-small">{s.owner}</span>{s.ownerIsYou ? ' (you)' : ''}.
            {#if s.lastRound}Last looked <time datetime={s.lastRound}>{utc(s.lastRound)}</time>.{/if}
          </p>
          {#if !s.ownerIsYou || s.pausedReason === 'owner'}
            <div><Button disabled={saving} onclick={takeOver}>Take over</Button></div>
          {/if}
        {/if}
      </section>

      <section aria-labelledby="alerts-hosts">
        <h2 class="heading-2" id="alerts-hosts">Hosts and folders</h2>
        {#if s.enabled || s.targets.length === 0}
          <p class="small">{s.hosts === 1 ? '1 host is checked' : `${s.hosts.toLocaleString('en-US')} hosts are checked`}. At most 1,000 hosts per workspace.</p>
        {:else}
          <p class="body strong" role="status">Alerts are off, so nothing is checked. Tick “Alerts are on” below and save.</p>
        {/if}
        {#if s.limit}
          <p class="lr-field__error" role="alert">More than 1,000 hosts are chosen. Only the first 1,000 are checked.</p>
        {/if}
        {#if s.targets.length === 0}
          <p class="small muted">No host is chosen yet.</p>
        {:else}
          <ul class="targets" aria-label="Chosen hosts and folders">
            {#each s.targets as t (t.hostId || t.folderId)}
              <li>
                <span class="small muted">{t.folderId ? 'Folder' : 'Host'}</span>
                <span class="mono-small">{t.name}</span>
                <Button variant="ghost" onclick={() => remove(t)}>Remove <span class="lr-visually-hidden">{t.name}</span></Button>
              </li>
            {/each}
          </ul>
        {/if}
        <div><Button onclick={() => (adding = true)}>Add hosts or a folder</Button></div>
      </section>

      <form aria-labelledby="alerts-settings" onsubmit={save} novalidate>
        <h2 class="heading-2" id="alerts-settings">Settings</h2>
        <label class="choice body strong"><input type="checkbox" bind:checked={form.enabled} /> Alerts are on</label>

        <fieldset class="cards">
          <legend class="label">Ready-made alerts</legend>
          {#each kinds as k (k)}
            <div class="card">
              <label class="choice strong small"><input type="checkbox" bind:checked={form.rules[k].on} /> {kindNames[k]}</label>
              <p class="small muted">{kindAbout[k]}</p>
              {#if levels[k]}
                <div class="lr-field">
                  <label class="lr-field__label" for="alerts-level-{k}">{levelLabels[k]}<span class="lr-visually-hidden">: {kindNames[k]}</span></label>
                  <input id="alerts-level-{k}" class="lr-input" inputmode="numeric" bind:value={form.rules[k].level} aria-invalid={!levelOk(k, form.rules[k].level)} />
                  {#if !levelOk(k, form.rules[k].level)}
                    <p class="lr-field__error">Enter {levels[k]!.least} to {levels[k]!.most}.</p>
                  {/if}
                </div>
              {/if}
            </div>
          {/each}
        </fieldset>

        <fieldset>
          <legend class="label">Quiet hours</legend>
          <label class="choice small"><input type="checkbox" bind:checked={form.quiet} /> Hold messages during quiet hours</label>
          <p class="small muted">Messages wait until the end. A problem that was over by then is not told.</p>
          {#if form.quiet}
            <div class="lr-formrow">
              <div class="lr-field">
                <label class="lr-field__label" for="alerts-from">From</label>
                <input id="alerts-from" class="lr-input" type="time" bind:value={form.from} />
              </div>
              <div class="lr-field">
                <label class="lr-field__label" for="alerts-to">To</label>
                <input id="alerts-to" class="lr-input" type="time" bind:value={form.to} />
              </div>
              <div class="lr-field">
                <label class="lr-field__label" for="alerts-zone">Time zone</label>
                <input id="alerts-zone" class="lr-input" list="alerts-zones" autocomplete="off" spellcheck="false" bind:value={form.zone} />
                <datalist id="alerts-zones">{#each zones as z (z)}<option value={z}></option>{/each}</datalist>
              </div>
            </div>
            {#if !quietOk}<p class="lr-field__error" role="alert">Give two different times.</p>{/if}
          {/if}
        </fieldset>

        <p class="small muted">Saving makes the checks run on behalf of you.</p>
        <div><Button type="submit" variant="primary" disabled={saving || !valid || !dirty}>Save alerts</Button></div>
      </form>

      {#key current.id}<Channels workspace={current.id} />{/key}

      <section aria-labelledby="alerts-history">
        <h2 class="heading-2" id="alerts-history">Recent problems</h2>
        {#if problemsError}
          <p class="lr-field__error" role="alert">{problemsError}</p>
        {:else if problems === null}
          <p class="small muted" role="status">Loading the problems…</p>
        {:else if problems.length === 0}
          <p class="small muted">No problem was found yet.</p>
        {:else}
          <div class="scroll">
            <table class="lr-hosttable" aria-label="Recent problems">
              <thead>
                <tr><th scope="col">Host</th><th scope="col">Problem</th><th scope="col">Started</th><th scope="col">Ended</th></tr>
              </thead>
              <tbody>
                {#each problems as p, i (i)}
                  <tr>
                    <td>{#if p.hostId}<a class="mono-small" href={link('/', { host: p.hostId })}>{p.hostName}</a>{:else}{p.hostName}{/if}</td>
                    <td><span class="strong">{kindName(p.kind)}</span>{p.detail ? `: ${p.detail}` : ''}</td>
                    <td class="mono-small">{p.since ? utc(p.since) : '—'}</td>
                    <td class="small">
                      {#if p.until}<span class="mono-small">{utc(p.until)}</span>{p.endReason ? ` · ${endText(p.endReason)}` : ''}{:else}Still open{/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {:else if !error}
      <p class="small muted" role="status">Loading the alerts…</p>
    {/if}
  {/if}
</main>

{#if dirty}<LeaveGuard message={leaving} />{/if}

{#if adding && current}
  <AddTargets workspace={current.id} onDone={added} onClose={() => (adding = false)} />
{/if}

<style>
  .alerts {
    --page-max: 60rem;
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .alerts p,
  h2 {
    margin: 0;
  }

  section,
  form,
  fieldset {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    flex: none;
    min-width: 0;
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
  }

  .box {
    padding: var(--space-3) var(--space-4);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
    background: var(--bg-100);
  }

  .box ul {
    margin: 0;
    padding-left: var(--space-4);
  }

  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(16rem, 100%), 1fr));
    gap: var(--space-3);
  }

  .cards legend {
    margin-bottom: var(--space-3);
  }

  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    background: var(--bg-100);
  }

  .choice {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
  }

  .targets {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 20rem;
    overflow: auto;
  }

  .targets li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .scroll {
    overflow-x: auto;
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .strong {
    font-weight: 600;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
