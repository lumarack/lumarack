<!-- The host's systemd services: list, status, log and changes (R0.15). -->
<script lang="ts">
  import Lock from '@lucide/svelte/icons/lock';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount, untrack } from 'svelte';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { byText, nextSort, sorted, type Sort } from '../sort';
  import { changeService, failureText, listServices, readJournal, serviceStatus, type Service, type ServiceStatus } from './api';
  import ConfirmStep from './ConfirmStep.svelte';
  import { whyNot, type Outcome, type ToolsContext } from './context';
  import { bytes } from './format';
  import LogView from './LogView.svelte';
  import { serviceRank } from './order';

  let { ctx, visible, failedFirst = false }: { ctx: ToolsContext; visible: boolean; failedFirst?: boolean } = $props();

  let pending = $state(false);
  let list = $state.raw<Service[] | null>(null);
  let error = $state('');
  let notice = $state('');
  let loading = $state(false);
  let search = $state('');
  let failedOnly = $state(untrack(() => failedFirst));
  let selected = $state('');
  let status = $state.raw<ServiceStatus | null>(null);
  let statusError = $state('');
  let logs = $state(false);
  let change = $state<{ status: ServiceStatus; action: string; prod: boolean } | null>(null);
  let reading = 0;
  let asking = 0;
  let rowAsked = false;

  const verbs: Record<string, string> = { start: 'Start', stop: 'Stop', restart: 'Restart', enable: 'Enable', disable: 'Disable' };
  /** As the server asks: starting a network, firewall or VPN service can cut the connection too. */
  const risky = (why: string, action: string) => ['stop', 'restart', 'disable'].includes(action) || ['network', 'firewall', 'vpn'].includes(why);
  const refused = $derived(whyNot(ctx, true));
  /** Sudo is asked for: a lock marks what needs it. */
  const locked = $derived(ctx.root.state !== 'ready');

  const actionsOf = (s: ServiceStatus) => [
    ...(s.active === 'active' || s.active === 'reloading' || s.active === 'activating' ? ['stop', 'restart'] : ['start', ...(s.active === 'failed' ? ['restart'] : [])]),
    ...(s.enabled === 'enabled' ? ['disable'] : s.enabled === 'disabled' ? ['enable'] : []),
  ];

  type Column = 'name' | 'state' | 'start';
  // Failed first until the user chooses.
  let sort = $state<Sort<Column>>({ key: 'state', asc: true });
  const sortOf = (key: Column) => (sort.key === key ? sort.asc : undefined);
  const columns: Record<Column, (a: Service, b: Service) => number> = {
    name: (a, b) => byText(a.name, b.name),
    state: (a, b) => serviceRank(a) - serviceRank(b),
    start: (a, b) => byText(a.enabled, b.enabled),
  };

  const shown = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const found = (list ?? []).filter(
      (s) => (!failedOnly || s.active === 'failed') && (!q || s.name.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)),
    );
    return sorted(found, columns[sort.key], sort.asc, columns.name);
  });

  async function refresh() {
    const mine = ++reading;
    loading = true;
    error = '';
    const res = await listServices(ctx.api, ctx.target);
    if (mine !== reading) return;
    loading = false;
    if (res.ok) list = res.data.services;
    else error = failureText(res);
  }

  async function read(name: string) {
    const mine = ++asking;
    statusError = '';
    const res = await serviceStatus(ctx.api, ctx.target, name);
    if (mine !== asking) return;
    if (res.ok) status = res.data;
    else {
      status = null;
      statusError = failureText(res);
    }
  }

  function select(name: string) {
    selected = name;
    status = null;
    logs = false;
    notice = '';
    void read(name);
  }

  function back() {
    asking++;
    selected = '';
    logs = false;
  }

  /** The one action a row offers. */
  const mainAction = (s: Service) => (['active', 'reloading', 'activating'].includes(s.active) ? 'restart' : 'start');

  /** From the list: the status says whether the connection may depend on it. */
  async function askRow(s: Service, action: string) {
    if (rowAsked) return;
    const mine = question();
    rowAsked = true;
    notice = '';
    const res = await serviceStatus(ctx.api, ctx.target, s.name);
    rowAsked = false;
    if (res.ok) await ask(res.data, action, mine);
    else notice = failureText(res);
  }

  function openLogs(name: string) {
    if (ctx.openLog) return ctx.openLog({ kind: 'unit', unit: name });
    select(name);
    logs = true;
  }

  async function ask(s: ServiceStatus, action: string, mine = question()) {
    notice = '';
    const prod = await ctx.prod();
    if (mine()) change = { status: s, action, prod };
  }

  function done(outcome: Outcome) {
    change = null;
    notice = outcome.message;
    void refresh();
    if (selected) void read(selected);
  }

  onMount(() => {
    if (ctx.overview.systemd.available) void refresh();
  });

  const count = (n: number) => (n < 0 ? 'unknown' : String(n));
</script>

{#if !ctx.overview.systemd.available}
  <p class="small">systemd was not found on this host, so its services cannot be listed.</p>
{:else if selected}
  <div class="st-bar">
    <Button onclick={back}>Back to services</Button>
    <h3 class="label">{selected}</h3>
    <Button onclick={() => void read(selected)}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
  </div>
  {#if notice}<p class="st-note small" role="status">{notice}</p>{/if}
  {#if statusError}
    <p class="lr-field__error" role="alert">{statusError}</p>
  {:else if !status}
    <p class="small st-muted" role="status">Reading the status…</p>
  {:else}
    {@const s = status}
    <p class="small">{s.description}</p>
    <dl class="st-facts small">
      <dt>State</dt>
      <dd><span class="st-state st-state--{s.active}">{s.active} ({s.sub})</span>{s.since ? ` since ${s.since}` : ''}</dd>
      <dt>At start</dt>
      <dd>{s.enabled || 'unknown'}</dd>
      <dt>Last result</dt>
      <dd>{s.result}, exit code {count(s.exit)}, restarts {count(s.restarts)}</dd>
      <dt>Process</dt>
      <dd>PID {count(s.pid)}, tasks {count(s.tasks)}, memory {bytes(s.memory)}</dd>
      {#if s.triggeredBy}<dt>Started by</dt><dd class="mono-small">{s.triggeredBy}</dd>{/if}
      <dt>File</dt>
      <dd class="mono-small">{s.file || 'none'}</dd>
      {#if s.names.length > 1}<dt>Names</dt><dd class="mono-small">{s.names.join(' ')}</dd>{/if}
    </dl>
    <div class="st-bar">
      {#if ctx.openLog}
        <Button onclick={() => openLogs(s.name)}>Logs</Button>
      {:else}
        <Button aria-pressed={logs} onclick={() => (logs = !logs)}>Logs</Button>
      {/if}
      {#each actionsOf(s) as a (a)}
        {@render act(verbs[a], '', () => void ask(s, a))}
      {/each}
    </div>
    {#if refused}<p class="small st-muted">Changes are off. {refused}</p>{/if}
  {/if}
  {#if logs}
    {#if ctx.overview.systemd.journal === 'no'}
      <p class="small">This login cannot read the journal.</p>
    {:else}
      {#key selected}
        <LogView label="Log of {selected}" journal {visible} load={(q) => readJournal(ctx.api, ctx.target, { ...q, source: '', unit: selected })} />
      {/key}
    {/if}
  {/if}
{:else}
  <div class="st-bar">
    <label class="st-pick">Search <input type="search" class="lr-input" bind:value={search} /></label>
    <label class="small"><input type="checkbox" bind:checked={failedOnly} /> Failed only</label>
    <Button disabled={loading} onclick={() => void refresh()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
  </div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="st-note small" role="status">{notice}</p>{/if}
  {#if !list}
    {#if loading}<p class="small st-muted" role="status">Reading the services…</p>{/if}
  {:else if shown.length === 0}
    <p class="small st-muted">No service matches.</p>
  {:else}
    <div class="st-cq">
    <table class="lr-hosttable st-table">
      <thead>
        <tr>
          <SortHeader label="Name" asc={sortOf('name')} onSort={() => (sort = nextSort(sort, 'name'))} />
          <th scope="col">Description</th>
          <SortHeader label="State" asc={sortOf('state')} onSort={() => (sort = nextSort(sort, 'state'))} />
          <SortHeader label="At start" asc={sortOf('start')} onSort={() => (sort = nextSort(sort, 'start'))} />
          <th scope="col"><span class="lr-visually-hidden">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each shown as s (s.name)}
          <tr>
            <th scope="row"><button type="button" class="st-link mono-small" onclick={() => select(s.name)}>{s.name}</button></th>
            <td data-label="Description">{s.description}</td>
            <td data-label="State"><span class="st-state st-state--{s.active}">{s.active} ({s.sub})</span></td>
            <td data-label="At start">{s.enabled}</td>
            <td class="st-actions">
              <Button aria-label="Logs of {s.name}" onclick={() => openLogs(s.name)}>Logs</Button>
              {@render act(verbs[mainAction(s)], s.name, () => void askRow(s, mainAction(s)))}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    </div>
    {#if refused}
      <p class="small st-muted">Changes are off. {refused}</p>
    {:else if locked}
      <p class="small st-muted">The lock means that the action needs root and asks for the sudo password. You can look at everything without it.</p>
    {/if}
  {/if}
{/if}

{#snippet act(label: string, of: string, run: () => void)}
  <Button aria-label={of ? `${label} ${of}` : undefined} disabled={refused !== ''} disabledReason={refused} onclick={run}>
    {#snippet icon()}{#if locked}<Lock size={16} aria-hidden="true" />{/if}{/snippet}{label}
  </Button>
{/snippet}

{#if change}
  {@const { status: s, action, prod } = change}
  <Dialog title="{verbs[action]} {s.name}?" onClose={() => (change = null)} dirty={false} locked={pending}>
    <ConfirmStep
      {ctx}
      root
      object={s.name}
      command="systemctl {action} {s.name}{ctx.overview.root === 'root' ? '' : ', through sudo'}"
      {prod}
      critical={risky(s.critical, action) ? s.critical : ''}
      submit="{verbs[action]} service"
      run={(confirm) => changeService(ctx.api, ctx.target, s.name, action, confirm)}
      onDone={done}
      bind:pending
      onCancel={() => (change = null)}
    />
  </Dialog>
{/if}
