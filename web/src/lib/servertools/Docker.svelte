<!-- The host's containers: list, log, start, stop and restart (R0.15). -->
<script lang="ts">
  import CirclePause from '@lucide/svelte/icons/circle-pause';
  import CirclePlay from '@lucide/svelte/icons/circle-play';
  import CircleDashed from '@lucide/svelte/icons/circle-dashed';
  import CircleQuestion from '@lucide/svelte/icons/circle-question-mark';
  import CircleStop from '@lucide/svelte/icons/circle-stop';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount, untrack } from 'svelte';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { byText, nextSort, sorted, type Sort } from '../sort';
  import { changeContainer, containerLogs, failureText, listContainers, type Container, type ContainerState } from './api';
  import ConfirmStep from './ConfirmStep.svelte';
  import { whyNot, type Outcome, type ToolsContext } from './context';
  import LogView from './LogView.svelte';
  import { containerRank } from './order';

  let { ctx, visible }: { ctx: ToolsContext; visible: boolean } = $props();

  const docker = $derived(ctx.overview.docker);
  const usable = $derived(docker.state === 'direct' || docker.state === 'sudo');

  let pending = $state(false);
  let list = $state.raw<Container[] | null>(null);
  let more = $state(false);
  let error = $state('');
  let notice = $state('');
  let loading = $state(false);
  let at = $state('');
  let search = $state('');
  let logsOf = $state<Container | null>(null);
  let change = $state<{ container: Container; action: string; prod: boolean } | null>(null);
  let reading = 0;

  const icons: Record<ContainerState, typeof CirclePlay> = {
    running: CirclePlay,
    paused: CirclePause,
    restarting: RefreshCw,
    exited: CircleStop,
    created: CircleDashed,
    dead: CircleX,
    unknown: CircleQuestion,
  };
  type Column = 'name' | 'image' | 'state' | 'status';
  // What needs a look comes first until the user chooses.
  let sort = $state<Sort<Column>>({ key: 'state', asc: true });
  const sortOf = (key: Column) => (sort.key === key ? sort.asc : undefined);
  const columns: Record<Column, (a: Container, b: Container) => number> = {
    name: (a, b) => byText(a.name, b.name),
    image: (a, b) => byText(a.image, b.image),
    state: (a, b) => containerRank(a) - containerRank(b),
    status: (a, b) => byText(a.status, b.status),
  };
  const verbs: Record<string, string> = { start: 'Start', stop: 'Stop', restart: 'Restart' };
  const actionsOf = (c: Container) =>
    c.state === 'running' || c.state === 'paused' || c.state === 'restarting'
      ? ['stop', 'restart']
      : c.state === 'unknown'
        ? ['start', 'stop', 'restart']
        : ['start'];

  const shown = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const found = (list ?? []).filter((c) => !q || [c.name, c.image, c.state, c.status, c.ports, c.project].some((v) => v.toLowerCase().includes(q)));
    return sorted(found, columns[sort.key], sort.asc, (a, b) => byText(a.project, b.project) || byText(a.name, b.name));
  });

  async function refresh() {
    if (!usable) return;
    const mine = ++reading;
    loading = true;
    error = '';
    const res = await listContainers(ctx.api, ctx.target);
    if (mine !== reading) return;
    loading = false;
    if (!res.ok) {
      error = failureText(res);
      return;
    }
    list = res.data.containers;
    more = res.data.more;
    at = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(new Date());
  }

  async function ask(container: Container, action: string) {
    notice = '';
    const mine = question();
    const prod = await ctx.prod();
    if (mine()) change = { container, action, prod };
  }

  function done(outcome: Outcome) {
    change = null;
    notice = outcome.message;
    void refresh();
  }

  /** Docker through sudo needs root for a change; a login in the docker group does not. */
  const needsRoot = $derived(docker.state === 'sudo');
  const refused = $derived(whyNot(ctx, needsRoot));

  function openLogs(c: Container) {
    if (ctx.openLog) ctx.openLog({ kind: 'container', id: c.id, name: c.name });
    else logsOf = c;
  }

  onMount(() => void refresh());
  // Sudo turned on can make Docker usable.
  $effect(() => {
    if (usable) untrack(() => !list && !loading && void refresh());
  });
</script>

{#if !usable}
  <p class="small">
    {#if docker.podman}
      This host runs Podman, which the server tools do not support.
    {:else if docker.rootless}
      This host runs rootless Docker, which the server tools do not support.
    {:else if docker.state === 'down'}
      Docker is installed, but it is not running: its socket is missing.
    {:else if docker.state === 'denied'}
      Docker is running, but the login may not use it: it is not in the docker group.
      {ctx.root.state === 'ask' ? 'With sudo it can.' : ctx.root.reason}
    {:else}
      Docker was not found on this host.
    {/if}
  </p>
  {#if docker.state === 'denied' && ctx.root.state === 'ask' && ctx.askSudo}
    <div class="st-bar"><Button onclick={ctx.askSudo}>Turn on sudo</Button></div>
  {/if}
{:else if logsOf}
  {@const c = logsOf}
  <div class="st-bar">
    <Button onclick={() => (logsOf = null)}>Back to containers</Button>
    <h3 class="label">Log of {c.name}</h3>
  </div>
  <LogView label="Log of {c.name}" {visible} load={({ lines, after, search }) => containerLogs(ctx.api, ctx.target, { id: c.id, lines, after, search })} />
{:else}
  <div class="st-bar">
    <label class="st-pick">Search <input type="search" class="lr-input" bind:value={search} /></label>
    <Button disabled={loading} onclick={() => void refresh()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
    {#if at}<span class="small st-muted">Read at {at}</span>{/if}
  </div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="st-note small" role="status">{notice}</p>{/if}
  {#if more}<p class="small st-muted">There are more containers than are shown.</p>{/if}
  {#if !list}
    {#if loading}<p class="small st-muted" role="status">Reading the containers…</p>{/if}
  {:else if shown.length === 0}
    <p class="small st-muted">{list.length === 0 ? 'No containers.' : 'No container matches.'}</p>
  {:else}
    <div class="st-cq">
    <table class="lr-hosttable st-table">
      <thead>
        <tr>
          <SortHeader label="Name" asc={sortOf('name')} onSort={() => (sort = nextSort(sort, 'name'))} />
          <SortHeader label="Image" asc={sortOf('image')} onSort={() => (sort = nextSort(sort, 'image'))} />
          <SortHeader label="State" asc={sortOf('state')} onSort={() => (sort = nextSort(sort, 'state'))} />
          <SortHeader label="Status" asc={sortOf('status')} onSort={() => (sort = nextSort(sort, 'status'))} />
          <th scope="col">Ports</th><th scope="col">Project</th><th scope="col"><span class="lr-visually-hidden">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each shown as c (c.id)}
          {@const Icon = icons[c.state]}
          <tr>
            <th scope="row" class="mono-small">{c.name}</th>
            <td data-label="Image" class="mono-small">{c.image}</td>
            <td data-label="State"><span class="st-state st-state--{c.state}"><Icon size={16} aria-hidden="true" />{c.state}</span></td>
            <td data-label="Status">{c.status}</td>
            <td data-label="Ports" class="mono-small">{c.ports}</td>
            <td data-label="Project">{c.project}</td>
            <td class="st-actions">
              <Button aria-label="Logs of {c.name}" onclick={() => openLogs(c)}>Logs</Button>
              {#each actionsOf(c) as a (a)}
                <Button aria-label="{verbs[a]} {c.name}" disabled={refused !== ''} disabledReason={refused} onclick={() => void ask(c, a)}>{verbs[a]}</Button>
              {/each}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    </div>
    {#if refused}<p class="small st-muted">Start, stop and restart are off. {refused}</p>{/if}
  {/if}
{/if}

{#if change}
  {@const { container: c, action, prod } = change}
  <Dialog title="{verbs[action]} container {c.name}?" onClose={() => (change = null)} dirty={false} locked={pending}>
    <ConfirmStep
      {ctx}
      root={needsRoot}
      object="{c.name} ({c.image})"
      command="docker {action} {c.name}{docker.state === 'sudo' ? ', through sudo' : ''}"
      {prod}
      submit="{verbs[action]} container"
      run={(confirm) => changeContainer(ctx.api, ctx.target, c.id, c.name, action, confirm)}
      onDone={done}
      bind:pending
      onCancel={() => (change = null)}
    />
  </Dialog>
{/if}
