<!--
  Waiting updates of a host (R0.16, T198). Looking needs no root. Installing
  shows everything that would change first, runs in a unit of its own on the
  host, and goes on when this page or Lumarack goes away; the page finds it
  again.
-->
<script module lang="ts">
  export const pollMs = 4000;
  export const updateUnit = 'lumarack-update.service';
</script>

<script lang="ts">
  import Lock from '@lucide/svelte/icons/lock';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onDestroy, onMount } from 'svelte';
  import type { ApiResult } from '../api';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { byText, nextSort, sorted, type Sort } from '../sort';
  import {
    failureText,
    installUpdates,
    listUpdates,
    planUpdates,
    readJournal,
    refreshUpdates,
    restartHost,
    type Confirm,
    type Package,
    type Plan,
    type Updates,
  } from '../servertools/api';
  import { attended } from '../servertools/attended';
  import ConfirmStep from '../servertools/ConfirmStep.svelte';
  import { whyNot, type Outcome, type ToolsContext } from '../servertools/context';
  import LogView from '../servertools/LogView.svelte';
  import { relativeTime } from '../time';
  import { managerName } from './attention';
  import type { HostPage } from './host-pages.svelte';

  let { ctx, page, visible }: { ctx: ToolsContext; page: HostPage; visible: boolean } = $props();

  let list = $state.raw<Updates | null>(null);
  let error = $state('');
  let notice = $state('');
  let loading = $state(false);
  let view = $state<'security' | 'all'>('security');
  /** Packages the user took out, by name and version: a newer version is chosen again. */
  let left = $state<Record<string, boolean>>({});
  let planning = $state(false);
  const full = $derived(list?.mode === 'full');
  const patches = $derived(list?.mode === 'patches');
  const security = $derived((list?.packages ?? []).filter((p) => p.security));
  /** Only a system that names its security updates gets the choice. */
  const splits = $derived(list?.hasSecurity !== false);
  type Ask = { prod: boolean } & ({ kind: 'install'; plan: Plan; chosen: Package[] } | { kind: 'refresh' } | { kind: 'restart' });
  let ask = $state.raw<Ask | null>(null);
  let removals = $state(false);
  /** Why apt cannot install the choice by itself. */
  let conflicts = $state.raw<string[]>([]);
  let pending = $state(false);
  let showLog = $state(false);
  let reading = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const keyOf = (p: Package) => `${p.name}=${p.new}`;
  const shown = $derived(view === 'security' && splits ? security : (list?.packages ?? []));
  const chosen = $derived(full ? shown : shown.filter((p) => !left[keyOf(p)]));
  const running = $derived(list?.run.state === 'running');
  const refused = $derived(whyNot(ctx, true));
  const locked = $derived(ctx.root.state !== 'ready');
  const cannotInstall = $derived(
    refused || (list && !list.canInstall ? 'An installation from here needs systemd on the host.' : list?.broken ? 'Finish the interrupted installation first.' : running ? 'An update is running.' : ''),
  );

  async function load(fresh = false) {
    const mine = ++reading;
    clearTimeout(timer);
    loading = true;
    const was = running;
    const res = await listUpdates(ctx.api, ctx.target, fresh);
    if (mine !== reading) return;
    loading = false;
    if (res.ok) {
      const first = !list;
      list = res.data;
      error = '';
      if (first && !res.data.packages.some((p) => p.security)) view = 'all';
      page.notes = { ...page.notes, updates: res.data.packages.length ? String(res.data.packages.length) : '' };
      if (was && res.data.run.state !== 'running') notice = res.data.run.state === 'failed' ? '' : 'The host is done.';
    } else error = failureText(res);
    if (running) poll();
  }
  /** Asks again while somebody looks; the host goes on without. */
  function poll() {
    timer = setTimeout(() => (visible && attended() ? void load() : poll()), pollMs);
  }
  onMount(() => void load());
  onDestroy(() => {
    reading++;
    clearTimeout(timer);
  });

  async function install() {
    if (planning || !chosen.length || sudoFirst('This package manager works out what would change only as root.')) return;
    planning = true;
    notice = error = '';
    conflicts = [];
    const packages = chosen;
    const mine = question();
    const [plan, prod] = await Promise.all([planUpdates(ctx.api, ctx.target, full ? [] : choices(packages)), ctx.prod()]);
    planning = false;
    if (!plan.ok) {
      error = failureText(plan);
      return;
    }
    if (!plan.data.hash) {
      conflicts = plan.data.conflicts;
      return;
    }
    if (!mine()) return;
    removals = false;
    ask = { kind: 'install', plan: plan.data, chosen: packages, prod };
  }
  /** Asks for sudo where even the plan needs root; the user then clicks again. */
  function sudoFirst(why: string): boolean {
    if (!list?.rootPlan || ctx.root.state === 'ready') return false;
    notice = `${why} Turn on sudo first, then try again.`;
    ctx.askSudo?.();
    return true;
  }
  function look() {
    if (list?.manager !== 'pacman') return void begin('refresh');
    if (sudoFirst('Looking for new updates needs root here.')) return;
    notice = '';
    void load(true);
  }
  async function begin(kind: 'refresh' | 'restart') {
    notice = '';
    const mine = question();
    const prod = await ctx.prod();
    if (mine()) ask = { kind, prod };
  }

  /** The host's order until a header is chosen; it changes what is shown, not what is asked for. */
  let sort = $state<Sort<'name' | 'security'> | null>(null);
  const sortOf = (key: 'name' | 'security') => (sort?.key === key ? sort.asc : undefined);
  const byName = (a: Package, b: Package) => byText(a.name, b.name);
  const rows = $derived(
    sort ? sorted(shown, sort.key === 'name' ? byName : (a, b) => Number(b.security) - Number(a.security), sort.asc, byName) : shown,
  );

  const choices = (ps: Package[]) => ps.map((p) => ({ name: p.name, version: p.new }));

  function run(confirm: Confirm): Promise<ApiResult<unknown>> {
    const a = ask!;
    if (a.kind === 'install') return installUpdates(ctx.api, ctx.target, full ? [] : choices(a.chosen), a.plan.hash, removals, confirm);
    return a.kind === 'refresh' ? refreshUpdates(ctx.api, ctx.target, confirm) : restartHost(ctx.api, ctx.target, confirm);
  }

  function done(outcome: Outcome) {
    const kind = ask?.kind;
    ask = null;
    if (kind === 'restart') {
      notice = outcome.kind === 'ok' && !outcome.message ? 'The server is restarting. It is usually back in a few minutes: then choose Refresh.' : outcome.message || 'The server may be restarting.';
      return;
    }
    notice = outcome.message;
    if (outcome.kind !== 'ok') return void load();
    showLog = true;
    void load();
  }

  const installWords: Record<string, string> = { dnf: 'dnf upgrade', zypper: 'zypper', pacman: 'pacman -Su, with exactly the package lists shown here' };
  const upgrades = (p: Plan) => p.packages.filter((x) => x.old && x.new);
  const added = (p: Plan) => p.packages.filter((x) => !x.old);
  const removed = (p: Plan) => p.packages.filter((x) => !x.new);
  const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
  const needsRestart = $derived(list?.restart === 'yes');
</script>

{#snippet rootIcon()}{#if locked}<Lock size={16} aria-hidden="true" />{/if}{/snippet}

<div class="st-bar">
  <h2 class="heading-2 grow">Updates</h2>
  <Button disabled={loading} onclick={() => void load()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
  {#if list?.supported}
    <Button disabled={cannotInstall !== ''} disabledReason={cannotInstall} icon={rootIcon} onclick={look}>Look for new updates</Button>
    <Button
      variant="primary"
      disabled={cannotInstall !== '' || chosen.length === 0 || planning}
      disabledReason={cannotInstall || (chosen.length === 0 ? 'Choose a package first.' : 'Asking the host…')}
      icon={rootIcon}
      onclick={() => void install()}>{planning ? 'Asking the host…' : full ? 'Update everything' : `Install ${count(chosen.length, patches ? 'patch' : 'update', patches ? 'patches' : 'updates')}`}</Button
    >
  {/if}
</div>
{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{#if notice}<p class="st-note small" role="status">{notice}</p>{/if}
{#if conflicts.length}
  <div class="st-note run" role="alert">
    <p><strong>These updates cannot be installed on their own:</strong> they need other packages to change, too. Nothing was started. {managerName(list?.manager ?? '')} says:</p>
    <ul class="names mono-small">{#each conflicts as c, i (i)}<li>{c}</li>{/each}</ul>
    {#if view === 'security' || chosen.length < (list?.packages.length ?? 0)}
      <div><Button onclick={() => ((view = 'all'), (left = {}), (conflicts = []))}>Choose all updates</Button></div>
    {/if}
  </div>
{/if}

{#if !list}
  {#if loading}<p class="small st-muted" role="status">Asking the host what is waiting…</p>{/if}
{:else if !list.supported}
  <p class="body">
    {list.manager === 'none' ? 'No known package manager was found on this host.' : `This host uses ${managerName(list.manager)}.`} Updates are supported
    for apt, dnf, zypper and pacman, not yet for others. Use a terminal.
  </p>
{:else}
  {@const l = list}
  {#if needsRestart}
    <div class="st-note st-bar">
      <p class="grow"><strong>This server needs a restart</strong> to finish earlier updates{l.restartFor.length ? ` (${l.restartFor.join(', ')})` : ''}.</p>
      <Button disabled={refused !== '' || running} disabledReason={refused || 'An update is running.'} icon={rootIcon} onclick={() => void begin('restart')}>Restart server</Button>
    </div>
  {/if}
  {#if l.broken}
    <p class="st-note" role="alert">
      An earlier installation was interrupted. Finish it in a terminal: <span class="mono-small">sudo dpkg --configure -a</span>
    </p>
  {/if}
  {#if l.run.state}
    <section class="st-note run" aria-label="Last update from Lumarack">
      <p role="status">
        {#if l.run.state === 'running'}
          <strong>{l.run.kind === 'refresh' ? 'The host is refreshing its package list.' : 'The host is installing updates.'}</strong>
          It goes on when you leave this page or close Lumarack.
        {:else if l.run.state === 'failed'}
          <strong>{l.run.kind === 'refresh' ? 'Refreshing the package list failed.' : 'The last installation failed.'}</strong>
          {l.run.error}{l.run.exit > 0 ? ` Exit code ${l.run.exit}.` : ''} The log says why.
        {:else}
          {#if l.run.kind === 'refresh'}The package list was refreshed{:else if l.run.packages}The last installation from Lumarack changed {count(l.run.packages, 'package')}{:else}The
            last installation from Lumarack is done{/if}, finished {l.run.ended} (the server's time).
          {#if l.run.again}<strong>The package manager updated itself first.</strong> Install again for the rest.{/if}
        {/if}
      </p>
      <div><Button aria-expanded={showLog} onclick={() => (showLog = !showLog)}>{showLog ? 'Hide log' : 'Show log'}</Button></div>
      {#if showLog}
        {#if ctx.overview.systemd.journal === 'own' || ctx.overview.systemd.journal === 'no'}
          <p class="small st-muted">This login cannot read the log without sudo.</p>
          {#if ctx.askSudo && ctx.root.state === 'ask'}<div><Button onclick={ctx.askSudo}>Turn on sudo</Button></div>{/if}
        {:else}
          <LogView label="Log of the update" journal live={l.run.state === 'running'} {visible} load={(q) => readJournal(ctx.api, ctx.target, { ...q, source: '', unit: updateUnit })} />
        {/if}
      {/if}
    </section>
  {/if}
  {#if l.configFiles?.length}
    <details class="st-note">
      <summary>{count(l.configFiles.length, 'configuration file')} to compare after updates</summary>
      <p class="small st-muted">.rpmnew, .pacnew: yours stayed, the new version lies beside it. .rpmsave, .pacsave: yours was replaced, and this is the old one.</p>
      <ul class="names mono-small">{#each l.configFiles as f (f)}<li>{f}</li>{/each}</ul>
    </details>
  {/if}
  {#if full}
    <p class="small st-muted">
      This is a rolling release: it is always updated as a whole. Single packages would break it, so Lumarack offers none.
      {#if l.manager === 'pacman'}Arch asks you to read its news before an update: archlinux.org/news. pacman does not say which updates are for security.{/if}
    </p>
  {/if}
  <div class="st-bar" role="group" aria-label="Which updates">
    {#if splits}<Button aria-pressed={view === 'security'} onclick={() => (view = 'security')}>Security {security.length}</Button>
    <Button aria-pressed={view === 'all'} onclick={() => (view = 'all')}>All {l.packages.length}</Button>{:else}<strong>{count(l.packages.length, 'update')}</strong>{/if}
    <span class="small st-muted">
      {l.listed ? `Package list from ${relativeTime(new Date(l.listed))}` : 'The age of the package list is not known'}{#if l.restart === 'unknown'}. This
        system does not say whether it needs a restart{/if}
    </span>
  </div>
  {#if shown.length}
    <div class="st-cq">
      <table class="lr-hosttable st-table">
        <thead><tr>
          <SortHeader label={patches ? 'Patch' : 'Package'} asc={sortOf('name')} onSort={() => (sort = nextSort(sort, 'name'))}>
            {#snippet lead()}
              {#if !full}<input
                type="checkbox"
                aria-label="Choose every package shown"
                checked={chosen.length === shown.length}
                indeterminate={chosen.length > 0 && chosen.length < shown.length}
                onchange={(e) => (left = { ...left, ...Object.fromEntries(shown.map((p) => [keyOf(p), !e.currentTarget.checked])) })}
              />{/if}
            {/snippet}
          </SortHeader>
          <th scope="col">Installed</th><th scope="col">New</th>
          <SortHeader label="Why" asc={sortOf('security')} onSort={() => (sort = nextSort(sort, 'security'))} />
        </tr></thead>
        <tbody>
          {#each rows as p (keyOf(p))}
            <tr>
              <th scope="row">
                <label class="st-pick">
                  {#if !full}<input type="checkbox" checked={!left[keyOf(p)]} onchange={(e) => (left[keyOf(p)] = !e.currentTarget.checked)} />{/if}
                  <span class="mono-small">{p.name}</span>
                </label>
              </th>
              <td data-label="Installed" class="mono-small st-muted">{p.old}</td>
              <td data-label="New" class="mono-small">{p.new}</td>
              <td data-label="Why"><span class="st-state"><span class="st-dot" class:st-dot--warn={p.security} aria-hidden="true"></span>{p.security ? 'Security' : splits ? 'Other update' : 'Update'}</span>{#if patches}<span class="small st-muted"> {p.origin}</span>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="st-muted">{l.known === false ? l.manager === 'apt-get' ? 'apt could not work out the updates. In a terminal, “sudo apt-get check” says why.' : 'The host has no package list that this login can read. Look for new updates first.' : view === 'security' && splits && l.packages.length ? 'No security updates are waiting in this list.' : 'No updates are waiting in this list.'}</p>
  {/if}
  {#if refused}
    <p class="small st-muted">Installing is off. {refused}</p>
  {:else if locked}
    <p class="small st-muted">The lock means that the action needs root and asks for the sudo password.</p>
  {/if}
{/if}

{#snippet names(title: string, ps: Package[])}
  {#if ps.length}
    <details open={ps.length <= 8}>
      <summary>{title}</summary>
      <ul class="names mono-small">
        {#each ps as p (p.name)}<li>{p.name} {p.old && p.new ? `${p.old} → ${p.new}` : p.new || p.old}</li>{/each}
      </ul>
    </details>
  {/if}
{/snippet}

{#if ask}
  {@const a = ask}
  {@const title = a.kind === 'install' ? full ? 'Update everything?' : `Install ${count(a.chosen.length, 'update')}?` : a.kind === 'refresh' ? 'Look for new updates?' : 'Restart the server?'}
  <Dialog {title} onClose={() => (ask = null)} dirty={false} locked={pending} wide={a.kind === 'install'}>
    <ConfirmStep
      {ctx}
      root
      object={a.kind === 'install' ? `${count(a.plan.packages.length, 'package')} in all` : a.kind === 'refresh' ? 'the list of available packages' : 'the whole server'}
      command={a.kind === 'install'
        ? `${installWords[list?.manager ?? ''] ?? 'apt-get install'}, in a systemd unit on the host. ${list?.manager === 'dnf' ? 'Most configuration files you changed stay; the page lists those that were replaced. A signing key that a repository names is accepted.' : 'Configuration files you changed stay as they are.'}`
        : a.kind === 'refresh'
          ? `${list?.manager === 'dnf' ? 'dnf makecache' : list?.manager === 'zypper' ? 'zypper refresh' : 'apt-get update'}, in a systemd unit on the host`
          : 'systemctl reboot'}
      prod={a.prod}
      critical={a.kind === 'restart' ? 'restart' : ''}
      complete={a.kind !== 'install' || removed(a.plan).length === 0 || removals}
      submit={a.kind === 'install' ? 'Install' : a.kind === 'refresh' ? 'Look for updates' : 'Restart server'}
      {run}
      onDone={done}
      bind:pending
      onCancel={() => (ask = null)}
    >
      {#if a.kind === 'install'}
        <div class="plan small">
          {@render names(`${count(upgrades(a.plan).length, 'package')} updated`, upgrades(a.plan))}
          {@render names(`${count(added(a.plan).length, 'new package')} installed with them`, added(a.plan))}
          {#if removed(a.plan).length}
            <div class="lr-dialog__notice" role="note">
              {@render names(`${count(removed(a.plan).length, 'package')} removed`, removed(a.plan))}
              <label><input type="checkbox" bind:checked={removals} /> Remove {removed(a.plan).length === 1 ? 'this package' : 'these packages'}</label>
            </div>
          {/if}
          <p class="st-muted">Services that belong to these packages may restart for a moment. Others go on with the old version until they restart.</p>
        </div>
      {/if}
    </ConfirmStep>
  </Dialog>
{/if}

<style>
  .grow {
    flex: 1;
    min-width: 0;
  }

  h2,
  p {
    margin: 0;
  }

  h2.grow {
    flex-basis: 12rem;
  }

  .run,
  .plan {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .names {
    margin: 0;
    padding-left: var(--space-4);
    max-height: 14rem;
    overflow-y: auto;
    overflow-wrap: anywhere;
  }
</style>
