<!--
  What a workspace decides for its members (R0.16): the recording policy
  (T8.D3), Telnet (T9.7), the server tools (R0.15), sudo (T195) and what may
  be done through a BMC (T219). Admins
  change them; others see what they may see. The server decides every
  permission.
-->
<script lang="ts">
  import { tick } from 'svelte';
  import { replaceState } from '$app/navigation';
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import Button from '../components/Button.svelte';
  import { pages } from '../pages';
  import { errorText, getApi } from '../api';
  import { getPolicy, modes, modeText, setPolicy, type Mode, type Policy } from '../recordings/api';
  import PolicyChoice from '../servertools/PolicyChoice.svelte';
  import SudoHosts from '../servertools/SudoHosts.svelte';
  import TotpNotice from '../totp/Notice.svelte';
  import { getBmcActions, getTelnetPolicy, listWorkspaces, setBmcActions, setTelnetPolicy, type TelnetMode, type Workspace } from '../workspace/api';

  const api = getApi();
  const sections = ['recording', 'telnet', 'server-tools', 'sudo', 'bmc'];

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');

  let policy = $state<Policy | null>(null);
  let policyError = $state('');
  /** The server refused the policy reads: a folder-scoped member (T10.1) cannot see workspace-wide policy. */
  let policyHidden = $state(false);
  let telnetHidden = $state(false);
  let mode = $state<Mode>('off');
  let retention = $state('90');
  let saving = $state(false);
  let saved = $state('');

  /** The Telnet policy (T9.7): as the server last said, and the admin's choice. */
  let telnet = $state<TelnetMode | null>(null);
  let telnetMode = $state<TelnetMode>('off');
  let telnetError = $state('');
  let telnetSaving = $state(false);
  let telnetSaved = $state('');

  /** BMC power actions and virtual media (T219): as the server last said, and the admin's choice. */
  let bmc = $state<boolean | null>(null);
  let bmcOn = $state<'on' | 'off'>('off');
  let bmcError = $state('');
  let bmcSaving = $state(false);
  let bmcSaved = $state('');
  let bmcHidden = $state(false);

  /** Changes on every workspace switch; a late answer for another one is dropped. */
  let gen = 0;
  /** The section the address names is shown once, when the page first has its content. */
  let revealed = false;

  const admin = $derived(current?.role === 'admin');

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws);
  }

  async function open(ws: Workspace) {
    const at = ++gen;
    current = ws;
    policy = null;
    telnet = null;
    bmc = null;
    [policyError, saved, telnetError, telnetSaved, bmcError, bmcSaved] = ['', '', '', '', '', ''];
    policyHidden = telnetHidden = bmcHidden = false;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    const [p, tp, ba] = await Promise.all([getPolicy(api, ws.id), getTelnetPolicy(api, ws.id), getBmcActions(api, ws.id)]);
    if (at !== gen) return;
    if (ba.ok) {
      bmc = ba.data;
      bmcOn = ba.data ? 'on' : 'off';
    } else if (ba.status === 403) bmcHidden = true;
    else bmcError = errorText(ba);
    if (tp.ok) {
      telnet = tp.data;
      telnetMode = tp.data;
    } else if (tp.status === 403) telnetHidden = true;
    else telnetError = errorText(tp);
    if (p.ok) {
      policy = p.data;
      mode = p.data.mode;
      retention = String(p.data.retentionDays);
    } else if (p.status === 403) policyHidden = true;
    else policyError = errorText(p);
    if (!revealed) await reveal();
  }

  /** `#sudo` and the like: scrolls to the section and focuses it. */
  async function reveal() {
    revealed = true;
    const id = location.hash.slice(1);
    if (!sections.includes(id)) return;
    await tick();
    const section = document.getElementById(id);
    section?.scrollIntoView?.({ block: 'start' });
    section?.focus({ preventScroll: true });
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  const retentionOk = $derived(/^\d{1,4}$/.test(retention) && Number(retention) >= 1 && Number(retention) <= 3650);

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (!current || saving || !retentionOk) return;
    const at = gen;
    saving = true;
    saved = '';
    const res = await setPolicy(api, current.id, { mode, retentionDays: Number(retention) });
    saving = false;
    if (at !== gen) return;
    if (res.ok) {
      policy = res.data;
      policyError = '';
      saved = 'Saved. It applies to terminals opened from now on.';
    } else policyError = errorText(res);
  }

  async function saveTelnet(event: SubmitEvent) {
    event.preventDefault();
    if (!current || telnetSaving) return;
    const at = gen;
    telnetSaving = true;
    telnetSaved = '';
    const res = await setTelnetPolicy(api, current.id, telnetMode);
    telnetSaving = false;
    if (at !== gen) return;
    if (res.ok) {
      telnet = res.data;
      telnetError = '';
      telnetSaved = res.data === 'on' ? 'Saved. Telnet is on in this workspace.' : 'Saved. Telnet is off: Telnet terminals are refused.';
    } else telnetError = errorText(res);
  }

  async function saveBmc(event: SubmitEvent) {
    event.preventDefault();
    if (!current || bmcSaving) return;
    const at = gen;
    bmcSaving = true;
    bmcSaved = '';
    const res = await setBmcActions(api, current.id, bmcOn === 'on');
    bmcSaving = false;
    if (at !== gen) return;
    if (res.ok) {
      bmc = res.data;
      bmcError = '';
      bmcSaved = `Saved. They are ${res.data ? 'on' : 'off'} where no folder or host says otherwise.`;
    } else bmcError = errorText(res);
  }

  void start();
</script>

<main class="workspace-settings lr-page">
  <PageHeader
    title={pages.workspaceSettings.label}
    icon={pages.workspaceSettings.icon}
    description="What this workspace records, and what its members may do."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="wss-workspace">Workspace</label>
        <select id="wss-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}
            <option value={w.id}>{w.name} ({w.role})</option>
          {/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.workspaceSettings.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else}
    {#if current && (admin || current.runFleet)}
      <nav class="small" aria-label="Alerts and schedules">
        {#if admin && !current.limited}<a href="{pages.alerts.href}?{new URLSearchParams({ w: current.id })}">Alerts and channels</a>{/if}
        {#if current.runFleet}<a href="{pages.schedules.href}?{new URLSearchParams({ w: current.id })}">Schedules</a>{/if}
      </nav>
    {/if}

    <section class="card" id="recording" tabindex="-1" aria-labelledby="recording-title">
      <h2 class="heading-2" id="recording-title">Recording policy</h2>
      {#if policyError}
        <p class="lr-field__error" role="alert">{policyError}</p>
      {/if}
      {#if policyHidden}
        <p class="small muted">Recording policy applies to the whole workspace and is shown to members with workspace-wide access.</p>
      {/if}
      {#if policy && admin}
        <form class="policy" onsubmit={save}>
          <fieldset>
            <legend class="small">Record terminals</legend>
            {#each modes as m (m)}
              <label class="choice small"><input type="radio" name="mode" value={m} bind:group={mode} /> {modeText[m]}</label>
            {/each}
          </fieldset>
          <div class="lr-field">
            <label class="lr-field__label" for="rec-retention">Keep recordings for (days)</label>
            <input id="rec-retention" class="lr-input" inputmode="numeric" bind:value={retention} aria-invalid={!retentionOk} />
            {#if !retentionOk}<p class="lr-field__error">Enter 1 to 3650 days.</p>{/if}
          </div>
          <p class="small muted">
            What appears on the screen is recorded, not the keys pressed. Recordings are encrypted with the vault, and
            every playback and download is audited. Users see a Recording label on recorded terminals.
          </p>
          <div><Button type="submit" variant="primary" disabled={saving || !retentionOk}>Save policy</Button></div>
          {#if saved}<p class="small" role="status">{saved}</p>{/if}
        </form>
      {:else if policy}
        <p class="small">{modeText[policy.mode]} Recordings are kept for {policy.retentionDays} days.</p>
        <p class="small muted">Only workspace admins change this. You can play back your own recordings.</p>
      {/if}
    </section>

    <section class="card" id="telnet" tabindex="-1" aria-labelledby="telnet-title">
      <h2 class="heading-2" id="telnet-title">Telnet</h2>
      <p class="small muted">
        Telnet is unencrypted and has no device identity. When on, workspace admins can add Telnet targets and members
        with connect can open them. Lumarack never sends a stored credential over Telnet.
      </p>
      {#if telnetError}
        <p class="lr-field__error" role="alert">{telnetError}</p>
      {/if}
      {#if telnetHidden}
        <p class="small muted">The Telnet setting applies to the whole workspace and is shown to members with workspace-wide access.</p>
      {/if}
      {#if telnet && admin}
        <form class="policy" onsubmit={saveTelnet}>
          <fieldset>
            <legend class="small">Telnet in this workspace</legend>
            <label class="choice small"><input type="radio" name="telnet" value="off" bind:group={telnetMode} /> Off</label>
            <label class="choice small"><input type="radio" name="telnet" value="on" bind:group={telnetMode} /> On</label>
          </fieldset>
          <div><Button type="submit" variant="primary" disabled={telnetSaving}>Save Telnet setting</Button></div>
          {#if telnetSaved}<p class="small" role="status">{telnetSaved}</p>{/if}
        </form>
      {:else if telnet}
        <p class="small">Telnet is {telnet} in this workspace. Only workspace admins change this.</p>
      {/if}
    </section>

    <section class="card" id="server-tools" tabindex="-1" aria-labelledby="tools-title">
      <h2 class="heading-2" id="tools-title">Server tools</h2>
      <p class="small muted">
        Docker, services, cron and logs of Linux hosts over SSH, for members with connect. View only shows them; view and change also lets
        those members start, stop and edit.
      </p>
      {#if current}
        {#key current.id}<PolicyChoice workspace={current.id} {admin} />{/key}
      {/if}
    </section>

    <section class="card" id="sudo" tabindex="-1" aria-labelledby="sudo-title">
      <h2 class="heading-2" id="sudo-title">Sudo</h2>
      {#if current}
        {#key current.id}<SudoHosts workspace={current.id} {admin} />{/key}
      {/if}
    </section>

    <section class="card" id="bmc" tabindex="-1" aria-labelledby="bmc-title">
      <h2 class="heading-2" id="bmc-title">BMC power actions and virtual media</h2>
      <p class="small muted">
        When on, members with the power right can switch servers on and off through their BMC, and mount images. This applies to every host
        for which neither the host nor its folder sets something else. To turn them on for single servers only, leave this off and set it in
        the settings of the host or folder.
      </p>
      {#if bmcError}<p class="lr-field__error" role="alert">{bmcError}</p>{/if}
      {#if bmcHidden}
        <p class="small muted">This setting applies to the whole workspace and is shown to members with workspace-wide access.</p>
      {/if}
      {#if bmc !== null && admin}
        <form class="policy" onsubmit={saveBmc}>
          <fieldset>
            <legend class="small">In this workspace</legend>
            <label class="choice small"><input type="radio" name="bmc" value="off" bind:group={bmcOn} /> Off</label>
            <label class="choice small"><input type="radio" name="bmc" value="on" bind:group={bmcOn} /> On</label>
          </fieldset>
          <div><Button type="submit" variant="primary" disabled={bmcSaving}>Save BMC setting</Button></div>
          {#if bmcSaved}<p class="small" role="status">{bmcSaved}</p>{/if}
        </form>
      {:else if bmc !== null}
        <p class="small">They are {bmc ? 'on' : 'off'} in this workspace. Only workspace admins change this.</p>
      {/if}
    </section>
  {/if}
</main>

<style>
  .workspace-settings {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .workspace-settings p {
    margin: 0;
  }

  nav {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-4);
    flex: none;
  }

  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-width: 40rem;
    /* Sections keep their height; the page scrolls. */
    flex: none;
  }

  .card h2 {
    margin: 0;
  }

  .policy {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  legend {
    color: var(--ink-200);
    margin-bottom: var(--space-1);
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
