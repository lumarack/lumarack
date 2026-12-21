<!--
  Serial console picker (T10.5b2, desktop only): choose a port, its line
  settings and, best, the host it is cabled to. A prod host needs its name
  typed exactly before Open is enabled; only then does the socket carry
  confirm=prod. Port IDs are opaque and good until the next listing, so the
  port is known by its label, which is also the key of what is remembered
  (settings, host, and the port's detail at the time, to notice a cable that
  now leads elsewhere). Every server answer is checked again and shown as text.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { errorText, type Api } from '../api';
  import { getHost } from '../workspace/api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
    import {
    bauds,
    dataBitsList,
    defaultSettings,
    flowLabels,
    flows,
    getSerialPrefs,
    listPorts,
    maxSavedPorts,
    parities,
    parityLabels,
    putSerialPrefs,
    stopBitsList,
    tieState,
    type PickHost,
    type SavedPorts,
    type SerialChoice,
    type SerialPort,
    type SerialSettings,
  } from './serial';

  interface Props {
    api: Api;
    workspace: string;
    /** The workspace's hosts, for the tie; complete is false when any part could not be read. */
    loadHosts: () => Promise<{ hosts: PickHost[]; complete: boolean }>;
    /** saveError is '' or why the remembered settings could not be saved; the port opens anyway. */
    onOpen: (choice: SerialChoice, saveError: string) => void;
    onClose: () => void;
  }

  let { api, workspace, loadHosts, onOpen, onClose }: Props = $props();

  let phase = $state<'loading' | 'ready' | 'unsupported' | 'failed'>('loading');
  let failure = $state('');
  let ports = $state<SerialPort[]>([]);
  let hosts = $state<PickHost[]>([]);
  let hostsState = $state<'loading' | 'complete' | 'partial'>('loading');
  /** A saved tie's host that the list did not hold, read by its ID: found, gone, or not checkable. */
  let lookup = $state<{ id: string; state: 'busy' | 'found' | 'gone' | 'error'; host?: PickHost } | null>(null);
  /** Read once per open. null: they could not be read, so nothing is written back over them. */
  let saved = $state<SavedPorts | null>(null);
  let prefs = $state<'loading' | 'ok' | 'failed'>('loading');

  let label = $state('');
  let settings = $state<SerialSettings>({ ...defaultSettings });
  let hostId = $state('');
  let typed = $state('');
  let remember = $state(true);
  let busy = $state(false);
  let fullNotice = $state('');

  const port = $derived(ports.find((p) => p.label === label));
  const host = $derived(
    hosts.find((h) => h.id === hostId) ?? (lookup?.id === hostId && lookup.state === 'found' ? (lookup.host ?? null) : null),
  );
  const shown = $derived(host && !hosts.some((h) => h.id === host.id) ? [...hosts, host] : hosts);
  /** A tie is chosen or saved but its host is not known (yet): Open waits, and never writes '' for it. */
  const tieUnknown = $derived(hostId !== '' && !host);
  const tieProblem = $derived(
    tieUnknown && lookup?.id === hostId && (lookup.state === 'gone' || lookup.state === 'error')
      ? lookup.state === 'gone'
        ? 'The host this port was tied to is not there any more. Pick a host, or choose No host.'
        : 'The host this port was tied to could not be checked. Pick a host, or choose No host.'
      : '',
  );
  /** Names that can point at another adapter after a replug (no stable by-id name). */
  const unstableName = $derived(!!port && /(^|\/)tty(USB|ACM|S)\d+$|^COM\d+$/i.test(port.label));
  const tie = $derived(port ? tieState(saved?.get(port.label), port) : 'none');
  const prod = $derived(host?.environment === 'prod');
  const confirmed = $derived(!prod || (host!.name !== '' && typed === host!.name));
  // Not before the remembered ports are read: saving replaces them all.
  const canOpen = $derived(!!port && !busy && confirmed && prefs !== 'loading' && !tieUnknown);

  async function refresh() {
    phase = 'loading';
    failure = '';
    const res = await listPorts(api, workspace);
    if (res.ok) {
      ports = res.ports;
      phase = 'ready';
      // The ids changed; the port is the same by its label, or gone.
      if (!ports.some((p) => p.label === label)) label = '';
      else if (port && tieState(saved?.get(label), port) === 'changed') {
        // The cable leads elsewhere now: no host until the user picks one again.
        hostId = '';
        typed = '';
      }
    } else {
      ports = [];
      label = '';
      failure = res.message;
      phase = res.unsupported ? 'unsupported' : 'failed';
    }
  }

  /** Takes the remembered settings and tie of a port; a changed link starts without a host. */
  function choose(p: SerialPort) {
    label = p.label;
    typed = '';
    fullNotice = '';
    const s = saved?.get(p.label);
    settings = { ...(s?.settings ?? defaultSettings) };
    hostId = s && tieState(s, p) === 'same' ? s.host : '';
  }

  onMount(() => {
    void refresh();
    void getSerialPrefs(api, workspace).then((res) => {
      if (res.ok) {
        saved = res.data;
        prefs = 'ok';
      } else {
        prefs = 'failed';
        remember = false;
      }
    });
    void loadHosts()
      .then((h) => {
        hosts = h.hosts;
        hostsState = h.complete ? 'complete' : 'partial';
      })
      .catch(() => (hostsState = 'partial'));
  });

  // A tied host the list does not hold (still loading, a later page, or gone): ask the server by ID.
  $effect(() => {
    const id = hostId;
    if (id === '' || hostsState === 'loading' || hosts.some((h) => h.id === id) || lookup?.id === id) return;
    lookup = { id, state: 'busy' };
    void getHost(api, workspace, id)
      .then((res) => {
        if (lookup?.id !== id) return;
        lookup = res.ok
          ? { id, state: 'found', host: { id, name: res.data.host.name, environment: res.data.host.environment } }
          : { id, state: res.status === 404 ? 'gone' : 'error' };
      })
      .catch(() => {
        if (lookup?.id === id) lookup = { id, state: 'error' };
      });
  });

  async function open(event: SubmitEvent) {
    event.preventDefault();
    const p = port;
    if (!p || !canOpen) return;
    const choice: SerialChoice = { port: p, settings: { ...settings }, host, confirmProd: prod && confirmed };
    let saveError = '';
    if (remember && saved) {
      const next: SavedPorts = new Map(saved);
      if (!next.has(p.label) && next.size >= maxSavedPorts) {
        fullNotice = `Settings are remembered for ${maxSavedPorts} ports already. Turn off Remember to open this port without saving it.`;
        return;
      }
      next.set(p.label, { settings: choice.settings, host: host?.id ?? '', target: p.detail });
      busy = true;
      const res = await putSerialPrefs(api, workspace, next);
      busy = false;
      if (!res.ok) saveError = `The settings for ${p.label} could not be remembered: ${errorText(res)}`;
    }
    onOpen(choice, saveError);
  }
</script>

<Dialog title="Open serial console" wide {onClose}>
  <form class="lr-dialog__form" onsubmit={open}>
    {#if phase === 'loading'}
      <p class="lr-dialog__body" role="status">Looking for serial ports…</p>
    {:else if phase === 'unsupported'}
      <p class="lr-dialog__body" role="status">{failure}</p>
    {:else if phase === 'failed'}
      <p class="lr-field__error" role="alert">{failure}</p>
    {:else if ports.length === 0}
      <p class="lr-dialog__body" role="status">No serial ports found. Connect a USB serial adapter, then refresh.</p>
    {/if}

    {#if phase !== 'unsupported'}
      <fieldset class="ports">
        <legend class="lr-field__label">Port</legend>
        {#each ports as p (p.label)}
          <label class="port">
            <input type="radio" name="serial-port" value={p.label} checked={label === p.label} onchange={() => choose(p)} />
            <span class="port-text">
              <span class="mono-small">{p.label}</span>
              {#if p.detail}<span class="small muted">{p.detail}</span>{/if}
            </span>
          </label>
        {/each}
      </fieldset>
      <div class="row">
        <Button onclick={() => void refresh()} disabled={phase === 'loading'}>Refresh</Button>
      </div>
      {#if prefs === 'failed'}
        <p class="small muted" role="status">Remembered settings could not be read. This port will not be remembered.</p>
      {/if}

      {#if port}
        {#if tie === 'changed'}
          <p class="lr-dialog__notice" role="alert">This port's cable link now points somewhere else. Check the host before opening.</p>
        {/if}

        <div class="grid">
          <div class="lr-field">
            <label class="lr-field__label" for="serial-baud">Baud rate</label>
            <select id="serial-baud" class="lr-input" bind:value={settings.baud}>
              {#each bauds as b (b)}<option value={b}>{b}</option>{/each}
            </select>
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="serial-bits">Data bits</label>
            <select id="serial-bits" class="lr-input" bind:value={settings.data_bits}>
              {#each dataBitsList as b (b)}<option value={b}>{b}</option>{/each}
            </select>
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="serial-parity">Parity</label>
            <select id="serial-parity" class="lr-input" bind:value={settings.parity}>
              {#each parities as p (p)}<option value={p}>{parityLabels[p]}</option>{/each}
            </select>
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="serial-stop">Stop bits</label>
            <select id="serial-stop" class="lr-input" bind:value={settings.stop_bits}>
              {#each stopBitsList as b (b)}<option value={b}>{b}</option>{/each}
            </select>
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="serial-flow">Flow control</label>
            <select id="serial-flow" class="lr-input" bind:value={settings.flow}>
              {#each flows as f (f)}<option value={f}>{flowLabels[f]}</option>{/each}
            </select>
          </div>
        </div>

        <div class="lr-field">
          <label class="lr-field__label" for="serial-host">Host this port is cabled to</label>
          <select id="serial-host" class="lr-input" bind:value={hostId} onchange={() => (typed = '')}>
            <option value="">No host (serial only)</option>
            {#if tieUnknown}<option value={hostId} disabled>(saved host, checking…)</option>{/if}
            {#each shown as h (h.id)}<option value={h.id}>{h.name} ({h.environment ?? 'no env'})</option>{/each}
          </select>
          <p class="lr-field__help">
            Tying a host is recommended: a port without a host gets no prod confirmation and no prod recording policy.
          </p>
          {#if hostsState === 'partial'}
            <p class="small muted" role="status">Some hosts could not be listed. A saved host is still looked up by its ID.</p>
          {/if}
          {#if tieProblem}<p class="lr-field__error" role="alert">{tieProblem}</p>{/if}
          {#if hostId !== '' && unstableName}
            <p class="lr-dialog__notice" role="note">
              The name {port?.label} can move to another adapter when cables are replugged. Check the host at each open.
            </p>
          {/if}
          <p class="row">
            {#if host}
              <span class="small">{host.name}</span>
              <EnvironmentTag environment={host.environment} />
            {:else}
              <Badge status="warn" label="Serial" />
              <span class="small">No host: the environment is not checked.</span>
            {/if}
          </p>
        </div>

        {#if prod && host}
          <Input
            label="Type the host name to confirm"
            help="{host.name} is a prod host. Type {host.name} exactly."
            mono
            autocomplete="off"
            spellcheck={false}
            bind:value={typed}
          />
        {/if}

        <label class="check">
          <input type="checkbox" bind:checked={remember} disabled={saved === null} /> Remember these settings and the host for this port
        </label>
        {#if fullNotice}<p class="lr-field__error" role="alert">{fullNotice}</p>{/if}
      {/if}
    {/if}

    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button type="submit" variant={prod ? 'danger' : 'primary'} disabled={!canOpen}>Open</Button>
    </div>
  </form>
</Dialog>

<style>
  .ports {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: var(--space-2);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    max-height: 12rem;
    overflow-y: auto;
  }

  .port {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-1);
  }

  .port-text {
    display: flex;
    flex-direction: column;
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: 0;
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr));
    gap: var(--space-3);
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
