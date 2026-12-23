<!--
  Opening Remote Desktop (R0.11, T123-T125). The desktop starts this
  computer's own client; the web downloads an .rdp file. The dialog says what
  is shared, and on a prod host needs the host name typed. The host is read
  again when it opens, so the environment and sharing shown are current.
-->
<script lang="ts">
  import { openServerWeb } from '../team/api';
  import { teamId } from '../team/team';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { getShell } from '../shell';
  import type { Environment } from '../types';
  import { getHost, resolvedSettings, type Endpoint } from '../workspace/api';
  import { downloadRdpFile, rdpClient, rdpLaunch, sharedText } from './remote';

  interface Props {
    workspace: string;
    hostId: string;
    endpointId: string;
    /** A client was started or a file downloaded. */
    onStarted?: () => void;
    onClose: () => void;
  }

  let { workspace, hostId, endpointId, onStarted, onClose }: Props = $props();

  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  // A team window leaves the .rdp file to the server's own web app.
  const team = teamId !== '';

  let target = $state<{ hostName: string; endpoint: Endpoint; environment: Environment | null; jump: boolean } | null>(null);
  /** The desktop's client: '' for none, null while unknown. */
  let client = $state<string | null>(null);
  let error = $state('');
  let done = $state('');
  let typed = $state('');
  let busy = $state(false);

  const address = $derived.by(() => {
    const e = target?.endpoint;
    return e ? (e.address.includes(':') ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`) : '';
  });
  const prod = $derived(target?.environment === 'prod');
  const confirmed = $derived(!prod || (target?.hostName !== '' && typed === target?.hostName));
  const tunnelled = $derived(target?.endpoint.via === 'ssh' || !!target?.jump);
  /** Remmina, Linux's client, does not share drives. */
  const noDrives = $derived(client === 'Remmina' && !!target?.endpoint.share?.drives);
  const shared = $derived(sharedText(noDrives ? { ...target?.endpoint.share, drives: false } : target?.endpoint.share));

  async function load() {
    const [detail, settings, found] = await Promise.all([
      getHost(api, workspace, hostId),
      resolvedSettings(api, workspace, { host: hostId }),
      desktop ? rdpClient(api) : Promise.resolve(null),
    ]);
    if (!detail.ok) {
      error = errorText(detail);
      return;
    }
    if (!settings.ok) {
      error = errorText(settings);
      return;
    }
    const endpoint = detail.data.endpoints.find((e) => e.id === endpointId && e.kind === 'rdp');
    if (!endpoint) {
      error = 'That Remote Desktop endpoint is gone.';
      return;
    }
    if (found && !found.ok) error = errorText(found);
    client = found?.ok ? found.data : '';
    const jump = settings.data.jump_host;
    target = {
      hostName: detail.data.host.name,
      endpoint,
      environment: (settings.data.environment.value as Environment | null) ?? null,
      jump: !!jump.value || !!jump.valueHidden,
    };
  }

  async function start(event: SubmitEvent) {
    event.preventDefault();
    const t = target;
    if (!t || busy || !confirmed) return;
    busy = true;
    error = '';
    done = '';
    if (desktop) {
      const res = await rdpLaunch(api, workspace, hostId, t.endpoint, prod);
      if (res.ok) {
        done = `${res.data.client || 'The Remote Desktop client'} was started.${res.data.tunnelled ? ' It connects through a local tunnel, which ends with it.' : ''}`;
        onStarted?.();
      } else if (res.code === 'changed') await reload();
      else fail(res);
    } else {
      if (team) {
        const opened = await openServerWeb(api);
        busy = false;
        if (opened.ok) done = 'The server’s web app is open in your browser. Download the .rdp file of this host there.';
        else error = errorText(opened);
        return;
      }
      const res = await downloadRdpFile(api, workspace, hostId, endpointId, t.hostName, prod);
      if (res.ok) {
        done = 'The .rdp file was downloaded. Open it with your Remote Desktop client.';
        onStarted?.();
      } else fail(res);
    }
    busy = false;
  }

  /** The endpoint is not what was shown: it is read and shown again, and the user decides anew. */
  async function reload() {
    target = null;
    typed = '';
    error = 'This endpoint changed since you opened it. Check it and start again.';
    await load();
  }

  function fail(res: Parameters<typeof errorText>[0] & { code?: string }) {
    error =
      res.code === 'tunnelled'
        ? 'This target is reached through SSH or a jump host, which an .rdp file cannot do. The desktop app can open it.'
        : errorText(res);
    if (res.code === 'no_client') client = '';
    // The host became prod since the dialog opened.
    if (res.code === 'prod_unconfirmed' && target) target.environment = 'prod';
  }

  void load().catch(() => (error = 'That endpoint cannot be opened.'));
</script>

<Dialog title="Remote Desktop{target ? ` to ${target.hostName}` : ''}" {onClose}>
  <form class="lr-dialog__form" onsubmit={start}>
    {#if target}
      <p class="lr-dialog__body">
        <EnvironmentTag environment={target.environment} />
        <span class="mono-small">{address}</span>
        {#if target.endpoint.username}
          <span class="small">as <span class="mono-small">{target.endpoint.domain ? `${target.endpoint.domain}\\` : ''}{target.endpoint.username}</span></span>
        {/if}
      </p>
      <p class="lr-dialog__body">Windows asks for the password. Lumarack never stores or passes it.</p>
      <p class="lr-dialog__body">
        {shared ? `This computer's ${shared} will be shared with the server.` : 'Nothing of this computer is shared with the server.'}
      </p>
      {#if noDrives}
        <p class="lr-dialog__body">Drives are not shared: Remmina does not support it.</p>
      {/if}
      {#if desktop && tunnelled}
        <p class="lr-dialog__body">
          This goes through SSH or a jump host, so Windows will warn about the certificate name: it connects to a local tunnel
          address. Check that the certificate, and its fingerprint, is the one you expect.
        </p>
      {/if}
      <p class="small">The audit log records that {desktop ? 'a client was started' : 'the file was downloaded'}, not that the session succeeded.</p>
      {#if desktop && client === ''}
        <p class="lr-dialog__body" role="status">
          No Remote Desktop client was found on this computer. Connect with a client of your own to
          <span class="mono-small">{address}</span>{target.endpoint.via === 'ssh' || target.jump ? ' as seen from the host or jump host' : ''}.
        </p>
      {:else if prod}
        <Input
          label="Type the host name to confirm"
          help="Type {target.hostName} exactly."
          mono
          data-transient
          autocomplete="off"
          spellcheck={false}
          bind:value={typed}
        />
      {/if}
    {:else if !error}
      <p class="small" role="status">Loading…</p>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if done}<p class="small" role="status">{done}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>{done ? 'Close' : 'Cancel'}</Button>
      {#if target && !(desktop && client === '')}
        <Button type="submit" variant={prod ? 'danger' : 'primary'} disabled={busy || !confirmed}>
          {desktop ? 'Start Remote Desktop' : team ? 'Open the server’s web app' : 'Download .rdp file'}
        </Button>
      {/if}
    </div>
  </form>
</Dialog>
