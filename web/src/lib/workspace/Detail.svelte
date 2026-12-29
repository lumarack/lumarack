<!--
  The detail of the selected host or folder: endpoints, settings with where
  each value comes from (as the server resolved it), and tags. Operators and
  admins edit them; viewers only read. Credential profiles appear by name
  only. Every write is checked by the server, whose message is shown.
-->
<script module lang="ts">
  /** A form of the panel that the tree's row menu asks for. */
  export type HostForm = 'endpoints' | 'ssh-settings' | 'install-key';
</script>

<script lang="ts">
  import { byHostName } from '../sort';
  import Activity from '@lucide/svelte/icons/activity';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import Wrench from '@lucide/svelte/icons/wrench';
  import Star from '@lucide/svelte/icons/star';
  import Copy from '@lucide/svelte/icons/copy';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import AppWindow from '@lucide/svelte/icons/app-window';
  import ScreenShare from '@lucide/svelte/icons/screen-share';
  import { isRemoteKind, sharedText } from '../remote/remote';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import { tick, untrack } from 'svelte';
  import Trash from '@lucide/svelte/icons/trash-2';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';
  import {
    canEdit,
    createEndpoint,
    deleteEndpoint,
    getHost,
    getSettings,
    listProfileNames,
    putSettings,
    setHostIcon,
    setHostNotes,
    setHostTags,
    settingKeys,
    testConnection,
    updateEndpoint,
    type Endpoint,
    type EndpointInput,
    type EndpointKind,
    type HostDetail,
    type OwnSettings,
    type ProfileName,
    type Settings,
    type TelnetMode,
    type TelnetTarget,
    type Workspace,
  } from './api';
  import { linesOf, settingLabels, sourceText, valueText, type Subject } from './detail';
  import InstallKeyDialog from '../credentials/InstallKeyDialog.svelte';
  import LoginDialog from '../credentials/LoginDialog.svelte';
  import type { Kind } from '../credentials/api';
  import EndpointDialog from './EndpointDialog.svelte';
  import HostIcon from './HostIcon.svelte';
  import { hostIcon } from './host-icons';
  import IconPicker from './IconPicker.svelte';
  import AddressNotice from '../credentials/AddressNotice.svelte';
  import HostKey from './HostKey.svelte';
  import PortForwards from './PortForwards.svelte';
  import { getShell } from '../shell';
  import BmcAccess from './BmcAccess.svelte';
  import ConsoleLock from './ConsoleLock.svelte';
  import RedfishStatus from './RedfishStatus.svelte';
  import TLSPin from './TLSPin.svelte';
  import SettingsDialog from './SettingsDialog.svelte';
  import TelnetTargets from './TelnetTargets.svelte';
  import { folderKey, type Row, type TreeModel } from './tree-model.svelte';

  interface Props {
    model: TreeModel;
    workspace: Workspace;
    /** A host or folder row; the panel is created again for another one. */
    row: Row;
    /** Opens the tree's rename dialog for the row. */
    onRename: (row: Row) => void;
    /** Copies the host; only for roles that edit. */
    onDuplicate?: () => void;
    /** Whether the host is one of the user's favourites, and the toggle for it. */
    favorite?: boolean;
    onFavorite?: () => void;
    /** Something the tree shows (environment) may have changed. */
    onChanged: () => void;
    /** Opens a terminal on an SSH endpoint; only for roles with connect. */
    onOpenTerminal?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** Opens the files (SFTP) of an SSH endpoint; only for roles with connect. */
    onOpenFiles?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** Opens the host's server tools over an SSH endpoint (R0.15). */
    onOpenTools?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** Opens the host's own page (R0.16); only for roles with connect. */
    onOpenPage?: () => void;
    /** Opens a BMC or HTTPS endpoint's panel; only for roles with connect. */
    onOpenPanel?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** Opens a card's own address, without Lumarack. */
    onOpenDirect?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** Opens a VNC screen or Remote Desktop (R0.11); only for roles with connect. */
    onOpenRemote?: (endpoint: Endpoint, environment: Environment | null) => void;
    /** The host's endpoints and resolved environment, each time they load or change. */
    onEndpoints?: (hostId: string, endpoints: Endpoint[], environment: Environment | null) => void;
    /** An endpoint whose host key or certificate section takes the focus once loaded. */
    focusEndpoint?: string | null;
    /** Opens the Add endpoint dialog once loaded, for a role that edits. */
    addEndpoint?: boolean;
    onAddEndpointShown?: () => void;
    /** A form to open once the host is loaded, for a role that edits. */
    form?: HostForm | null;
    onFormShown?: () => void;
    /** Opens the fleet status table of a folder (T5.2b). */
    onFleet?: () => void;
    /** Reads the workspace's Redfish status list again, after a power action (T5.2c). */
    onRedfishChanged?: () => void;
    /** The workspace's Telnet policy (T9.7); null while unknown. */
    telnetPolicy?: TelnetMode | null;
    /** Opens a Telnet pane on a target; only for roles with connect (T9.7). */
    onOpenTelnet?: (target: TelnetTarget, environment: Environment | null) => void;
    /** The host's Telnet targets, each time they load or change. */
    onTelnetTargets?: (hostId: string, targets: TelnetTarget[]) => void;
    /** The page is on screen. */
    visible?: boolean;
  }

  let {
    visible = true,
    model,
    workspace,
    row,
    onRename,
    onDuplicate,
    favorite = false,
    onFavorite,
    onChanged,
    onOpenTerminal,
    onOpenFiles,
    onOpenTools,
    onOpenPage,
    onOpenPanel,
    onOpenDirect,
    onOpenRemote,
    onEndpoints,
    focusEndpoint = null,
    addEndpoint = false,
    onAddEndpointShown,
    form = null,
    onFormShown,
    onFleet,
    onRedfishChanged,
    telnetPolicy = null,
    onOpenTelnet,
    onTelnetTargets,
  }: Props = $props();

  /** Port forwarding is desktop-only (T8.D2). */
  const desktop = getShell()?.desktop?.() ?? false;

  type Open =
    | { kind: 'icon' }
    | { kind: 'notes' }
    | { kind: 'tags' }
    | { kind: 'settings' }
    | { kind: 'endpoint'; endpoint: Endpoint | null }
    | { kind: 'delete-endpoint'; endpoint: Endpoint }
    | { kind: 'login'; of: Kind; endpointId?: string; refused?: boolean }
    | { kind: 'install-key' };

  const api = getApi();
  const subject: Subject = $derived(row.kind === 'host' ? { host: row.host!.id } : { folder: row.folder!.id });
  const thing = $derived('host' in subject ? 'host' : 'folder');
  const editable = $derived(canEdit(workspace.role));
  const isAdmin = $derived(workspace.role === 'admin');

  /** Changing a login takes a right only workspace-wide admins hold (T45). */
  const canLogins = $derived(isAdmin && !workspace.limited);

  let host = $state<HostDetail | null>(null);
  let settings = $state<Settings | null>(null);
  let loadError = $state('');
  let open = $state<Open | null>(null);
  /** Leaving the page: nothing typed stays behind on a hidden one. */
  export function closeDialogs() {
    open = null;
  }
  let busy = $state(false);
  let formError = $state('');
  /** The settings dialog opens at the SSH keys. */
  let atSsh = $state(false);
  let atActions = $state(false);
  let endpointsSection = $state<HTMLElement>();
  let text = $state('');
  let profiles = $state<ProfileName[] | null>(null);
  let profilesError = $state('');
  let loginMessage = $state('');

  const hostName = (id: string) => model.hostName(id);
  const environment = $derived(
    (settings?.resolved.environment.value as Environment | null | undefined) ?? row.host?.environment ?? null,
  );
  const parent = $derived(row.kind === 'host' ? (host?.host.folderId ?? row.host!.folderId) : row.folder!.parentId);
  const where = $derived.by(() => {
    if (parent) return `in ${model.pathOf(parent).join(' / ')}`;
    return row.kind === 'host' ? 'outside any folder' : 'at the top level';
  });

  /** The folder's host count from the loaded tree; the tree loads a folder's hosts when it is opened. */
  const hostCount = $derived.by(() => {
    if (row.kind !== 'folder') return '';
    const list = model.lists[folderKey(row.folder!.id)];
    if (!list || list.state !== 'ready') return 'Open the folder in the tree to count its hosts.';
    const n = list.hosts.length;
    const more = list.next ? ' or more' : '';
    return `${n}${more} host${n === 1 && !more ? '' : 's'} directly in this folder`;
  });

  /** Hosts a jump host can be chosen from: every host the tree has loaded. */
  const loadedHosts = $derived.by(() => {
    const seen = new Map<string, string>();
    for (const list of Object.values(model.lists)) for (const h of list.hosts) seen.set(h.id, h.name);
    return [...seen].map(([id, name]) => ({ id, name })).sort((a, b) => byHostName(a.name, b.name));
  });

  async function load() {
    loadError = '';
    const ws = workspace.id;
    const s = subject;
    const [h, st] = await Promise.all([
      'host' in s ? getHost(api, ws, s.host) : Promise.resolve(null),
      getSettings(api, ws, s),
    ]);
    if (h && !h.ok) {
      loadError = errorText(h);
      return;
    }
    if (!st.ok) {
      loadError = errorText(st);
      return;
    }
    host = h?.ok ? h.data : null;
    settings = st.data;
    // A VNC endpoint names its login by ID only.
    if (host?.endpoints.some((e) => e.credential)) void loadProfiles();
  }

  /** The logins the host's endpoints use: what each is and where it comes from. */
  const logins = $derived.by(() => {
    const out: { of: Kind; label: string; name: string; from: string; endpointId?: string }[] = [];
    if (!host || !settings) return out;
    for (const of of ['ssh', 'bmc'] as const) {
      const key = `${of}_credential_profile` as const;
      const r = settings.resolved[key];
      if (!host.endpoints.some((e) => e.kind === of)) continue;
      out.push({ of, label: of.toUpperCase(), name: r.value ? valueText(key, r, hostName) : 'None stored', from: r.value ? sourceText(r, subject) : '' });
    }
    const vnc = host.endpoints.filter((e) => e.kind === 'vnc');
    for (const e of vnc) {
      const name = e.credential ? (profiles?.find((p) => p.id === e.credential)?.name ?? 'A stored password') : 'None stored';
      out.push({ of: 'vnc', label: vnc.length > 1 ? `VNC ${addr(e)}` : 'VNC', name, from: '', endpointId: e.id });
    }
    return out;
  });

  async function loginSaved(message: string) {
    open = null;
    loginMessage = message;
    await load();
    onChanged();
  }

  /** From the key installation: the panel's own host key section of that endpoint. */
  async function showKeyOf(endpointId: string) {
    open = null;
    await tick();
    document.getElementById(`hostkey-${endpointId}`)?.focus();
  }

  function begin(o: Open) {
    atSsh = false;
    atActions = false;
    formError = '';
    open = o;
    if (o.kind === 'icon') text = host?.host.icon ?? '';
    if (o.kind === 'notes') text = host?.host.notes ?? '';
    if (o.kind === 'tags') text = host?.host.ownTags.join('\n') ?? '';
    // Read again for an endpoint, so that a new VNC profile is offered.
    if ((o.kind === 'settings' && !profiles) || o.kind === 'endpoint') void loadProfiles();
  }

  async function loadProfiles() {
    profilesError = '';
    const res = await listProfileNames(api, workspace.id);
    if (res.ok) profiles = res.data;
    else profilesError = errorText(res);
  }

  function close() {
    if (!busy) open = null;
  }

  /** Runs a write; its error stays in the open dialog, success closes it. */
  async function run(write: () => Promise<string>) {
    if (busy) return;
    busy = true;
    formError = '';
    const err = await write();
    busy = false;
    if (err) formError = err;
    else open = null;
  }

  const saveNotes = (event: SubmitEvent) => {
    event.preventDefault();
    void run(async () => {
      const res = await setHostNotes(api, workspace.id, row.host!.id, text);
      if (!res.ok) return errorText(res);
      if (host) host.host.notes = text;
      return '';
    });
  };

  const saveIcon = (event: SubmitEvent) => {
    event.preventDefault();
    void run(async () => {
      const res = await setHostIcon(api, workspace.id, row.host!.id, text);
      if (!res.ok) return errorText(res);
      if (host) host.host.icon = text || undefined;
      onChanged();
      return '';
    });
  };

  const saveTags = (event: SubmitEvent) => {
    event.preventDefault();
    void run(async () => {
      const res = await setHostTags(api, workspace.id, row.host!.id, linesOf(text));
      if (!res.ok) return errorText(res);
      if (host) host.host.ownTags = res.data;
      return '';
    });
  };

  const saveSettings = (own: OwnSettings) =>
    run(async () => {
      const res = await putSettings(api, workspace.id, subject, own);
      if (!res.ok) return errorText(res);
      settings = res.data;
      // The host record carries the inherited default tags it shows.
      if ('host' in subject) {
        const h = await getHost(api, workspace.id, subject.host);
        if (h.ok) host = h.data;
      }
      onChanged();
      return '';
    });

  const saveEndpoint = (kind: EndpointKind, input: EndpointInput) =>
    run(async () => {
      const cur = open?.kind === 'endpoint' ? open.endpoint : null;
      const id = row.host!.id;
      const res = cur
        ? await updateEndpoint(api, workspace.id, id, cur.id, input)
        : await createEndpoint(api, workspace.id, id, kind, input);
      if (!res.ok) return errorText(res);
      if (host) host.endpoints = cur ? host.endpoints.map((e) => (e.id === cur.id ? res.data : e)) : [...host.endpoints, res.data];
      return '';
    });

  const removeEndpoint = (event: SubmitEvent, e: Endpoint) => {
    event.preventDefault();
    void run(async () => {
      const res = await deleteEndpoint(api, workspace.id, row.host!.id, e.id);
      if (!res.ok) return errorText(res);
      if (host) host.endpoints = host.endpoints.filter((x) => x.id !== e.id);
      return '';
    });
  };

  $effect(() => {
    if (host) onEndpoints?.(host.host.id, host.endpoints, environment);
  });

  // A terminal's "Show host key" brings its endpoint's key into view, once per request.
  let focusedFor: string | null = null;
  $effect(() => {
    if (!focusEndpoint) focusedFor = null;
    if (!focusEndpoint || focusedFor === focusEndpoint || !host?.endpoints.some((e) => e.id === focusEndpoint)) return;
    focusedFor = focusEndpoint;
    const id = focusEndpoint;
    void tick().then(() => (document.getElementById(`hostkey-${id}`) ?? document.getElementById(`tlspin-${id}`))?.focus());
  });

  $effect(() => {
    if (!addEndpoint || !host || !editable) return;
    onAddEndpointShown?.();
    begin({ kind: 'endpoint', endpoint: null });
  });

  /** The only endpoint's dialog, else the Endpoints section in view and focused. */
  async function showForm(want: HostForm) {
    // Never over a dialog the user opened while the host was loading.
    if (document.querySelector('[role="dialog"]')) return;
    if (want === 'install-key') {
      if (canLogins && host!.endpoints.some((e) => e.kind === 'ssh')) begin({ kind: 'install-key' });
    } else if (want === 'ssh-settings') {
      begin({ kind: 'settings' });
      atSsh = true;
    } else if (host!.endpoints.length === 1) {
      begin({ kind: 'endpoint', endpoint: host!.endpoints[0] });
    } else {
      await tick();
      endpointsSection?.scrollIntoView?.({ block: 'start' });
      endpointsSection?.focus({ preventScroll: true });
    }
  }

  $effect(() => {
    if (!form || !host || !settings || !editable) return;
    const want = form;
    onFormShown?.();
    untrack(() => void showForm(want));
  });

  const addr = (e: Endpoint) => (e.address.includes(':') ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`);

  void load();
</script>

<h2 class="display detail-name">{row.label}</h2>
<p class="detail-meta">
  <EnvironmentTag {environment} />
  <span class="small">{where}</span>
</p>
{#if host}
  {@const chosen = hostIcon(host.host.icon)}
  {@const found = chosen ?? hostIcon(host.host.detectedIcon)}
  <p class="detail-meta">
    <HostIcon icon={host.host.icon} detected={host.host.detectedIcon} size={20} />
    <span class="small">Icon: {found ? found.label : 'Server'}{chosen ? '' : found ? ', detected' : ', default'}</span>
    {#if editable}<Button variant="ghost" aria-label="Change icon" onclick={() => begin({ kind: 'icon' })}>Change</Button>{/if}
  </p>
{/if}
{#if onFavorite || onOpenPage}
  <div class="actions">
    {#if onOpenPage}
      <Button variant="primary" onclick={onOpenPage}>{#snippet icon()}<LayoutDashboard />{/snippet}Open host page</Button>
    {/if}
    {#if onFavorite}<Button onclick={onFavorite}>{#snippet icon()}<Star />{/snippet}{favorite ? 'Remove from favourites' : 'Add to favourites'}</Button>{/if}
  </div>
{/if}
{#if host?.host.notes}<p class="body notes">{host.host.notes}</p>{/if}
{#if row.kind === 'folder'}<p class="small muted">{hostCount}</p>{/if}
{#if row.kind === 'folder' && onFleet}
  <div class="actions"><Button onclick={onFleet}>{#snippet icon()}<Activity />{/snippet}Hardware status</Button></div>
{/if}
{#if editable}
  <div class="actions">
    <Button onclick={() => onRename(row)}>{#snippet icon()}<Pencil />{/snippet}Rename</Button>
    {#if onDuplicate}<Button onclick={onDuplicate}>{#snippet icon()}<Copy />{/snippet}Duplicate</Button>{/if}
    {#if host}<Button onclick={() => begin({ kind: 'notes' })}>Edit notes</Button>{/if}
  </div>
{/if}

{#if loadError}
  <p class="lr-field__error" role="alert">{loadError}</p>
  <Button onclick={load}>Try again</Button>
{:else if !settings}
  <p class="small muted" role="status">Loading details…</p>
{:else}
  {#if host}
    <section bind:this={endpointsSection} class="section endpoints" tabindex="-1" aria-labelledby="detail-endpoints">
      <div class="section-head">
        <h3 id="detail-endpoints" class="label section-title">Endpoints</h3>
        {#if editable}
          <Button variant="ghost" aria-label="Add endpoint" title="Add endpoint" onclick={() => begin({ kind: 'endpoint', endpoint: null })}>
            {#snippet icon()}<Plus />{/snippet}
          </Button>
        {/if}
      </div>
      {#if canLogins}{#key host}<AddressNotice workspace={workspace.id} hostId={row.host!.id} />{/key}{/if}
      {#if host.endpoints.length === 0}
        <p class="small muted">No endpoints yet.</p>
      {:else}
        <ul class="list">
          {#each host.endpoints as e (e.id)}
            <li class="endpoint">
              <div class="endpoint-main">
                <span class="label">{e.kind}{e.driver ? ` · ${e.driver}` : ''}{e.via === 'ssh' ? ' · through SSH' : ''}</span>
                <span class="mono-small value">{addr(e)}</span>
                {#if e.kind === 'ssh'}
                  {#if onOpenTerminal}
                    <span>
                      <Button aria-label="Open terminal on {addr(e)}" onclick={() => onOpenTerminal(e, environment)}>
                        {#snippet icon()}<SquareTerminal />{/snippet}Open terminal
                      </Button>
                    </span>
                  {/if}
                  {#if onOpenFiles}
                    <span>
                      <Button aria-label="Open files on {addr(e)}" onclick={() => onOpenFiles(e, environment)}>
                        {#snippet icon()}<FolderOpen />{/snippet}Open files
                      </Button>
                    </span>
                  {/if}
                  {#if onOpenTools}
                    <span>
                      <Button aria-label="Server tools on {addr(e)}" onclick={() => onOpenTools(e, environment)}>
                        {#snippet icon()}<Wrench />{/snippet}Server tools
                      </Button>
                    </span>
                  {/if}
                  <!-- A new address or port removes the pin on the server; read it again. -->
                  {#key addr(e)}
                    <HostKey {workspace} hostId={row.host!.id} hostName={row.label} endpointId={e.id} {environment} former={e.former} />
                  {/key}
                  {#if desktop && onOpenTerminal}
                    <PortForwards {workspace} hostId={row.host!.id} hostName={row.label} endpointId={e.id} {environment} />
                  {/if}
                {:else if isRemoteKind(e.kind)}
                  {#if e.kind === 'rdp'}
                    <span class="small muted">
                      {e.username ? `User ${e.domain ? `${e.domain}\\` : ''}${e.username}. ` : ''}Shared: {sharedText(e.share) || 'nothing'}.
                    </span>
                  {/if}
                  {#if onOpenRemote}
                    {@const label = e.kind === 'vnc' ? 'Open VNC' : 'Open Remote Desktop'}
                    <span>
                      <Button aria-label="{label} on {addr(e)}" onclick={() => onOpenRemote(e, environment)}>
                        {#snippet icon()}{#if e.kind === 'vnc'}<ScreenShare />{:else}<AppWindow />{/if}{/snippet}{label}
                      </Button>
                    </span>
                  {/if}
                {:else}
                  <!-- A new address or port removes the pin on the server; read it again. -->
                  {#key addr(e)}
                    <TLSPin
                      {workspace}
                      hostId={row.host!.id}
                      hostName={row.label}
                      endpointId={e.id}
                      {environment}
                      former={e.former}
                      onOpenPanel={onOpenPanel ? () => onOpenPanel(e, environment) : undefined}
                    />
                  {/key}
                  {#if onOpenDirect}
                    <BmcAccess
                      {workspace}
                      {visible}
                      hostId={row.host!.id}
                      hostName={row.label}
                      endpoint={e}
                      onOpenPanel={onOpenPanel ? () => onOpenPanel(e, environment) : undefined}
                      onOpenDirect={() => onOpenDirect(e, environment)}
                      onChanged={(n) => {
                        if (host) host.endpoints = host.endpoints.map((x) => (x.id === n.id ? n : x));
                        onChanged();
                      }}
                    />
                  {/if}
                  {#if onOpenPanel && e.experimentalLogin}
                    <!-- Only a driver's shared session has a console lock (T4.3b). -->
                    <ConsoleLock {workspace} hostId={row.host!.id} hostName={row.label} endpointId={e.id} {environment} />
                  {/if}
                  {#if e.kind === 'bmc'}
                    <!-- A new address or port drops the cached status on the server; read it again. -->
                    {#key addr(e)}
                      <RedfishStatus
                        {workspace}
                        hostId={row.host!.id}
                        endpointId={e.id}
                        hostName={row.label}
                        {environment}
                        address={addr(e)}
                        refreshList={onRedfishChanged}
                        onHostSettings={isAdmin ? () => { begin({ kind: 'settings' }); atActions = true; } : undefined}
                        onChangeLogin={canLogins ? (refused) => begin({ kind: 'login', of: 'bmc', endpointId: e.id, refused }) : undefined}
                      />
                    {/key}
                  {/if}
                {/if}
              </div>
              {#if editable}
                <Button variant="ghost" aria-label="Edit {e.kind} endpoint {addr(e)}" title="Edit" onclick={() => begin({ kind: 'endpoint', endpoint: e })}>
                  {#snippet icon()}<Pencil />{/snippet}
                </Button>
                <Button variant="ghost" aria-label="Delete {e.kind} endpoint {addr(e)}" title="Delete" onclick={() => begin({ kind: 'delete-endpoint', endpoint: e })}>
                  {#snippet icon()}<Trash />{/snippet}
                </Button>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </section>
    {#if logins.length}
      <section class="section" aria-labelledby="detail-logins">
        <div class="section-head"><h3 id="detail-logins" class="label section-title">Logins</h3></div>
        <ul class="list">
          {#each logins as l (`${l.of}${l.endpointId ?? ''}`)}
            <li class="endpoint">
              <div class="endpoint-main">
                <span class="small muted">{l.label}</span>
                <span class="body value">{l.name}</span>
                {#if l.from}<span class="small muted">{l.from}</span>{/if}
              </div>
              {#if canLogins}
                <div class="login-actions">
                  <Button aria-label="Change {l.label} login" onclick={() => begin({ kind: 'login', of: l.of, endpointId: l.endpointId })}>
                    {l.name === 'None stored' ? 'Enter login' : 'Change login'}
                  </Button>
                  {#if l.of === 'ssh'}
                    <Button onclick={() => begin({ kind: 'install-key' })}>Install SSH key…</Button>
                  {/if}
                </div>
              {/if}
            </li>
          {/each}
        </ul>
        {#if loginMessage}<p class="small muted" role="status">{loginMessage}</p>{/if}
      </section>
    {/if}
    <TelnetTargets
      {workspace}
      hostId={host.host.id}
      hostName={row.label}
      policy={telnetPolicy}
      onOpen={onOpenTelnet ? (t) => onOpenTelnet(t, environment) : undefined}
      onTargets={onTelnetTargets}
    />
  {/if}

  <section class="section" aria-labelledby="detail-settings">
    <div class="section-head">
      <h3 id="detail-settings" class="label section-title">Settings</h3>
      {#if editable}
        <Button variant="ghost" onclick={() => begin({ kind: 'settings' })}>{#snippet icon()}<Pencil />{/snippet}Edit</Button>
      {/if}
    </div>
    <dl class="settings">
      {#each settingKeys as k (k)}
        {@const r = settings.resolved[k]}
        <div class="setting">
          <dt class="small muted">{settingLabels[k]}</dt>
          <dd class="setting-value">
            {#if k === 'environment'}
              <span><EnvironmentTag environment={r.value as Environment | null} /></span>
            {:else}
              <span class={k === 'ssh_user' || k === 'ssh_port' || k === 'default_tags' ? 'mono-small value' : 'body value'}>{valueText(k, r, hostName)}</span>
            {/if}
            <span class="small muted">{sourceText(r, subject)}</span>
          </dd>
        </div>
      {/each}
    </dl>
  </section>

  {#if host}
    {@const inherited = host.host.inheritedTags}
    <section class="section" aria-labelledby="detail-tags">
      <div class="section-head">
        <h3 id="detail-tags" class="label section-title">Tags</h3>
        {#if editable}
          <Button variant="ghost" onclick={() => begin({ kind: 'tags' })}>{#snippet icon()}<Pencil />{/snippet}Edit</Button>
        {/if}
      </div>
      {#if host.host.ownTags.length === 0}
        <p class="small muted">No tags on this host.</p>
      {:else}
        <ul class="list tags" aria-label="Tags on this host">
          {#each host.host.ownTags as t (t)}<li class="mono-small value">{t}</li>{/each}
        </ul>
      {/if}
      {#if Array.isArray(inherited.value) && inherited.value.length > 0}
        <p class="small muted">Default tags, {sourceText(inherited, subject).replace(/^From/, 'from')}:</p>
        <ul class="list tags" aria-label="Default tags">
          {#each inherited.value as t (t)}<li class="mono-small value">{String(t)}</li>{/each}
        </ul>
      {/if}
    </section>
  {/if}
{/if}

{#if open?.kind === 'settings' && settings}
  <SettingsDialog
    title="Settings of {thing} {row.label}"
    {subject}
    {settings}
    {isAdmin}
    {profiles}
    {profilesError}
    hosts={loadedHosts}
    {atSsh}
    {atActions}
    {hostName}
    {busy}
    error={formError}
    onSave={saveSettings}
    onClose={close}
  />
{:else if open?.kind === 'login' && host}
  <LoginDialog
    workspace={workspace.id}
    hostId={host.host.id}
    hostName={row.label}
    kind={open.of}
    endpointId={open.endpointId}
    folder={parent ? model.pathOf(parent).join(' / ') : ''}
    refused={open.refused}
    onDone={loginSaved}
    onClose={close}
  />
{:else if open?.kind === 'install-key' && host}
  <InstallKeyDialog
    workspace={workspace.id}
    hostId={host.host.id}
    hostName={row.label}
    {environment}
    endpoints={host.endpoints.filter((e) => e.kind === 'ssh')}
    onSwitched={loginSaved}
    onLogin={(endpointId) => begin({ kind: 'login', of: 'ssh', endpointId })}
    onHostKey={showKeyOf}
    onClose={() => (open = null)}
  />
{:else if open?.kind === 'icon'}
  <Dialog title="Icon of {row.label}" onClose={close}>
    <form class="lr-dialog__form" onsubmit={saveIcon}>
      <IconPicker bind:value={text} detected={host?.host.detectedIcon} />
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>Save icon</Button>
      </div>
    </form>
  </Dialog>
{:else if open?.kind === 'endpoint'}
  <EndpointDialog
    hostName={row.label}
    endpoint={open.endpoint}
    hasSsh={!!host?.endpoints.some((e) => e.kind === 'ssh')}
    hasJump={!!settings?.resolved.jump_host.value || !!settings?.resolved.jump_host.valueHidden}
    {isAdmin}
    {profiles}
    {profilesError}
    jumpHost={!settings || settings.resolved.jump_host.valueHidden ? null : String(settings.resolved.jump_host.value ?? '')}
    {busy}
    error={formError}
    onTest={(input) => testConnection(api, workspace.id, input)}
    onSave={saveEndpoint}
    onClose={close}
  />
{:else if open?.kind === 'delete-endpoint'}
  {@const e = open.endpoint}
  <Dialog title="Delete the {e.kind} endpoint {addr(e)}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={(ev) => removeEndpoint(ev, e)}>
      <p class="lr-dialog__body">This cannot be undone.</p>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="danger" disabled={busy}>Delete endpoint</Button>
      </div>
    </form>
  </Dialog>
{:else if open?.kind === 'notes' || open?.kind === 'tags'}
  {@const notes = open.kind === 'notes'}
  <Dialog title="{notes ? 'Notes' : 'Tags'} of {row.label}" onClose={close}>
    <form class="lr-dialog__form" onsubmit={notes ? saveNotes : saveTags}>
      <div class="lr-field">
        <label class="lr-field__label" for="detail-text">{notes ? 'Notes' : 'Tags'}</label>
        <textarea
          id="detail-text"
          class={notes ? 'lr-input' : 'lr-input lr-input--mono'}
          rows="6"
          bind:value={text}
          aria-invalid={formError ? 'true' : undefined}
          aria-describedby="detail-text-msg"
        ></textarea>
        {#if formError}
          <p id="detail-text-msg" class="lr-field__error" role="alert">{formError}</p>
        {:else}
          <p id="detail-text-msg" class="lr-field__help">{notes ? 'Plain text, at most 4096 bytes.' : 'One key:value tag per line, for example rack:a12.'}</p>
        {/if}
      </div>
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>{notes ? 'Save notes' : 'Save tags'}</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .detail-name {
    margin: 0 0 var(--space-2);
    overflow-wrap: anywhere;
  }

  .detail-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: 0 0 var(--space-3);
    color: var(--ink-200);
  }

  .notes {
    margin: 0 0 var(--space-3);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .muted {
    margin: 0;
    color: var(--ink-200);
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: var(--space-3) 0;
  }

  .section {
    margin-top: var(--space-6);
  }

  .endpoints:focus {
    outline: 2px solid var(--focus);
    outline-offset: var(--space-1);
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    margin-bottom: var(--space-2);
  }

  .section-title {
    margin: 0;
    color: var(--ink-200);
  }

  .list {
    list-style: none;
    margin: 0 0 var(--space-2);
    padding: 0;
  }

  .tags {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .tags li {
    padding: var(--space-1) var(--space-2);
    border-radius: var(--radius-sm);
    background: var(--bg-200);
  }

  .value {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .endpoint {
    display: flex;
    align-items: flex-start;
    gap: var(--space-1);
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border-100);
  }

  .endpoint-main {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    flex: 1;
    min-width: 0;
  }

  .login-actions {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: var(--space-1);
  }

  .settings {
    margin: 0;
  }

  .setting {
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border-100);
  }

  .setting dt {
    margin-bottom: var(--space-1);
  }

  .setting-value {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
  }
</style>
