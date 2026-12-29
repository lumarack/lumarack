<!--
  New host (U1): the host, its endpoints, its own tags and its own settings
  in one form and one request, which the server applies all or nothing. The
  few fields a host needs come first; the rest is folded (R0.10).
  Every setting shows what the host would inherit from the chosen folder
  and where that comes from; an empty field inherits and nothing inherited
  is copied. Credential profiles are picked by name only. Non-admins see
  them read-only with the reason (T45). Only "Test connection" connects,
  and it sends no credential and saves nothing: confirming a host key or certificate stays an admin's
  separate step (T44). Workspace admins add Telnet targets while the
  workspace's Telnet policy is on (T9.7); they are created right after the
  host, and any that fail are listed.
-->
<script lang="ts">
  import Plus from '@lucide/svelte/icons/plus';
  import X from '@lucide/svelte/icons/x';
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { pages } from '../pages';
  import Dialog from '../components/Dialog.svelte';
  import {
    bmcDrivers,
    createHostSetup,
    createTelnetTarget,
    defaultTelnetPort,
    endpointKinds,
    maxTelnetTargets,
    telnetAddr,
    getSettings,
    resolvedSettings,
    testConnection,
    type ConnectionTest,
    type CreatedHost,
    type EndpointKind,
    type ResolvedSettings,
    type SettingKey,
    type TelnetMode,
  } from './api';
  import { listProfiles, type Profile } from '../credentials/api';
  import { emptyDraft, profileText, provenPath } from '../credentials/login';
  import LoginFields from '../credentials/LoginFields.svelte';
  import PublicKeyDialog from '../credentials/PublicKeyDialog.svelte';
  import VncCredential from '../remote/VncCredential.svelte';
  import IconPicker from './IconPicker.svelte';
  import { isRemoteKind } from '../remote/remote';
  import RemoteFields from '../remote/RemoteFields.svelte';
  import { getUserSettings } from '../settings/store.svelte';
  import { hostStatsHelp, profileReason } from './detail';
  import {
    addressHelp,
    buildSetup,
    buildTelnet,
    consentKey,
    defaultPorts,
    errorPlace,
    filledRows,
    inheritedText,
    newLogin,
    parseTarget,
    type EndpointRow,
    type FormErrors,
    type HostForm,
    type TelnetRow,
  } from './newhost';

  interface Props {
    workspace: { id: string; role: string };
    /** The workspace's folders, each with its path of names. */
    folders: { id: string; path: string[] }[];
    /** The folder to create in, from the selection; null for outside any folder. */
    folderId: string | null;
    /** Hosts that can be a jump host: those the tree has loaded. */
    hosts: { id: string; name: string }[];
    hostName: (id: string) => string | undefined;
    /** The workspace's Telnet policy (T9.7); null while unknown. */
    telnetPolicy?: TelnetMode | null;
    /** Called after each create; with another, the dialog stays open. */
    onCreated: (host: CreatedHost, another: boolean) => void | Promise<void>;
    onClose: () => void;
  }

  let { workspace, folders, folderId, hosts, hostName, telnetPolicy = null, onCreated, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  const isAdmin = $derived(workspace.role === 'admin');

  let nextKey = 0;
  const row = (kind: EndpointKind): EndpointRow => ({ key: nextKey++, kind, address: '', port: '', driver: '' });

  // The user's defaults for a new host (Settings): the folder when none is selected.
  const mine = getUserSettings()?.values;
  const usual = untrack(() => mine?.newHostFolders?.[workspace.id]);

  let form = $state<HostForm>({
    name: '',
    folderId: untrack(() => folderId ?? (folders.some((f) => f.id === usual) ? usual! : null)),
    endpoints: [row('ssh')],
    environment: mine?.newHostEnvironment ?? '',
    sshProfile: '',
    bmcProfile: '',
    sshLogin: emptyDraft(),
    bmcLogin: emptyDraft(),
    sshForFolder: false,
    bmcForFolder: false,
    sshUser: '',
    sshPort: '',
    jumpHost: '',
    fontSize: '',
    hostStats: '',
    tags: '',
    icon: '',
  });
  /** Telnet targets for the new host (T9.7): workspace admins, policy on. */
  const telnetAllowed = $derived(isAdmin && telnetPolicy === 'on');
  let telnetRows = $state<TelnetRow[]>([]);
  function addTelnet() {
    if (telnetRows.length < maxTelnetTargets) telnetRows.push({ key: nextKey++, address: '', port: '' });
  }
  function removeTelnet(key: number) {
    telnetRows = telnetRows.filter((r) => r.key !== key);
    errors = Object.fromEntries(Object.entries(errors).filter(([k]) => !k.startsWith(`telnet.${key}.`)));
  }
  let errors = $state<FormErrors>({});
  let busy = $state(false);
  let another = $state(false);
  let created = $state('');
  let nameInput = $state<HTMLInputElement>();

  let profiles = $state<Profile[] | null>(null);
  let profilesError = $state('');
  let inherited = $state<ResolvedSettings | null>(null);
  let inheritedError = $state('');

  async function readProfiles() {
    const res = await listProfiles(api, workspace.id);
    if (res.ok) profiles = res.data;
    else profilesError = errorText(res);
  }
  void readProfiles();

  /** A key the server made for the host: its public half is shown once the host exists. */
  let made = $state<{ profile: Profile; done: () => void } | null>(null);

  /** The login fields start with the user name that is known already. */
  function loginChosen(kind: 'ssh' | 'bmc') {
    const d = kind === 'ssh' ? form.sshLogin! : form.bmcLogin!;
    if (kind === 'ssh' && form.sshProfile === newLogin && !d.username) d.username = form.sshUser || String(inherited?.ssh_user.value ?? '');
    if ((kind === 'ssh' ? form.sshProfile : form.bmcProfile) !== newLogin) d.secret = '';
  }

  // What the chosen folder resolves; outside any folder nothing is inherited.
  let reading = 0;
  $effect(() => {
    const f = form.folderId;
    const n = ++reading;
    inheritedError = '';
    if (!f) {
      inherited = null;
      return;
    }
    void resolvedSettings(api, workspace.id, { folder: f }).then((res) => {
      if (n !== reading) return;
      if (res.ok) inherited = res.data;
      else {
        inherited = null;
        inheritedError = errorText(res);
      }
    });
  });

  const hint = (k: SettingKey) => (inheritedError ? 'Inherited values could not be read.' : inheritedText(k, inherited, hostName));
  /** What leaving a choice empty means: there is something to inherit, or not. */
  const emptyWord = (k: SettingKey) => (inherited && inherited[k].value === null ? 'Not set' : 'Inherit');
  const profilesOf = (kind: 'ssh' | 'bmc') => (profiles ?? []).filter((p) => p.kind === kind);
  /** The profile a non-admin's host will use, by name. */
  function inheritedProfile(k: 'ssh_credential_profile' | 'bmc_credential_profile'): string {
    const r = inherited?.[k];
    if (!r || r.value === null) return 'None';
    return r.name ?? 'Unknown profile';
  }

  const sshFilled = $derived(form.endpoints.some((e) => e.kind === 'ssh' && e.address.trim() !== ''));
  const jumped = $derived(!!(form.jumpHost || inherited?.jump_host.value));

  function addEndpoint(kind: EndpointKind) {
    const added = row(kind);
    if (isRemoteKind(kind)) added.via = 'network';
    // VNC on a host with SSH is suggested through it, on the host's loopback.
    if (kind === 'vnc' && sshFilled) {
      added.via = 'ssh';
      added.address = '127.0.0.1';
    }
    form.endpoints.push(added);
  }

  function removeEndpoint(key: number) {
    form.endpoints = form.endpoints.filter((e) => e.key !== key);
    errors = Object.fromEntries(Object.entries(errors).filter(([k]) => !k.startsWith(`endpoints.${key}.`)));
  }

  /** A pasted user@host:port fills the fields (on paste only); an SSH user goes to the host's own SSH user. */
  function fillFrom(e: EndpointRow) {
    const t = parseTarget(e.address);
    if (!t) return;
    e.address = t.address;
    if (t.port !== null) e.port = t.port === defaultPorts[e.kind] ? '' : String(t.port);
    if (t.user && e.kind === 'ssh') {
      if (!form.sshUser) form.sshUser = t.user;
      if (!form.sshLogin!.username) form.sshLogin!.username = t.user;
    }
    if (!form.name.trim()) form.name = t.address;
  }

  function onPaste(event: ClipboardEvent, e: EndpointRow) {
    const text = event.clipboardData?.getData('text/plain') ?? '';
    if (!parseTarget(text)) return;
    event.preventDefault();
    e.address = text.trim();
    fillFrom(e);
  }

  const err = (field: string) => errors[field] ?? '';
  const described = (field: string, help: string) => (errors[field] ? `${uid}-${field}-error` : help ? `${uid}-${field}-help` : undefined);

  /** The last connection test of each endpoint row; a changed address drops it. */
  let tests = $state<Record<number, { for: string; busy: boolean; error: string; found: ConnectionTest | null }>>({});

  function testInput(e: EndpointRow & { kind: 'ssh' | 'bmc' | 'https' }) {
    const usualPort = e.kind === 'ssh' ? Number(form.sshPort.trim() || (inherited?.ssh_port.value ?? 22)) : defaultPorts[e.kind];
    const port = e.port.trim() ? Number(e.port.trim()) : usualPort;
    const jumpHostId = form.jumpHost || String(inherited?.jump_host.value ?? '');
    return { kind: e.kind, address: e.address.trim(), port, jumpHostId };
  }

  async function test(e: EndpointRow & { kind: 'ssh' | 'bmc' | 'https' }) {
    const input = testInput(e);
    if (!input.address || tests[e.key]?.busy) return;
    const key = JSON.stringify(input);
    tests[e.key] = { for: key, busy: true, error: '', found: null };
    const res = await testConnection(api, workspace.id, input);
    if (tests[e.key]?.for !== key) return;
    tests[e.key] = { for: key, busy: false, error: res.ok ? '' : errorText(res), found: res.ok ? res.data : null };
  }

  /** VNC and RDP have no test: the server connects only to open them. */
  const testable = (e: EndpointRow): e is EndpointRow & { kind: 'ssh' | 'bmc' | 'https' } => !isRemoteKind(e.kind);
  const testOf = (e: EndpointRow) => (testable(e) && tests[e.key]?.for === JSON.stringify(testInput(e)) ? tests[e.key] : undefined);

  const sameName = $derived.by(() => {
    const n = form.name.trim().toLowerCase();
    return n !== '' && hosts.some((h) => h.name.toLowerCase() === n);
  });
  /** The server refused the name as taken. */
  let taken = $state(false);
  let more = $state(false);
  // A refusal inside the folded part opens it.
  $effect(() => {
    if (Object.keys(errors).some((k) => ['ssh_port', 'terminal_font_size', 'tags', 'settings', 'telnet'].includes(k.split('.')[0]))) more = true;
  });

  /**
   * After a create with typed logins: the next host is offered the login
   * stored just now instead of another copy of it. Answers the SSH one.
   */
  async function keepLogins(id: string): Promise<Profile | undefined> {
    const [res] = await Promise.all([getSettings(api, workspace.id, { host: id }), readProfiles()]);
    if (!res.ok) return undefined;
    const now = (k: 'ssh_credential_profile' | 'bmc_credential_profile') => res.data.resolved[k];
    // One given to the folder is inherited by the next host.
    const pick = (k: 'ssh_credential_profile' | 'bmc_credential_profile') => (now(k).source === 'host' ? String(now(k).value ?? '') : '');
    if (form.sshProfile === newLogin) form.sshProfile = pick('ssh_credential_profile');
    if (form.bmcProfile === newLogin) form.bmcProfile = pick('bmc_credential_profile');
    if (form.folderId) {
      const f = await resolvedSettings(api, workspace.id, { folder: form.folderId });
      if (f.ok) inherited = f.data;
    }
    return profiles?.find((p) => p.id === now('ssh_credential_profile').value);
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    void create(false);
  }

  async function create(asCopy: boolean) {
    if (busy) return;
    created = '';
    const out = buildSetup(form, isAdmin);
    const tel = buildTelnet(telnetAllowed ? telnetRows : []);
    if ('errors' in out || 'errors' in tel) {
      errors = { ...('errors' in out ? out.errors : {}), ...('errors' in tel ? tel.errors : {}) };
      return;
    }
    errors = {};
    taken = false;
    busy = true;
    const res = await createHostSetup(api, workspace.id, asCopy ? { ...out.setup, asCopy } : out.setup);
    busy = false;
    if (!res.ok) {
      const place = errorPlace(errorText(res), filledRows(form.endpoints));
      errors = { [place.field]: place.message };
      taken = place.field === 'name' && res.status === 409;
      return;
    }
    // The host exists now; each Telnet target is its own request, and a
    // refusal (the policy turned off meanwhile, a denied address) is listed.
    const failed: string[] = [];
    busy = true;
    for (const t of tel.targets) {
      const r = await createTelnetTarget(api, workspace.id, res.data.id, t);
      if (!r.ok) failed.push(`${telnetAddr({ address: t.address, port: t.port ?? defaultTelnetPort })}: ${errorText(r)}`);
    }
    busy = false;
    // With a failure the dialog stays open to say so.
    const stay = another || failed.length > 0;
    const typedLogins = out.setup.logins ?? [];
    const newKey = typedLogins.some((l) => l.generate);
    let login: Profile | undefined;
    if (typedLogins.length > 0 && (stay || newKey)) {
      busy = true;
      login = await keepLogins(res.data.id);
      busy = false;
    }
    form.sshLogin!.secret = '';
    form.bmcLogin!.secret = '';
    if (newKey && login) {
      const show = login;
      await new Promise<void>((done) => (made = { profile: show, done }));
      made = null;
    }
    await onCreated(res.data, stay);
    if (!stay) return;
    // Keep the folder, settings and the kinds of endpoint; clear what names one host.
    created = `Created ${res.data.name}.`;
    if (failed.length > 0)
      errors = { telnet: `Created ${res.data.name}, but these Telnet targets were not added: ${failed.join(' ')} Add them in the detail panel.` };
    form.name = '';
    form.endpoints = form.endpoints.map((e) => ({
      ...e,
      key: nextKey++,
      address: '',
      consent: undefined,
      ...(e.credential === newLogin ? { credential: '', login: undefined } : {}),
    }));
    telnetRows = telnetRows.map((r) => ({ ...r, key: nextKey++, address: '' }));
    nameInput?.focus();
  }
</script>

{#snippet typedLogin(kind: 'ssh' | 'bmc')}
  {@const ssh = kind === 'ssh'}
  <fieldset class="section typed">
    <legend class="label section-title">{ssh ? 'SSH' : 'BMC'} login</legend>
    {#if ssh}
      <LoginFields workspace={workspace.id} {kind} bind:draft={form.sshLogin!} {profiles} onUse={(id) => ((form.sshProfile = id), loginChosen(kind))} error={err('login.ssh')} />
    {:else}
      <LoginFields workspace={workspace.id} {kind} bind:draft={form.bmcLogin!} {profiles} onUse={(id) => ((form.bmcProfile = id), loginChosen(kind))} error={err('login.bmc')} />
    {/if}
    {#if form.folderId}
      <label class="lr-setting__toggle small">
        <input
          type="checkbox"
          bind:checked={() => !!(ssh ? form.sshForFolder : form.bmcForFolder), (v) => (ssh ? (form.sshForFolder = v) : (form.bmcForFolder = v))}
        />
        Use it for the whole folder {folders.find((f) => f.id === form.folderId)?.path.join(' / ') ?? ''}
      </label>
      {#if ssh ? form.sshForFolder : form.bmcForFolder}
        <p class="lr-field__help">It becomes the login of every host in this folder and the folders below that has no login of its own.</p>
      {/if}
    {/if}
    <p class="lr-field__help">
      It is stored in the vault and sent only after an admin confirmed the {ssh ? 'host key' : 'certificate'}. You can test it then.
    </p>
  </fieldset>
{/snippet}

{#snippet login(key: 'ssh_credential_profile' | 'bmc_credential_profile', kind: 'ssh' | 'bmc', label: string, bind: 'sshProfile' | 'bmcProfile')}
  {@const list = profilesOf(kind)}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-{key}">{label}</label>
            {#if isAdmin}
              <select id="{uid}-{key}" class="lr-input" bind:value={form[bind]} onchange={() => loginChosen(kind)} aria-describedby="{uid}-{key}-help">
                <option value="">{profiles ? emptyWord(key) : profilesError ? 'Profiles could not be read' : 'Loading profiles…'}</option>
                <option value={newLogin}>{kind === 'ssh' ? 'Enter a user name and password or key…' : 'Enter a user name and password…'}</option>
                {#each list as x (x.id)}<option value={x.id}>{profileText(x)}</option>{/each}
              </select>
              <p id="{uid}-{key}-help" class="lr-field__help">
                {#if form[bind] === newLogin}Stored for this host with the fields below.{:else}{hint(key)}{/if}
              </p>
            {:else}
              <input
                id="{uid}-{key}"
                class="lr-input"
                readonly
                value={inheritedProfile(key)}
                aria-describedby="{uid}-{key}-help"
              />
              <p id="{uid}-{key}-help" class="lr-field__help">{hint(key)}. {profileReason}</p>
            {/if}
          </div>
{/snippet}

<Dialog title="New host" wide {onClose}>
  <form class="lr-dialog__form" onsubmit={submit} novalidate>
    <div class="grid two">
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-name">Name</label>
        <input
          id="{uid}-name"
          bind:this={nameInput}
          class="lr-input"
          autocomplete="off"
          required
          bind:value={form.name}
          aria-invalid={err('name') ? 'true' : undefined}
          aria-describedby={described('name', '')}
        />
        {#if err('name')}<p id="{uid}-name-error" class="lr-field__error">{err('name')}</p>{/if}
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-folder">Folder</label>
        <select id="{uid}-folder" class="lr-input" bind:value={form.folderId}>
          <option value={null}>No folder (Unfiled)</option>
          {#each folders as f (f.id)}<option value={f.id}>{f.path.join(' / ')}</option>{/each}
        </select>
      </div>
    </div>

    <fieldset class="section">
      <legend class="label section-title">Connection</legend>
      {#if form.endpoints.length === 0}
        <p class="small muted">No endpoints. You can add them later in the detail panel.</p>
      {/if}
      {#each form.endpoints as e, i (e.key)}
        {@const field = `endpoints.${e.key}`}
        <div class="endpoint" role="group" aria-label="Endpoint {i + 1}: {e.kind}">
          <span class="kind label">{e.kind.toUpperCase()}</span>
          <div class="lr-field address">
            <label class="lr-visually-hidden" for="{uid}-{field}-address">{e.kind} address</label>
            <input
              id="{uid}-{field}-address"
              class="lr-input lr-input--mono"
              autocomplete="off"
              spellcheck="false"
              placeholder={e.kind === 'ssh' ? 'user@10.0.0.5:22 or address' : 'Address'}
              bind:value={e.address}
              onpaste={(ev) => onPaste(ev, e)}
              aria-invalid={err(`${field}.address`) ? 'true' : undefined}
              aria-describedby={described(`${field}.address`, i === 0 ? addressHelp : '')}
            />
          </div>
          <div class="lr-field port">
            <label class="lr-visually-hidden" for="{uid}-{field}-port">{e.kind} port</label>
            <input
              id="{uid}-{field}-port"
              class="lr-input lr-input--mono"
              inputmode="numeric"
              autocomplete="off"
              placeholder={String(defaultPorts[e.kind])}
              bind:value={e.port}
              aria-invalid={err(`${field}.port`) ? 'true' : undefined}
              aria-describedby={described(`${field}.port`, '')}
            />
          </div>
          {#if e.kind === 'bmc'}
            <div class="lr-field driver">
              <label class="lr-visually-hidden" for="{uid}-{field}-driver">BMC driver</label>
              <select id="{uid}-{field}-driver" class="lr-input" bind:value={e.driver}>
                {#each bmcDrivers as d (d)}<option value={d}>{d === '' ? 'Detect driver' : d}</option>{/each}
              </select>
            </div>
          {/if}
          <button type="button" class="remove" aria-label="Remove endpoint {i + 1} ({e.kind})" title="Remove" onclick={() => removeEndpoint(e.key)}>
            <X size={16} aria-hidden="true" />
          </button>
          {#if err(`${field}.address`)}
            <p id="{uid}-{field}.address-error" class="lr-field__error row-msg" role="alert">{err(`${field}.address`)}</p>
          {:else if err(`${field}.port`)}
            <p id="{uid}-{field}.port-error" class="lr-field__error row-msg" role="alert">{err(`${field}.port`)}</p>
          {:else if i === 0}
            <p id="{uid}-{field}.address-help" class="lr-field__help row-msg">{addressHelp} Paste user@host:port to fill the fields.</p>
          {/if}
          {#if isRemoteKind(e.kind)}
            <div class="row-msg remote">
              <RemoteFields
                kind={e.kind}
                bind:via={() => e.via ?? 'network', (v) => (e.via = v)}
                bind:username={() => e.username ?? '', (v) => (e.username = v)}
                bind:domain={() => e.domain ?? '', (v) => (e.domain = v)}
                bind:share={() => e.share ?? {}, (v) => (e.share = v)}
                bind:address={e.address}
                hasSsh={sshFilled}
                hasJump={jumped}
              />
              {#if e.kind === 'vnc' && isAdmin}
                <VncCredential
                  bind:credential={() => e.credential ?? '', (v) => ((e.credential = v), (e.login = v === newLogin ? emptyDraft() : undefined))}
                  bind:consent={() => e.consent === consentKey(e, form), (v) => (e.consent = v ? consentKey(e, form) : undefined)}
                  {isAdmin}
                  {profiles}
                  {profilesError}
                  proven={provenPath({ via: e.via, address: e.address })}
                  stale={false}
                  removes={false}
                  entering={newLogin}
                />
                {#if e.credential === newLogin && e.login}<LoginFields workspace={workspace.id} kind="vnc" bind:draft={e.login} error={err(`${field}.login`)} />{/if}
              {/if}
            </div>
          {/if}
          {#if testable(e)}
          <div class="row-msg test">
            <Button variant="ghost" onclick={() => test(e)} disabled={!e.address.trim() || testOf(e)?.busy} aria-label="Test connection of endpoint {i + 1}">Test connection</Button
            >
            <div role="status" class="small">
              {#if testOf(e)?.busy}
                Connecting…
              {:else if testOf(e)?.error}
                <span class="lr-field__error">{testOf(e)!.error}</span>
              {:else if testOf(e)?.found}
                {@const found = testOf(e)!.found!}
                Reached.
                {#if found.fingerprint}
                  Host key {found.keyType} <span class="mono-small fingerprint">{found.fingerprint}</span>. It is not saved:
                  confirm it after creating the host.
                {/if}
                {#if found.sameKeyAs.length}Same key as {found.sameKeyAs.join(', ')}.{/if}
                {#if found.otherKeyThan.length}<strong>{found.otherKeyThan.join(', ')} at this address has another key.</strong>{/if}
              {/if}
            </div>
          </div>
          {/if}
        </div>
      {/each}
      <div class="adders">
        {#each endpointKinds as k (k)}
          <Button variant="ghost" onclick={() => addEndpoint(k)} disabled={form.endpoints.length >= 16}>
            {#snippet icon()}<Plus size={16} aria-hidden="true" />{/snippet}
            Add {k.toUpperCase()}
          </Button>
        {/each}
      </div>
    </fieldset>

    <div class="grid two">
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-env">Environment</label>
          <select id="{uid}-env" class="lr-input" bind:value={form.environment} aria-describedby="{uid}-env-help">
            <option value="">{emptyWord('environment')}</option>
            <option value="prod">prod</option>
            <option value="staging">staging</option>
            <option value="lab">lab</option>
          </select>
          <p id="{uid}-env-help" class="lr-field__help">{hint('environment')}</p>
        </div>
        {#if form.sshProfile !== newLogin}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-user">SSH user</label>
          <input
            id="{uid}-user"
            class="lr-input lr-input--mono"
            autocomplete="off"
            spellcheck="false"
            placeholder={inherited?.ssh_user.value ? String(inherited.ssh_user.value) : ''}
            bind:value={form.sshUser}
            aria-invalid={err('ssh_user') ? 'true' : undefined}
            aria-describedby={described('ssh_user', 'x')}
          />
          {#if err('ssh_user')}<p id="{uid}-ssh_user-error" class="lr-field__error">{err('ssh_user')}</p>
          {:else}<p id="{uid}-ssh_user-help" class="lr-field__help">{hint('ssh_user')}</p>{/if}
        </div>
        {/if}
        {@render login('ssh_credential_profile', 'ssh', 'SSH key or password', 'sshProfile')}
        {#if form.endpoints.some((e) => e.kind === 'bmc')}
          {@render login('bmc_credential_profile', 'bmc', 'BMC login', 'bmcProfile')}
        {/if}
    </div>
    {#if isAdmin && form.sshProfile === newLogin}{@render typedLogin('ssh')}{/if}
    {#if isAdmin && form.bmcProfile === newLogin && form.endpoints.some((e) => e.kind === 'bmc')}{@render typedLogin('bmc')}{/if}
    {#if err('login')}<p class="lr-field__error" role="alert">{err('login')}</p>{/if}

    <details bind:open={more}>
      <summary class="label">More options: icon, jump host, ports, statistics, tags{telnetAllowed ? ', Telnet' : ''}</summary>
      <div class="more">
    <IconPicker bind:value={() => form.icon ?? '', (v) => (form.icon = v)} />
    {#if telnetAllowed}
      <fieldset class="section">
        <legend class="label section-title">Telnet</legend>
        <p class="small muted">
          Telnet is unencrypted and has no device identity. Members with connect can open these targets; they type the
          device's login themselves. At most {maxTelnetTargets}.
        </p>
        {#each telnetRows as r, i (r.key)}
          {@const field = `telnet.${r.key}`}
          <div class="endpoint" role="group" aria-label="Telnet target {i + 1}">
            <span class="kind label">TELNET</span>
            <div class="lr-field address">
              <label class="lr-visually-hidden" for="{uid}-{field}-address">Telnet address {i + 1}</label>
              <input
                id="{uid}-{field}-address"
                class="lr-input lr-input--mono"
                autocomplete="off"
                spellcheck="false"
                placeholder="Address"
                bind:value={r.address}
                aria-invalid={err(`${field}.address`) ? 'true' : undefined}
              />
            </div>
            <div class="lr-field port">
              <label class="lr-visually-hidden" for="{uid}-{field}-port">Telnet port {i + 1}</label>
              <input
                id="{uid}-{field}-port"
                class="lr-input lr-input--mono"
                inputmode="numeric"
                autocomplete="off"
                placeholder={String(defaultTelnetPort)}
                bind:value={r.port}
                aria-invalid={err(`${field}.port`) ? 'true' : undefined}
              />
            </div>
            <button type="button" class="remove" aria-label="Remove Telnet target {i + 1}" title="Remove" onclick={() => removeTelnet(r.key)}>
              <X size={16} aria-hidden="true" />
            </button>
            {#if err(`${field}.address`) || err(`${field}.port`)}
              <p class="lr-field__error row-msg" role="alert">{err(`${field}.address`) || err(`${field}.port`)}</p>
            {/if}
          </div>
        {/each}
        <div class="adders">
          <Button variant="ghost" onclick={addTelnet} disabled={telnetRows.length >= maxTelnetTargets}>
            {#snippet icon()}<Plus size={16} aria-hidden="true" />{/snippet}
            Add Telnet target
          </Button>
        </div>
        {#if err('telnet')}<p class="lr-field__error" role="alert">{err('telnet')}</p>{/if}
      </fieldset>
    {:else if isAdmin && telnetPolicy === 'off'}
      <p class="small muted">
        Telnet is off in this workspace. Turn it on in
        <a href="{pages.workspaceSettings.href}?{new URLSearchParams({ w: workspace.id })}#telnet">Workspace settings</a> to add Telnet targets.
      </p>
    {/if}

    <fieldset class="section">
      <legend class="label section-title">Settings</legend>
      <p class="small muted">Empty fields inherit from the folder. Set a field to override it for this host only.</p>
      <div class="grid two">
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-jump">Jump host</label>
          <select id="{uid}-jump" class="lr-input" bind:value={form.jumpHost} aria-describedby="{uid}-jump-help">
            <option value="">Inherit</option>
            {#each hosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}
          </select>
          <p id="{uid}-jump-help" class="lr-field__help">{hint('jump_host')}</p>
        </div>

        <div class="grid two tight">
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-port">SSH port</label>
            <input
              id="{uid}-port"
              class="lr-input lr-input--mono"
              inputmode="numeric"
              autocomplete="off"
              placeholder={String(inherited?.ssh_port.value ?? 22)}
              bind:value={form.sshPort}
              aria-invalid={err('ssh_port') ? 'true' : undefined}
              aria-describedby={described('ssh_port', 'x')}
            />
            {#if err('ssh_port')}<p id="{uid}-ssh_port-error" class="lr-field__error">{err('ssh_port')}</p>
            {:else}<p id="{uid}-ssh_port-help" class="lr-field__help">{hint('ssh_port')}</p>{/if}
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-font">Terminal font size</label>
            <input
              id="{uid}-font"
              class="lr-input lr-input--mono"
              inputmode="numeric"
              autocomplete="off"
              placeholder={String(inherited?.terminal_font_size.value ?? 14)}
              bind:value={form.fontSize}
              aria-invalid={err('terminal_font_size') ? 'true' : undefined}
              aria-describedby={described('terminal_font_size', 'x')}
            />
            {#if err('terminal_font_size')}<p id="{uid}-terminal_font_size-error" class="lr-field__error">{err('terminal_font_size')}</p>
            {:else}<p id="{uid}-terminal_font_size-help" class="lr-field__help">{hint('terminal_font_size')}</p>{/if}
          </div>
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-stats">Host statistics</label>
          <select id="{uid}-stats" class="lr-input" bind:value={form.hostStats} aria-describedby="{uid}-stats-help">
            <option value="">Inherit</option>
            <option value="on">On</option>
            <option value="off">Off</option>
          </select>
          <p id="{uid}-stats-help" class="lr-field__help">{hint('host_stats')}. {hostStatsHelp}</p>
        </div>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-tags">Tags</label>
        <textarea
          id="{uid}-tags"
          class="lr-input lr-input--mono"
          rows="2"
          placeholder="role:web"
          bind:value={form.tags}
          aria-invalid={err('tags') ? 'true' : undefined}
          aria-describedby={described('tags', 'x')}
        ></textarea>
        {#if err('tags')}<p id="{uid}-tags-error" class="lr-field__error">{err('tags')}</p>
        {:else}<p id="{uid}-tags-help" class="lr-field__help">One key:value per line. The host also gets its folders' default tags.</p>{/if}
      </div>
      {#if err('settings')}<p class="lr-field__error" role="alert">{err('settings')}</p>{/if}
    </fieldset>
      </div>
    </details>

    {#if err('form')}<p class="lr-field__error" role="alert">{err('form')}</p>{/if}
    {#if sameName || taken}
      <div class="lr-dialog__notice" role="status">
        A host with this name exists already. Change the name, or
        <button type="button" class="lr-btn lr-btn--secondary" onclick={() => create(true)} disabled={busy}>Add as copy</button>
        to create it as "{form.name.trim()} (copy)".
      </div>
    {/if}
    {#if created}<p class="small" role="status">{created}</p>{/if}
    <div class="footer">
      <label class="lr-setting__toggle small">
        <input type="checkbox" bind:checked={another} />
        Create another
      </label>
      <div class="lr-dialog__actions">
        <Button onclick={onClose} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Creating…' : 'Create host'}</Button>
      </div>
    </div>
  </form>
</Dialog>
{#if made}<PublicKeyDialog workspace={workspace.id} profile={made.profile} onClose={made.done} />{/if}

<style>
  .grid {
    display: grid;
    gap: var(--space-4);
  }
  .grid.tight {
    gap: var(--space-3);
  }
  @media (min-width: 40rem) {
    .grid.two {
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    }
  }
  .section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    margin: 0;
    padding: var(--space-4) 0 0;
    border: none;
    border-top: 1px solid var(--border-100);
    min-width: 0;
  }
  .section-title {
    float: left;
    width: 100%;
    padding: 0;
    color: var(--ink-100);
    text-transform: uppercase;
  }
  .section-title + * {
    clear: both;
  }
  .lr-field__help,
  .lr-field__error {
    margin: 0;
  }
  .muted {
    margin: 0;
    color: var(--ink-200);
  }
  .typed {
    gap: var(--space-4);
  }
  .endpoint {
    display: grid;
    grid-template-columns: 3.5rem minmax(0, 1fr) 5rem auto;
    align-items: center;
    gap: var(--space-2);
  }
  .endpoint:has(.driver) {
    grid-template-columns: 3.5rem minmax(0, 1fr) 5rem 9rem auto;
  }
  .kind {
    color: var(--ink-200);
  }
  .row-msg {
    grid-column: 2 / -1;
    margin: 0;
  }
  .remote {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
  .test {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }
  .fingerprint {
    overflow-wrap: anywhere;
  }
  summary {
    cursor: pointer;
    color: var(--ink-100);
    padding: var(--space-2) 0;
  }
  summary:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  .more {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }
  .remove {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 2.25rem;
    height: 2.25rem;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--ink-200);
    cursor: pointer;
  }
  .remove:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }
  .remove:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  .adders {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  .footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
  }
  @media (max-width: 30rem) {
    .endpoint,
    .endpoint:has(.driver) {
      grid-template-columns: minmax(0, 1fr) 5rem auto;
    }
    .kind {
      grid-column: 1 / -1;
    }
    .driver {
      grid-column: 1 / 3;
    }
    .row-msg {
      grid-column: 1 / -1;
    }
  }
</style>
