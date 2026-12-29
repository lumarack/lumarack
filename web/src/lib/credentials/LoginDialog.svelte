<!--
  The login of one host (R0.13): change the stored one for every host that
  uses it, give this host its own, use another stored one, or inherit. It is
  opened from the host and from a refused login. What the current login is
  used for is read first, so that "all hosts" is never a surprise. A test is
  one attempt, when asked. The server decides every right.
-->
<script lang="ts">
  import { errorText, getApi, type ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';
  import { getHost, getSettings, setHostLogin, testLogin, type HostDetail, type LoginChange, type LoginTest as Tried, type Settings } from '../workspace/api';
  import { listProfiles, profileUsage, updateProfile, type Kind, type Profile, type Usage } from './api';
  import HostsUsing from './HostsUsing.svelte';
  import { consentHolds, draftError, emptyDraft, forgetSecret, generating, keyError, keyParts, loginInput, noPassphrase, profileText, provenPath } from './login';
  import LoginFields from './LoginFields.svelte';
  import LoginTest from './LoginTest.svelte';
  import PublicKeyDialog from './PublicKeyDialog.svelte';

  interface Props {
    workspace: string;
    hostId: string;
    hostName: string;
    kind: Kind;
    /** The VNC endpoint, or the one whose login was refused; else the first of the kind. */
    endpointId?: string;
    /** The host's folder as a path, for the choice that covers it. */
    folder?: string;
    /** Opened because the device refused the stored login. */
    refused?: boolean;
    /** Saved; the text says what changed. */
    onDone: (message: string) => void;
    onClose: () => void;
  }

  let { workspace, hostId, hostName, kind, endpointId, folder = '', refused = false, onDone, onClose }: Props = $props();

  type Mode = 'change' | 'new' | 'stored' | 'inherit';

  const api = getApi();
  const uid = $props.id();
  const kindText = $derived({ ssh: 'SSH', bmc: 'BMC', vnc: 'VNC' }[kind]);

  let host = $state<HostDetail | null>(null);
  let settings = $state<Settings | null>(null);
  let profiles = $state<Profile[]>([]);
  let usage = $state<Usage | null>(null);
  let loadError = $state('');
  let ready = $state(false);

  let mode = $state<Mode>('new');
  let draft = $state(emptyDraft());
  let storedId = $state('');
  let forFolder = $state(false);
  let consent = $state(false);
  let error = $state('');
  let busy = $state(false);
  let testRefused = $state(false);
  /** A key the server made: its public half is shown before the dialog ends. */
  let made = $state<{ profile: Profile; message: string } | null>(null);

  const endpoint = $derived(host?.endpoints.find((e) => (endpointId ? e.id === endpointId : e.kind === kind)) ?? null);
  const setting = $derived(kind === 'vnc' ? null : (settings?.resolved[`${kind}_credential_profile`] ?? null));
  const currentId = $derived(kind === 'vnc' ? (endpoint?.credential ?? '') : String(setting?.value ?? ''));
  const current = $derived(profiles.find((p) => p.id === currentId) ?? null);
  const own = $derived(kind === 'vnc' ? !!currentId : setting?.source === 'host');
  const environment = $derived((settings?.resolved.environment.value ?? null) as Environment | null);
  const inFolder = $derived(!!host?.host.folderId);
  const others = $derived(profiles.filter((p) => p.kind === kind && p.id !== currentId));
  /** ssh_user replaces the user name of whichever login is used. */
  const sshUser = $derived(kind === 'ssh' ? String(settings?.resolved.ssh_user.value ?? '') : '');
  const fixedUser = $derived(current && sshUser && sshUser !== current.username ? sshUser : undefined);
  const needsConsent = $derived(kind === 'vnc' && !!endpoint && !provenPath(endpoint) && (mode === 'new' || mode === 'stored'));
  const secretWord = $derived(current?.secretType === 'private_key' ? 'key' : 'password');

  async function load() {
    loadError = '';
    const [h, s, p] = await Promise.all([
      getHost(api, workspace, hostId),
      getSettings(api, workspace, { host: hostId }),
      listProfiles(api, workspace),
    ]);
    if (!h.ok || !s.ok || !p.ok) {
      loadError = errorText(!h.ok ? h : !s.ok ? s : (p as Extract<typeof p, { ok: false }>));
      return;
    }
    host = h.data;
    settings = s.data;
    profiles = p.data;
    if (current) {
      const u = await profileUsage(api, workspace, current.id);
      if (!u.ok) {
        loadError = errorText(u);
        return;
      }
      usage = u.data;
      draft.username = current.username;
    } else if (sshUser) draft.username = sshUser;
    // One host only: "for all" is this host. Otherwise the choice that touches no other host comes first.
    mode = current && usage && usage.loginTotal <= 1 ? 'change' : 'new';
    // A consent given for another path is asked again.
    consent = !!endpoint && consentHolds(endpoint, String(settings.resolved.jump_host?.value ?? ''));
    ready = true;
  }

  function choose(m: Mode) {
    mode = m;
    error = '';
    forgetSecret(draft);
    if (m === 'change' && current) draft.username = current.username;
  }

  function run(): Promise<ApiResult<Tried>> | string {
    if (!endpoint) return `This host has no ${kindText} endpoint to test on.`;
    const change = mode === 'change' && current;
    const d = change ? { ...draft, secretType: current.secretType, source: 'paste' as const } : draft;
    const stop = draftError(kind, d) || noPassphrase(d);
    if (stop) return stop;
    return testLogin(api, workspace, hostId, endpoint.id, {
      kind,
      username: kind === 'vnc' ? '' : change && fixedUser ? fixedUser : d.username.trim(),
      secretType: d.secretType,
      secret: d.secret,
      ...(d.secretType === 'private_key' && d.file?.info?.locked ? { passphrase: d.passphrase } : {}),
      // Otherwise the server goes by the stored consent, for the path it was given for.
      ...(needsConsent && consent ? { unverified: true } : {}),
    });
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !ready) return;
    error = '';
    if (mode === 'change') return void (await changeStored());
    if (mode === 'new') error = draftError(kind, draft);
    if (mode === 'stored' && !storedId) error = 'Choose a stored login.';
    if (error) return;
    const at = kind === 'vnc' ? { endpointId: endpoint?.id ?? '', ...(needsConsent && consent ? { unverified: true } : {}) } : {};
    let change: LoginChange;
    if (mode === 'inherit') change = { kind, inherit: true, ...at };
    else if (mode === 'stored') change = { kind, profileId: storedId, ...(forFolder ? { forFolder } : {}), ...at };
    else change = { ...loginInput(kind, draft, forFolder), ...at };
    const makes = mode === 'new' && generating(kind, draft);
    busy = true;
    const res = await setHostLogin(api, workspace, hostId, change);
    if (!res.ok) {
      busy = false;
      error = errorText(res);
      return;
    }
    forgetSecret(draft);
    const message = mode === 'inherit' ? `The ${kindText} login of ${hostName} is ${kind === 'vnc' ? 'no longer stored' : 'inherited now'}.` : `The ${kindText} login of ${hostName} is saved.`;
    if (makes) {
      const id = res.data.resolved.ssh_credential_profile.value;
      const p = await listProfiles(api, workspace);
      const profile = p.ok ? p.data.find((x) => x.id === id) : undefined;
      busy = false;
      if (profile) {
        made = { profile, message };
        return;
      }
    }
    busy = false;
    onDone(message);
  }

  async function changeStored() {
    if (!current) return;
    const username = draft.username.trim();
    if (kind !== 'vnc' && !username) error = 'Enter the user name.';
    else if (!draft.secret && username === current.username) error = `Enter the new ${secretWord}.`;
    else if (draft.secret && current.secretType === 'private_key') error = keyError(draft);
    if (error) return;
    busy = true;
    const res = await updateProfile(api, workspace, current.id, {
      ...(username !== current.username ? { username } : {}),
      ...(draft.secret ? { secret: draft.secret, ...(current.secretType === 'private_key' ? keyParts(draft) : {}) } : {}),
      ...(current.revision ? { revision: current.revision } : {}),
    });
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    forgetSecret(draft);
    onDone(`${res.data.name} is changed.${res.data.previous ? ` The earlier login can be put back until ${new Date(res.data.previous.expiresAt).toLocaleString()} under Credential profiles.` : ''}`);
  }

  function close() {
    if (busy) return;
    forgetSecret(draft);
    onClose();
  }

  void load();
</script>

{#if made}
  {@const m = made}
  <PublicKeyDialog {workspace} profile={m.profile} onClose={() => onDone(m.message)} />
{:else}
  <Dialog title="{kindText} login of {hostName}" onClose={close}>
    {#if loadError}
      <p class="lr-field__error" role="alert">{loadError}</p>
      <div class="lr-dialog__actions"><Button onclick={close}>Close</Button><Button variant="primary" onclick={load}>Try again</Button></div>
    {:else if !ready}
      <p class="lr-dialog__body" role="status">Reading the login…</p>
    {:else}
      <form class="lr-dialog__form" onsubmit={save} novalidate>
        {#if environment}<p class="small">{hostName} <EnvironmentTag {environment} /></p>{/if}
        {#if refused}
          <p class="lr-dialog__notice" role="status">
            {hostName} refused the stored login. Repeated wrong passwords can lock the account. Enter the right one here{#if kind === 'bmc'},
              soon: the hourly status check tries the stored one again{/if}.
          </p>
        {/if}
        <p class="lr-dialog__body">
          {#if current}
            Now: <span class="lr-dialog__value">{profileText(current)}</span>{own ? ', set on this host.' : ', from its folder.'}
          {:else if currentId}
            Now: a stored login that could not be found.
          {:else}
            No {kindText} login is stored for this host.
          {/if}
        </p>
        <fieldset class="modes">
          <legend class="lr-field__label">What do you want to do?</legend>
          {#if current}
            <label class="lr-setting__toggle small">
              <input type="radio" name="{uid}-mode" checked={mode === 'change'} onchange={() => choose('change')} />
              {#if usage && usage.loginTotal > 1}Change it for all {usage.loginTotal} hosts that use it{:else}Change the {secretWord}{/if}
            </label>
          {/if}
          <label class="lr-setting__toggle small">
            <input type="radio" name="{uid}-mode" checked={mode === 'new'} onchange={() => choose('new')} />
            {current ? 'Enter another login for this host only' : 'Enter a login'}
          </label>
          {#if others.length}
            <label class="lr-setting__toggle small">
              <input type="radio" name="{uid}-mode" checked={mode === 'stored'} onchange={() => choose('stored')} />
              Use another stored login
            </label>
          {/if}
          {#if own && (kind === 'vnc' || inFolder)}
            <label class="lr-setting__toggle small">
              <input type="radio" name="{uid}-mode" checked={mode === 'inherit'} onchange={() => choose('inherit')} />
              {kind === 'vnc' ? 'Store none: type the password when connecting' : 'Use the login of its folder'}
            </label>
          {/if}
        </fieldset>

        {#if mode === 'change' && current}
          {#if usage && usage.loginTotal > 1}<HostsUsing {usage} />{/if}
          <LoginFields {workspace} {kind} bind:draft fixedType={current.secretType} {fixedUser} />
          {#if fixedUser !== undefined}
            <p class="lr-field__help">The setting "SSH user" gives this host its user name, not the stored login.</p>
          {/if}
        {:else if mode === 'new'}
          <LoginFields
            {workspace}
            {kind}
            bind:draft
            profiles={others}
            onUse={(id) => {
              choose('stored');
              storedId = id;
            }}
          />
        {:else if mode === 'stored'}
          <div class="lr-field">
            <label class="lr-field__label" for="{uid}-stored">Stored login</label>
            <select id="{uid}-stored" class="lr-input" bind:value={storedId}>
              <option value="" disabled>Choose a login</option>
              {#each others as p (p.id)}<option value={p.id}>{profileText(p)}</option>{/each}
            </select>
          </div>
        {/if}

        {#if (mode === 'new' || mode === 'stored') && kind !== 'vnc' && inFolder}
          <label class="lr-setting__toggle small">
            <input type="checkbox" bind:checked={forFolder} aria-describedby="{uid}-folder-help" />
            Use it for the whole folder{folder ? ` ${folder}` : ''}
          </label>
          {#if forFolder}
            <p id="{uid}-folder-help" class="lr-field__help">
              It becomes the login of every host in this folder and the folders below that has no login of its own. It is sent
              only to hosts whose identity an admin confirmed.
              {#if kind === 'ssh'}Its user name replaces the folder's setting "SSH user", also for hosts with a login of their own.{/if}
            </p>
          {/if}
        {/if}
        {#if needsConsent}
          <label class="lr-setting__toggle small">
            <input type="checkbox" bind:checked={consent} aria-describedby="{uid}-consent-help" />
            Use the password on this path without verifying the server
          </label>
          <p id="{uid}-consent-help" class="lr-field__help">
            VNC cannot prove who the server is: whoever answers at this address could learn the password. Without this it is used
            only through SSH to the host itself.
          </p>
        {/if}

        {#if endpoint && (mode === 'change' || (mode === 'new' && !generating(kind, draft)))}
          <LoginTest of={[mode, draft.username, draft.secretType, draft.secret, draft.passphrase, consent]} {run} bind:refused={testRefused} />
        {/if}
        {#if testRefused}<p class="lr-dialog__notice">You can still save it, for example when the device gets this password later.</p>{/if}
        {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={close} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Saving…' : mode === 'change' && usage && usage.loginTotal > 1 ? `Change for ${usage.loginTotal} hosts` : 'Save login'}
          </Button>
        </div>
      </form>
    {/if}
  </Dialog>
{/if}

<style>
  .modes {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: none;
    min-width: 0;
  }
  .modes legend {
    padding: 0;
    margin-bottom: var(--space-2);
  }
  p {
    margin: 0;
  }
</style>
