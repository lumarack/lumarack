<!--
  Creates a profile, or changes one's name, username, secret or key comment. An
  SSH key can be generated on the server instead of pasted. The secret
  field never shows a stored secret, the browser is asked not to fill or
  save it, and it is cleared after every submit, whatever the result.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { getHost, getSettings, testLogin } from '../workspace/api';
  import HostsUsing from './HostsUsing.svelte';
  import LoginTest from './LoginTest.svelte';
  import KeyFields from './KeyFields.svelte';
  import { emptyDraft, forgetSecret, keyError, keyParts, noPassphrase, noManager } from './login';
  import { createProfile, profileUsage, updateProfile, type Usage, type Generate, type Kind, type Profile, type SecretType } from './api';

  interface Props {
    workspace: string;
    /** The profile to change; absent to create one. */
    profile?: Profile;
    /** generated is the new profile when the server made its key. */
    onDone: (generated?: Profile) => void;
    onClose: () => void;
  }

  let { workspace, profile, onDone, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  // The dialog is opened for one profile; later prop changes do not reset it.
  const old = untrack(() => profile);

  let name = $state(old?.name ?? '');
  let username = $state(old?.username ?? '');
  let kind = $state<Kind>(old?.kind ?? 'ssh');
  let secretType = $state<SecretType>(old?.secretType ?? 'password');
  let draft = $state(emptyDraft());
  let source = $state<'generate' | 'paste'>('generate');
  let generate = $state<Generate>('ed25519');
  let comment = $state(old?.comment ?? '');
  let error = $state('');
  let busy = $state(false);

  // BMC and VNC profiles hold a password only.
  const type = $derived<SecretType>(kind === 'ssh' ? secretType : 'password');
  const isKey = $derived(type === 'private_key');
  const generating = $derived(!old && isKey && source === 'generate');
  const secretLabel = $derived(old ? `New ${isKey ? 'private key' : 'password'}` : isKey ? 'Private key' : 'Password');

  /** Who a change reaches, and the host a test runs on. */
  let usage = $state<Usage | null>(null);
  let testHost = $state('');
  async function readUsage(id: string) {
    const res = await profileUsage(api, workspace, id);
    if (!res.ok) return;
    usage = res.data;
    testHost = res.data.loginHosts[0]?.id ?? '';
  }
  if (old) void readUsage(old.id);

  function test() {
    if (!draft.secret) return `Enter the new ${isKey ? 'key' : 'password'} first.`;
    if (isKey && (keyError(draft) || noPassphrase(draft))) return keyError(draft) || noPassphrase(draft);
    // What was typed at the click is tried, or nothing: never half of what comes next.
    const at = { host: testHost, username, type, secret: draft.secret, ...(isKey && draft.file?.info?.locked ? { passphrase: draft.passphrase } : {}) };
    return (async () => {
      const [host, settings] = await Promise.all([
        getHost(api, workspace, at.host),
        getSettings(api, workspace, { host: at.host }),
      ]);
      if (!host.ok) return host;
      if (!settings.ok) return settings;
      if (at.host !== testHost || at.username !== username || at.type !== type || at.secret !== draft.secret)
        return { ok: true as const, status: 200, data: { result: 'unclear' as const, message: 'Changed meanwhile: nothing was tried.' } };
      const e = host.data.endpoints.find((x) => x.kind === kind && (kind !== 'vnc' || x.credential === old?.id));
      if (!e) return { ok: true as const, status: 200, data: { result: 'unclear' as const, message: 'This host has no endpoint to try it on.' } };
      // The setting "SSH user" replaces the user name, as when connecting. A
      // stored consent for a VNC path is the server's to check.
      const user = (kind === 'ssh' && String(settings.data.resolved.ssh_user.value ?? '')) || at.username;
      return testLogin(api, workspace, at.host, e.id, { kind, username: kind === 'vnc' ? '' : user, secretType: at.type, secret: at.secret, ...(at.passphrase ? { passphrase: at.passphrase } : {}) });
    })();
  }

  // Changing the kind or secret type clears what was typed, so a password
  // never shows in the key field (or a key goes out as a password).

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = isKey && !generating && (draft.secret || !old) ? keyError(draft) : '';
    if (error) return;
    busy = true;
    const sent = draft.secret ? { secret: draft.secret, ...(isKey ? keyParts(draft) : {}) } : {};
    forgetSecret(draft);
    let res;
    if (old) {
      const change: Parameters<typeof updateProfile>[3] = { ...sent };
      if (isKey && comment !== old.comment) change.comment = comment;
      if (name !== old.name) change.name = name;
      if (username !== old.username) change.username = username;
      if (Object.keys(change).length === 0) {
        busy = false;
        onClose();
        return;
      }
      if (old.revision) change.revision = old.revision;
      res = await updateProfile(api, workspace, old.id, change);
    } else {
      const made = generating ? { generate } : sent;
      const about = isKey && comment ? { comment } : {};
      res = await createProfile(api, workspace, { name, kind, secretType: type, username, ...made, ...about });
    }
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    onDone(generating ? res.data : undefined);
  }

  function close() {
    forgetSecret(draft);
    if (!busy) onClose();
  }
</script>

<Dialog title={old ? `Change profile ${old.name}` : 'New credential profile'} onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <Input label="Name" required autocomplete="off" bind:value={name} />
    {#if !old}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-kind">Kind</label>
        <select id="{uid}-kind" class="lr-input" bind:value={kind} onchange={() => forgetSecret(draft)}>
          <option value="ssh">SSH</option>
          <option value="bmc">BMC</option>
          <option value="vnc">VNC</option>
        </select>
      </div>
      {#if kind === 'ssh'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-type">Secret type</label>
          <select id="{uid}-type" class="lr-input" bind:value={secretType} onchange={() => forgetSecret(draft)}>
            <option value="password">Password</option>
            <option value="private_key">Private key</option>
          </select>
        </div>
      {/if}
    {/if}
    <Input
      label="Username"
      required={kind !== 'vnc'}
      autocomplete="off"
      bind:value={username}
      help={kind === 'vnc' ? 'May be empty: VNC sends no user name.' : ''}
    />
    {#if !old && isKey}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-source">Key</label>
        <select id="{uid}-source" class="lr-input" bind:value={source} onchange={() => forgetSecret(draft)}>
          <option value="generate">Generate a new key</option>
          <option value="paste">Import an existing key</option>
        </select>
      </div>
    {/if}
    {#if generating}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-generate">Key type</label>
        <select id="{uid}-generate" class="lr-input" bind:value={generate} aria-describedby="{uid}-generate-help">
          <option value="ed25519">Ed25519 (recommended)</option>
          <option value="rsa3072">RSA 3072</option>
          <option value="rsa4096">RSA 4096</option>
        </select>
        <p id="{uid}-generate-help" class="lr-field__help">
          The server makes the key and stores it encrypted. Choose RSA only for devices that do not accept Ed25519.
        </p>
      </div>
    {:else if isKey}
      <KeyFields {workspace} bind:draft label={secretLabel} required={!old} help={old ? 'Leave empty to keep the stored key.' : 'Stored encrypted; only admins can reveal it.'} />
    {:else}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-secret">{secretLabel}</label>
        <input
          {...noManager}
          id="{uid}-secret"
          class="lr-input"
          type="password"
          autocomplete="new-password"
          required={!old}
          aria-describedby="{uid}-secret-help"
          bind:value={draft.secret}
        />
        <p id="{uid}-secret-help" class="lr-field__help">
          {#if old}Leave empty to keep the stored password.{:else}Stored encrypted; only admins can reveal it.{/if}
          {#if kind === 'vnc'}VNC reads the first 8 characters of a password only. Assign the profile in a host’s VNC endpoint.{/if}
        </p>
      </div>
    {/if}
    {#if isKey}
      <Input label="Key comment" autocomplete="off" maxlength={128} bind:value={comment} />
    {/if}
    {#if old && usage}
      <HostsUsing {usage} />
      {#if usage.loginTotal > 0}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-test">Try the new login on</label>
          <select id="{uid}-test" class="lr-input" data-transient bind:value={testHost}>
            {#each usage.loginHosts as h (h.id)}<option value={h.id}>{h.name}{h.environment ? ` (${h.environment})` : ''}</option>{/each}
          </select>
        </div>
        <LoginTest of={[username, draft.secret, draft.passphrase, testHost]} run={test} />
      {/if}
      <p class="lr-field__help">A changed user name, password or key can be put back for up to 72 hours.</p>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={busy}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={busy}>{old ? 'Save' : generating ? (busy ? 'Generating…' : 'Generate key') : 'Create'}</Button>
    </div>
  </form>
</Dialog>
