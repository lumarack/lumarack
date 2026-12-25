<!--
  Adds or changes a channel (R0.17, T204). The password and a webhook's
  address are write-only: they are sent only when typed, and dropped from
  this page as soon as they are sent.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { channelKinds, saveChannel, type Channel, type ChannelKind } from './api';
  import { channelNames, sendWords } from './words';

  interface Props {
    workspace: string;
    /** The channel to change; null adds one. */
    channel: Channel | null;
    onDone: () => void;
    onClose: () => void;
  }

  let { workspace, channel, onDone, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  // svelte-ignore state_referenced_locally
  const was = channel;
  let kind = $state<ChannelKind>(was?.kind ?? 'email');
  let name = $state(was?.name ?? '');
  let host = $state(was?.mail.host ?? '');
  let implicit = $state(was?.mail.implicit ?? false);
  let port = $state(String(was?.mail.port || 587));
  let username = $state(was?.mail.username ?? '');
  let from = $state(was?.mail.from ?? '');
  let to = $state(was?.mail.to.join('\n') ?? '');
  let internal = $state(was?.internal ?? false);
  let ca = $state(was?.ca ?? '');
  let secret = $state('');
  let pending = $state(false);
  let error = $state('');
  /** The server asked for the secret again. */
  let needed = $state(false);

  const email = $derived(kind === 'email');
  const recipients = $derived(
    to
      .split(/[\n,;]+/)
      .map((t) => t.trim())
      .filter(Boolean),
  );
  const saved = $derived(!!was?.hasSecret);
  const portOk = $derived(/^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535);
  const ready = $derived(
    name.trim() !== '' &&
      (email
        ? host.trim() !== '' && portOk && from.trim() !== '' && recipients.length >= 1 && recipients.length <= 10 && (!username.trim() || saved || secret !== '')
        : saved || secret !== '') &&
      (!needed || secret !== ''),
  );

  function mode(event: Event) {
    implicit = (event.currentTarget as HTMLSelectElement).value === 'tls';
    if (port === '465' || port === '587') port = implicit ? '465' : '587';
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !ready) return;
    pending = true;
    error = '';
    const request = saveChannel(api, workspace, was?.id ?? null, {
      name: name.trim(),
      kind,
      enabled: was?.enabled ?? true,
      mail: email
        ? { host: host.trim(), port: Number(port), implicit, username: username.trim(), from: from.trim(), to: recipients }
        : { host: '', port: 0, implicit: false, username: '', from: '', to: [] },
      internal,
      ca: ca.trim(),
      secret: secret === '' ? null : secret,
    });
    secret = '';
    const res = await request;
    pending = false;
    if (res.ok) return onDone();
    if (res.code === 'needs_secret') needed = true;
    error = res.code && ['needs_secret', 'internal_address', 'denied_address'].includes(res.code) ? sendWords(res.code) : errorText(res);
  }
</script>

<Dialog title={was ? `Change ${was.name}` : 'Add a channel'} onClose={() => !pending && onClose()} wide>
  <form class="lr-dialog__form" onsubmit={save}>
    <p class="lr-dialog__body">A message holds the host name, its environment, the problem and the time. Never logs, commands or passwords.</p>
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-kind">Kind</label>
      <select id="{uid}-kind" class="lr-input" bind:value={kind} disabled={!!was}>
        {#each channelKinds as k (k)}<option value={k}>{channelNames[k]}</option>{/each}
      </select>
    </div>
    <Input label="Name" bind:value={name} maxlength={64} autocomplete="off" />
    {#if email}
      <Input label="Mail server" help="Such as smtp.example.com." mono bind:value={host} autocomplete="off" spellcheck={false} />
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-tls">Encryption</label>
        <select id="{uid}-tls" class="lr-input" value={implicit ? 'tls' : 'starttls'} onchange={mode}>
          <option value="tls">TLS from the start (465)</option>
          <option value="starttls">STARTTLS (587)</option>
        </select>
      </div>
      <Input label="Port" bind:value={port} inputmode="numeric" autocomplete="off" />
      <Input label="User name" help="Leave empty if the server needs no login." bind:value={username} autocomplete="off" spellcheck={false} />
      <Input
        label="Password"
        type="password"
        help={saved ? 'Saved. Type only to change it.' : 'It is stored encrypted and never shown again.'}
        bind:value={secret}
        autocomplete="off"
      />
      <Input label="Sender" help="The address the messages come from." bind:value={from} autocomplete="off" spellcheck={false} />
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-to">Recipients</label>
        <textarea id="{uid}-to" class="lr-input" rows="3" bind:value={to} autocomplete="off" spellcheck="false"></textarea>
        <p class="lr-field__help">One address per line, at most 10.</p>
      </div>
    {:else}
      <Input
        label="Webhook address"
        type="password"
        help={saved ? 'Saved. Type only to change it.' : 'An https address. Whoever knows it can post there, so it is never shown again.'}
        bind:value={secret}
        autocomplete="off"
        spellcheck={false}
      />
      {#if saved}<p class="lr-field__help">Changing the internal tick or the certificate authority needs the address again.</p>{/if}
    {/if}
    <label class="choice small"><input type="checkbox" bind:checked={internal} /> This server is inside my own network</label>
    <details>
      <summary class="small">More</summary>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-ca">Own certificate authority (PEM)</label>
        <textarea id="{uid}-ca" class="lr-input lr-input--mono" rows="4" bind:value={ca} autocomplete="off" spellcheck="false"></textarea>
        <p class="lr-field__help">Only for a server whose certificate your own authority signed.</p>
      </div>
    </details>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={pending || !ready}>{was ? 'Save channel' : 'Add channel'}</Button>
    </div>
  </form>
</Dialog>

<style>
  .choice {
    display: flex;
    gap: var(--space-2);
    align-items: baseline;
  }

  textarea {
    height: auto;
  }
</style>
