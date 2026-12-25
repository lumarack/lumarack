<!-- Where the messages of a workspace's alerts go (R0.17). -->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import { utc } from '../audit/api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { deleteChannel, listChannels, saveChannel, testChannel, type Channel } from './api';
  import ChannelDialog from './ChannelDialog.svelte';
  import { channelNames, sendWords } from './words';

  let { workspace }: { workspace: string } = $props();

  const api = getApi();
  let channels = $state<Channel[] | null>(null);
  let error = $state('');
  let busy = $state('');
  let tested = $state<Record<string, string>>({});
  let editing = $state<{ channel: Channel | null } | null>(null);
  let removing = $state<Channel | null>(null);

  async function load() {
    const res = await listChannels(api, workspace);
    if (res.ok) {
      channels = res.data;
      error = '';
    } else error = errorText(res);
  }

  async function toggle(c: Channel) {
    busy = c.id;
    error = '';
    const res = await saveChannel(api, workspace, c.id, {
      name: c.name,
      kind: c.kind,
      enabled: !c.enabled,
      mail: c.mail,
      internal: c.internal,
      ca: c.ca,
      secret: null,
    });
    busy = '';
    await load();
    if (!res.ok) error = res.code === 'needs_secret' ? sendWords(res.code) : errorText(res);
  }

  async function test(c: Channel) {
    busy = c.id;
    tested[c.id] = 'Sending…';
    const res = await testChannel(api, workspace, c.id);
    busy = '';
    const said = !res.ok ? errorText(res) : res.data.ok ? 'The test message was sent.' : sendWords(res.data.error);
    await load();
    tested[c.id] = said;
  }

  async function remove() {
    const c = removing!;
    busy = c.id;
    const res = await deleteChannel(api, workspace, c.id);
    busy = '';
    removing = null;
    await load();
    if (!res.ok) error = errorText(res);
  }

  function done() {
    editing = null;
    void load();
  }

  const server = (c: Channel) => (c.kind === 'email' ? `${c.mail.host}:${c.mail.port}` : c.server);

  void load();
</script>

<section class="channels" aria-labelledby="channels-title">
  <h2 class="heading-2" id="channels-title">Channels</h2>
  <p class="small muted">Where messages go. A message holds the host name, its environment, the problem and the time. Never logs, commands or passwords.</p>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if channels === null}
    {#if !error}<p class="small muted" role="status">Loading the channels…</p>{/if}
  {:else}
    {#if channels.length === 0}
      <p class="small">No channel yet, so problems are only shown in Lumarack.</p>
    {:else}
      <ul aria-label="Channels">
        {#each channels as c (c.id)}
          <li>
            <div class="row">
              <span class="strong">{c.name}</span>
              <span class="small muted">{channelNames[c.kind]} · <span class="mono-small">{server(c)}</span></span>
              <label class="choice small">
                <input type="checkbox" checked={c.enabled} disabled={busy === c.id} onchange={() => toggle(c)} />
                On <span class="lr-visually-hidden">{c.name}</span>
              </label>
            </div>
            <p class="small muted">
              {c.lastOk ? `Last sent ${utc(c.lastOk)}.` : 'Nothing was sent yet.'}
              {#if c.lastError}<span class="wrong">Last error{c.lastErrorAt ? ` ${utc(c.lastErrorAt)}` : ''}: {sendWords(c.lastError)}</span>{/if}
            </p>
            <div class="row">
              <Button disabled={busy === c.id} onclick={() => test(c)}>Send test message <span class="lr-visually-hidden">to {c.name}</span></Button>
              <Button onclick={() => (editing = { channel: c })}>Edit <span class="lr-visually-hidden">{c.name}</span></Button>
              <Button variant="ghost" onclick={() => (removing = c)}>Delete <span class="lr-visually-hidden">{c.name}</span></Button>
            </div>
            {#if tested[c.id]}<p class="small" role="status">{tested[c.id]}</p>{/if}
          </li>
        {/each}
      </ul>
    {/if}
    <div><Button onclick={() => (editing = { channel: null })}>Add channel</Button></div>
  {/if}
</section>

{#if editing}
  <ChannelDialog {workspace} channel={editing.channel} onDone={done} onClose={() => (editing = null)} />
{/if}

{#if removing}
  <Dialog title="Delete {removing.name}?" onClose={() => (removing = null)}>
    <p class="lr-dialog__body">No more messages go to it, and messages that wait for it are dropped. The saved password or address is removed.</p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (removing = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy !== ''} onclick={remove}>Delete channel</Button>
    </div>
  </Dialog>
{/if}

<style>
  .channels {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  li {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3) 0;
    border-bottom: 1px solid var(--border-100);
    overflow-wrap: anywhere;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .choice {
    display: inline-flex;
    gap: var(--space-2);
    align-items: center;
  }

  .strong {
    font-weight: 600;
  }

  .wrong {
    color: var(--ink-100);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
