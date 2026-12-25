<!--
  A System's virtual media in the host detail panel (T9.9c): its slots and
  what each holds, insert, eject and "Boot from it once". Only members with
  power see it (the server checks again on every call, T79).

  Slots are read live from the BMC as the user, and each read is audited,
  so they are read only when asked and once after each action; nothing is
  polled. A sent action changes nothing here until that read shows it: no
  optimistic state (as T5.2c). Text from the BMC is shown as text only, and
  no token or image URL holding one ever reaches this page (T9.9 Decision 5).

  The desktop app has no built-in image serving (Decision 1): it mounts by
  URL only.
-->
<script lang="ts">
  import Disc from '@lucide/svelte/icons/disc-3';
  import { getApi } from '../api';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import {
    bootMedia,
    ejectMedia,
    getLibrary,
    getSlots,
    httpWarning,
    insertMedia,
    mediaErrorText,
    mountedText,
    type MediaLibrary,
    type MediaSlot,
    type MediaSource,
  } from '../redfish/media';
  import { getShell } from '../shell';
  import type { Environment } from '../types';
  import type { Workspace } from './api';
  import MediaConfirmDialog from './MediaConfirmDialog.svelte';
  import MediaInsertDialog from './MediaInsertDialog.svelte';

  interface Props {
    workspace: Workspace;
    hostId: string;
    endpointId: string;
    systemId: string;
    hostName: string;
    environment?: Environment | null;
    address?: string;
    /** Before an action asks: brings the host's environment up to date. */
    beforeAsk?: () => Promise<void>;
    /** The page is on screen; off it a question ends. */
    visible?: boolean;
  }

  let { workspace, hostId, endpointId, systemId, hostName, environment = null, address = '', beforeAsk, visible = true }: Props = $props();
  $effect(() => {
    if (!visible) asking = null;
  });

  const api = getApi();
  const uid = $props.id();
  const desktop = getShell()?.desktop?.() ?? false;

  /** Null until first read. */
  let slots = $state<MediaSlot[] | null>(null);
  let reading = $state(false);
  let error = $state('');
  /** The library; null until read, and never read on the desktop app. */
  let library = $state<MediaLibrary | null>(null);
  let libraryError = $state('');
  /** What the last action did, in words, until the next one. */
  let note = $state('');

  type Asking = { kind: 'insert'; slot: MediaSlot } | { kind: 'eject'; slot: MediaSlot } | { kind: 'boot' };
  let asking = $state<Asking | null>(null);
  /** Set when the panel goes away; a late answer then starts no read. */
  let destroyed = false;

  const clock = (d: Date) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  /** Inserted CD or DVD slots: what a one-time boot would start from. */
  const bootable = $derived((slots ?? []).filter((s) => s.inserted && (s.mediaTypes.includes('CD') || s.mediaTypes.includes('DVD'))));

  async function read() {
    if (reading || destroyed) return;
    reading = true;
    try {
      const res = await getSlots(api, workspace.id, hostId, endpointId, systemId);
      if (destroyed) return;
      if (res.ok) {
        slots = res.data;
        error = '';
      } else {
        // Keep what was shown; say it may be old.
        error = mediaErrorText(res);
      }
    } finally {
      reading = false;
    }
  }

  async function readLibrary() {
    if (desktop) return;
    const res = await getLibrary(api, workspace.id);
    if (destroyed) return;
    if (res.ok) {
      library = res.data;
      libraryError = '';
    } else {
      libraryError = mediaErrorText(res);
    }
  }

  function show() {
    void read();
    if (!library) void readLibrary();
  }

  async function ask(what: { kind: 'eject'; slot: MediaSlot } | { kind: 'boot' }) {
    const mine = question();
    await beforeAsk?.();
    if (!destroyed && visible && mine()) asking = what;
  }

  async function insert(slot: MediaSlot) {
    const mine = question();
    await beforeAsk?.();
    if (destroyed || !visible || !mine()) return;
    // The image list may have changed since the section opened.
    void readLibrary();
    asking = { kind: 'insert', slot };
  }

  function done(text: string) {
    asking = null;
    if (destroyed) return;
    note = `${text} at ${clock(new Date())}.`;
    void read();
  }

  $effect(() => () => {
    destroyed = true;
  });
</script>

<div class="media" role="group" aria-labelledby="{uid}-title">
  <p class="head">
    <span id="{uid}-title" class="label">Virtual media</span>
    {#if slots !== null}
      <Button variant="ghost" onclick={read} disabled={reading}>{reading ? 'Reading…' : 'Read again'}</Button>
    {/if}
  </p>
  {#if slots === null}
    <p class="small muted">The slots are read from the BMC with your credential when you ask, and the read is recorded.</p>
    <span>
      <Button onclick={show} disabled={reading}>{#snippet icon()}<Disc />{/snippet}{reading ? 'Reading…' : 'Show virtual media'}</Button>
    </span>
  {:else}
    {#if library?.enabled && library.scheme === 'http'}
      <p class="lr-dialog__notice small">This server serves images over plain HTTP. {httpWarning}</p>
    {/if}
    {#if desktop}
      <p class="small muted">The desktop app mounts images by URL only.</p>
    {/if}
    {#if slots.length === 0}
      <p class="small muted">The BMC offers no CD, DVD or USB virtual media slot for this system.</p>
    {:else}
      <ul class="slots">
        {#each slots as s (s.id)}
          <li class="slot">
            <span class="mono-small">{s.id}</span>
            <span class="small muted">{s.mediaTypes.join(', ')}</span>
            <span class="small value">{mountedText(s)}</span>
            {#if s.inserted}
              <Button onclick={() => void ask({ kind: 'eject', slot: s })} aria-label="Eject {s.id}">Eject</Button>
            {:else}
              <Button onclick={() => insert(s)} aria-label="Insert into {s.id}">Insert…</Button>
            {/if}
          </li>
        {/each}
      </ul>
      {#if bootable.length > 0}
        <span><Button onclick={() => void ask({ kind: 'boot' })}>Boot from it once…</Button></span>
      {/if}
    {/if}
  {/if}
  {#if note}<p class="small help" role="status">{note} The slots above are as the BMC last reported them.</p>{/if}
  {#if error}<p class="small lr-field__error">Could not read the virtual media: {error}</p>{/if}
</div>

{#if asking?.kind === 'insert'}
  {@const slot = asking.slot}
  <MediaInsertDialog
    {hostName}
    {environment}
    {address}
    {systemId}
    {slot}
    {library}
    {libraryError}
    urlOnly={desktop}
    send={(src: MediaSource) => insertMedia(api, workspace.id, hostId, endpointId, systemId, slot.id, src)}
    onSent={(what) => done(`Inserted ${what} into ${slot.id}`)}
    onClose={() => (asking = null)}
  />
{:else if asking?.kind === 'eject'}
  {@const slot = asking.slot}
  <MediaConfirmDialog
    kind="eject"
    {hostName}
    {environment}
    {address}
    {systemId}
    slots={[slot]}
    send={() => ejectMedia(api, workspace.id, hostId, endpointId, systemId, slot.id)}
    onSent={() => done(`Ejected ${slot.id}`)}
    onClose={() => (asking = null)}
  />
{:else if asking?.kind === 'boot'}
  <MediaConfirmDialog
    kind="boot"
    {hostName}
    {environment}
    {address}
    {systemId}
    slots={bootable}
    send={(confirm) => bootMedia(api, workspace.id, hostId, endpointId, systemId, confirm)}
    onSent={() => done('One-time boot from virtual media set')}
    onClose={() => (asking = null)}
  />
{/if}

<style>
  .media {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .media p {
    margin: 0;
  }

  .head {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }

  .help {
    color: var(--ink-100);
  }

  .slots {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .slot {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-2);
  }

  .value {
    overflow-wrap: anywhere;
    color: var(--ink-100);
  }
</style>
