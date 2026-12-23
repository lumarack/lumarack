<!--
  Edits one small text file on a host. The save is refused when the file
  changed since it was read; the typed text then stays until the user
  chooses to replace it. Closing with unsaved text asks first (the dialog's
  own question). The text is only ever a textarea's value.
-->
<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { maxText, readText, writeText } from './files';
  import type { HostRef } from './file-side.svelte';

  interface Props {
    host: HostRef;
    dir: string;
    name: string;
    onClose: () => void;
    onSaved: () => void;
  }

  let { host, dir, name, onClose, onSaved }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  let text = $state('');
  let original = $state('');
  let hash = $state('');
  /** The file's line ending; a textarea only knows "\n". */
  let eol = $state('\n');
  let mixed = $state(false);
  let phase = $state<'loading' | 'ready' | 'failed'>('loading');
  let busy = $state(false);
  let error = $state('');
  let changed = $state(false);
  let reloading = $state(false);
  let saved = $state(false);
  let area = $state<HTMLTextAreaElement>();

  const dirty = $derived(phase === 'ready' && text !== original);

  async function load() {
    busy = true;
    error = '';
    const res = await readText(api, host, dir, name);
    busy = false;
    reloading = false;
    if (!res.ok) {
      error = errorText(res);
      if (phase === 'loading') phase = 'failed';
      return;
    }
    const content = res.data.content;
    const crlf = content.split('\r\n').length - 1;
    eol = crlf > 0 ? '\r\n' : '\n';
    mixed = /\r(?!\n)/.test(content) || (crlf > 0 && crlf !== content.split('\n').length - 1);
    text = original = content.replace(/\r\n?/g, '\n');
    hash = res.data.hash;
    changed = false;
    saved = false;
    phase = 'ready';
    // The text arrives after the dialog opened: the cursor goes into it.
    await tick();
    area?.focus();
    area?.setSelectionRange(0, 0);
  }

  async function save() {
    error = '';
    saved = false;
    const sent = text;
    const content = sent.replace(/\n/g, eol);
    if (new TextEncoder().encode(content).length > maxText) {
      error = 'The text is larger than 1 MiB and was not saved.';
      return;
    }
    busy = true;
    const res = await writeText(api, host, dir, name, content, hash);
    busy = false;
    if (res.ok) {
      hash = res.data.hash;
      original = sent;
      changed = false;
      mixed = false;
      saved = true;
      onSaved();
    } else if (res.code === 'changed') {
      changed = true;
    } else {
      error = errorText(res);
    }
  }

  onMount(() => void load());
</script>

<Dialog title="Edit {name} on {host.hostName}" wide {dirty} {onClose}>
  <p class="lr-dialog__body"><EnvironmentTag environment={host.environment} /> {dir}</p>
  {#if phase === 'loading'}
    <p class="lr-dialog__body" role="status">Loading…</p>
  {:else if phase === 'ready'}
    {#if mixed}<p class="lr-dialog__notice">This file mixes line endings. Saving makes them all the same.</p>{/if}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-text">Text of {name}</label>
      <textarea bind:this={area} id="{uid}-text" class="lr-input lr-input--mono editor" rows="16" spellcheck="false" autocomplete="off" bind:value={text}></textarea>
    </div>
  {/if}
  {#if changed}
    <p class="lr-dialog__notice" role="alert">The file changed on the host since you opened it, so it was not saved. Your text is still here.</p>
    {#if reloading}
      <p class="lr-dialog__body">Reloading replaces what you typed with the host's version. Copy your text first if you want to keep it.</p>
      <div class="lr-dialog__actions">
        <Button onclick={() => (reloading = false)}>Keep my text</Button>
        <Button variant="danger" disabled={busy} onclick={load}>Discard my text and reload</Button>
      </div>
    {:else}
      <div class="lr-dialog__actions"><Button onclick={() => (reloading = true)}>Reload from the host…</Button></div>
    {/if}
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <p class="lr-dialog__body" role="status">{saved && !dirty ? 'Saved.' : ''}</p>
  <div class="lr-dialog__actions">
    <Button variant={host.environment === 'prod' ? 'danger' : 'primary'} disabled={phase !== 'ready' || busy || !dirty} onclick={save}>Save {name}</Button>
  </div>
</Dialog>

<style>
  .editor {
    resize: vertical;
    min-height: 12rem;
    width: 100%;
    box-sizing: border-box;
    white-space: pre;
  }
</style>
