<!--
  Export a workspace's inventory (T6.1e item 20): a format choice, then a
  same-origin download link. The browser fetches it with the session cookie
  and Sec-Fetch-Site, which the export route requires; nothing passes
  through this page's memory. The file holds no secret, profile, pin, host
  key or ID (T6.1 Decision 1).

  In the desktop app (T8.D4 Decision 2) the button opens the Windows Save As
  dialog instead (the WebView's showSaveFilePicker), and the same export
  route is streamed into the chosen file. A refusal shows its message and
  is never saved as the file. Without the picker, the link remains.
-->
<script lang="ts">
  import { apiHref } from '../team/team';
  import { errorText, getApi } from '../api';
  import Dialog from '../components/Dialog.svelte';
  import Button from '../components/Button.svelte';
  import { getShell } from '../shell';
  import { saveInGo, savesInGo } from '../save/save';
  import { exportFileName, exportHref, saveFilePicker, type ExportFormat } from './api';

  interface Props {
    workspace: { id: string; name: string };
    onClose: () => void;
  }

  let { workspace, onClose }: Props = $props();

  const api = getApi();
  const shell = getShell();
  const picker = shell?.desktop?.() || shell?.webview?.() ? saveFilePicker() : null;
  // macOS and Linux (T10.4): the WebView has no picker, so Go opens the
  // native Save panel and writes the file; the page sees only its name.
  const native = savesInGo(shell);

  let format = $state<ExportFormat>('json');
  let busy = $state(false);
  let error = $state('');
  let saved = $state('');
  const uid = $props.id();

  const choices: { value: ExportFormat; label: string; help: string }[] = [
    { value: 'json', label: 'JSON', help: 'Keeps folder settings; best for importing into Lumarack again.' },
    { value: 'csv', label: 'CSV', help: 'One row per endpoint, for spreadsheets. Folder settings are not carried.' },
  ];

  const types: Record<ExportFormat, { description: string; accept: Record<string, string[]> }> = {
    json: { description: 'Lumarack inventory (JSON)', accept: { 'application/json': ['.json'] } },
    csv: { description: 'Lumarack inventory (CSV)', accept: { 'text/csv': ['.csv'] } },
  };

  async function saveNative() {
    if (!native || busy) return;
    error = '';
    saved = '';
    busy = true;
    const res = await saveInGo(api, exportHref(workspace.id, format), exportFileName(workspace.name, format));
    busy = false;
    if (!res.ok) error = errorText(res);
    else if (res.data.saved) saved = res.data.name || 'the file';
  }

  async function saveAs() {
    if (!picker || busy) return;
    error = '';
    saved = '';
    const chosen = format;
    let handle: Awaited<ReturnType<typeof picker>>;
    let sink: WritableStream<Uint8Array>;
    try {
      handle = await picker({ suggestedName: exportFileName(workspace.name, chosen), types: [types[chosen]] });
    } catch (e) {
      // Cancelled by the user: nothing to say.
      if (!(e instanceof DOMException && e.name === 'AbortError')) error = 'The file could not be chosen. Try again.';
      return;
    }
    busy = true;
    try {
      sink = await handle.createWritable();
    } catch {
      busy = false;
      error = 'The file could not be written. Choose another place.';
      return;
    }
    const res = await api.download(exportHref(workspace.id, chosen), sink);
    busy = false;
    if (res.ok) saved = handle.name;
    // The write was aborted; Windows may have created the chosen file empty.
    else error = `${errorText(res)} Nothing was saved to ${handle.name}.`;
  }
</script>

<Dialog title="Export {workspace.name}" {onClose}>
  <div class="lr-dialog__form">
    <p class="lr-dialog__body">
      The file holds folders, hosts, notes, tags, settings and endpoints. It holds no credentials, credential profiles,
      pins or host keys. The export is recorded in the audit log.{picker || native
        ? ''
        : ' If the download is a small file holding an error message instead, sign in again and retry.'}
    </p>
    <fieldset class="formats" disabled={busy}>
      <legend class="lr-field__label">Format</legend>
      {#each choices as c (c.value)}
        <div class="choice">
          <input
            id="{uid}-{c.value}"
            type="radio"
            name="{uid}-format"
            value={c.value}
            bind:group={format}
            onchange={() => (saved = '')}
            aria-describedby="{uid}-{c.value}-help"
          />
          <label class="body" for="{uid}-{c.value}">{c.label}</label>
          <p id="{uid}-{c.value}-help" class="lr-field__help">{c.help}</p>
        </div>
      {/each}
    </fieldset>
    {#if busy}<p class="small" role="status">Saving…</p>{/if}
    {#if saved}<p class="small" role="status">Saved as {saved}.</p>{/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={busy}>Close</Button>
      {#if picker || native}
        <Button variant="primary" onclick={picker ? saveAs : saveNative} disabled={busy}>Save {format.toUpperCase()}…</Button>
      {:else}
        <a class="lr-btn lr-btn--primary" href={apiHref(exportHref(workspace.id, format))} download="">Download {format.toUpperCase()}</a>
      {/if}
    </div>
  </div>
</Dialog>

<style>
  .formats {
    border: 0;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .choice {
    display: grid;
    grid-template-columns: auto 1fr;
    column-gap: var(--space-2);
    align-items: center;
  }

  .choice p {
    grid-column: 2;
    margin: 0;
  }

  p {
    margin: 0;
  }

  a {
    text-decoration: none;
  }
</style>
