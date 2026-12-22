<!--
  Import hosts into a workspace (T6.1e item 21), for members who may edit:
  pick a file, its format, the target folder and the conflict mode, see the
  server's preview, then confirm. Confirm sends the same file and options
  with the preview's plan_hash, so exactly what was previewed is applied
  (all or nothing). The file is sent as the raw body; the query holds only
  the options. Every string the preview carries is cleaned and rendered as
  Svelte text only; messages are the app's own, per code (T21).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { formatSize } from '../terminal/files';
  import type { TreeModel } from '../workspace/tree-model.svelte';
  import {
    applyImport,
    guessFormat,
    issueMessage,
    maxImportBytes,
    previewImport,
    type ImportFormat,
    type ImportOptions,
    type Issue,
    type OnConflict,
    type Preview,
  } from './api';

  interface Props {
    workspace: { id: string; name: string };
    model: TreeModel;
    onImported: () => void;
    onClose: () => void;
  }

  let { workspace, model, onImported, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  let file = $state<File | null>(null);
  let format = $state<ImportFormat>('csv');
  let folder = $state('');
  let onConflict = $state<OnConflict>('skip');
  let preview = $state<Preview | null>(null);
  let done = $state<Preview | null>(null);
  let busy = $state(false);
  let error = $state('');
  /** Changes whenever the file or an option changes; a late answer for older choices is dropped. */
  let gen = 0;

  const formats: { value: ImportFormat; label: string }[] = [
    { value: 'csv', label: 'CSV' },
    { value: 'json', label: 'JSON' },
    { value: 'ssh_config', label: 'ssh_config' },
    { value: 'putty', label: 'PuTTY (exported .reg file)' },
    { value: 'mobaxterm', label: 'MobaXterm (sessions file)' },
  ];

  const folders = $derived(
    model.folders
      .map((f) => ({ id: f.id, label: model.pathOf(f.id).join(' / ') }))
      .sort((a, b) => a.label.localeCompare(b.label)),
  );
  const tooLarge = $derived(!!file && file.size > maxImportBytes);
  const options = $derived<ImportOptions>({ format, folder: folder || null, onConflict });
  const applicable = $derived(!!preview && preview.errorCount === 0 && preview.planHash !== '');
  const nothing = $derived(!!preview && preview.hostsCreated === 0 && preview.foldersCreated === 0);

  /** Any change of the file or an option makes the preview stale. */
  function changed() {
    gen++;
    preview = null;
    error = '';
  }

  function pickFile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    file = input.files?.[0] ?? null;
    if (file) format = guessFormat(file.name);
    changed();
  }

  async function runPreview() {
    if (!file || tooLarge || busy) return;
    const at = ++gen;
    busy = true;
    error = '';
    preview = null;
    const res = await previewImport(api, workspace.id, file, options);
    if (at !== gen) return;
    busy = false;
    if (res.ok) preview = res.preview;
    else error = res.line !== null ? `${errorText(res.error)} (line ${res.line})` : errorText(res.error);
  }

  async function confirm() {
    if (!file || !preview || !applicable || busy) return;
    const at = gen;
    busy = true;
    error = '';
    const res = await applyImport(api, workspace.id, file, options, preview.planHash);
    if (at !== gen) return;
    busy = false;
    if (res.ok) {
      done = res.preview;
      preview = null;
      onImported();
      return;
    }
    error = errorText(res.error);
    // A refusal with the file's errors shows them; any other one needs a new preview.
    preview = res.preview;
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (preview) void confirm();
    else void runPreview();
  }

  const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  const where = (i: Issue) => (i.line > 0 ? `Line ${i.line}` : 'File');
</script>

{#snippet issues(title: string, list: Issue[], total: number, warning: boolean)}
  <section class="issues" aria-label={title}>
    <h3 class="label">{title}{total > list.length ? ` (first ${list.length} of ${total})` : ''}</h3>
    <ul class="small">
      {#each list as i, n (n)}
        <li>
          <span class="mono-small">{where(i)}{i.field ? ` · ${i.field}` : ''}</span>:
          {issueMessage(i, warning)}
          {#if i.ref && i.code === 'host_copied'}<span class="ref lr-dialog__value">{i.ref}</span>{:else if i.ref}<span class="ref mono-small">{i.ref}</span>{/if}
        </li>
      {/each}
    </ul>
  </section>
{/snippet}

<Dialog title="Import into {workspace.name}" {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    {#if done}
      <p class="lr-dialog__body" role="status">
        Imported {plural(done.hostsCreated, 'host', 'hosts')} and {plural(done.foldersCreated, 'folder', 'folders')}{done.hostsSkipped
          ? `; ${plural(done.hostsSkipped, 'existing host was', 'existing hosts were')} skipped`
          : ''}. Their SSH host keys and TLS pins must be confirmed before use.
      </p>
      <p class="lr-dialog__body">
        No credential was imported: the hosts use the SSH and BMC credential profiles of the folder they are in. Choose
        them in the folder's settings, or on a host.
      </p>
      <div class="lr-dialog__actions">
        <Button variant="primary" onclick={onClose}>Close</Button>
      </div>
    {:else}
      <p class="lr-dialog__body">
        Nothing is written until you confirm the preview. Existing hosts are never changed, and no credential is imported.
      </p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-file">File</label>
        <input id="{uid}-file" class="lr-input" type="file" accept=".csv,.json,.reg,.mxtsessions,.ini,text/csv,application/json,text/plain,*" onchange={pickFile} disabled={busy} />
        {#if tooLarge}
          <p class="lr-field__error">The file is {formatSize(file!.size)}; an import takes at most 4 MiB.</p>
        {/if}
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-format">Format</label>
        <select id="{uid}-format" class="lr-input" bind:value={format} onchange={changed} disabled={busy}>
          {#each formats as f (f.value)}<option value={f.value}>{f.label}</option>{/each}
        </select>
        {#if format === 'putty'}
          <p class="lr-field__help">
            In the Registry Editor, export HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions to a .reg file and choose it
            here. Passwords are never imported.
          </p>
        {:else if format === 'mobaxterm'}
          <p class="lr-field__help">
            In MobaXterm, right-click a session folder and choose Export. Passwords are never imported.
          </p>
        {/if}
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-folder">Into folder</label>
        <select id="{uid}-folder" class="lr-input" bind:value={folder} onchange={changed} disabled={busy}>
          <option value="">Top level</option>
          {#each folders as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-conflict">When a host name exists already</label>
        <select id="{uid}-conflict" class="lr-input" bind:value={onConflict} onchange={changed} disabled={busy}>
          <option value="skip">Skip that host</option>
          <option value="copy">Keep both: add it as "name (copy)"</option>
          <option value="fail">Refuse the whole import</option>
        </select>
      </div>

      {#if preview}
        {@const p = preview}
        <table class="lr-hosttable counts">
          <caption class="label">Preview</caption>
          <tbody>
            <tr><th scope="row">Folders to create</th><td>{p.foldersCreated}</td></tr>
            <tr><th scope="row">Hosts to create</th><td>{p.hostsCreated}</td></tr>
            <tr><th scope="row">Existing hosts skipped</th><td>{p.hostsSkipped}</td></tr>
            <tr><th scope="row">Added under a new name</th><td>{p.hostsCopied}</td></tr>
            <tr><th scope="row">Endpoints</th><td>{p.endpoints}</td></tr>
            <tr><th scope="row">Errors</th><td>{p.errorCount}</td></tr>
            <tr><th scope="row">Warnings</th><td>{p.warningCount}</td></tr>
          </tbody>
        </table>
        {#if p.errorCount > 0}
          <p class="lr-field__error">The file has errors. Fix them and preview again; nothing can be imported until then.</p>
          {@render issues('Errors', p.errors, p.errorCount, false)}
        {/if}
        {#if p.warningCount > 0}
          {@render issues('Warnings', p.warnings, p.warningCount, true)}
        {/if}
      {/if}

      {#if busy}<p class="small" role="status">{preview ? 'Importing…' : 'Checking the file…'}</p>{/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}

      <div class="lr-dialog__actions">
        <Button onclick={onClose} disabled={busy}>Cancel</Button>
        {#if preview}
          <Button
            type="submit"
            variant="primary"
            disabled={busy || !applicable || nothing}
            disabledReason={busy ? undefined : nothing ? 'Nothing to import.' : 'Fix the errors and preview again.'}
          >
            Import {plural(preview.hostsCreated, 'host', 'hosts')}
          </Button>
        {:else}
          <Button type="submit" variant="primary" disabled={busy || !file || tooLarge} disabledReason={busy ? undefined : 'Choose a file of at most 4 MiB.'}>
            Preview
          </Button>
        {/if}
      </div>
    {/if}
  </form>
</Dialog>

<style>
  p,
  h3 {
    margin: 0;
  }

  .counts {
    width: 100%;
  }

  .counts caption {
    text-align: left;
  }

  .counts th {
    text-align: left;
  }

  .issues ul {
    margin: 0;
    padding-left: var(--space-6);
    max-height: 30vh;
    overflow: auto;
  }

  .issues li {
    overflow-wrap: anywhere;
  }

  .ref {
    display: block;
    color: var(--ink-200);
  }
</style>
