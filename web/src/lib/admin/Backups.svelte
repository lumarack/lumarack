<!--
  The Backups section of the admin page (T6.1e item 22), for instance
  admins: create a plain database backup (it stays on the server's disk and
  is never downloadable) or an encrypted backup under a separate export
  passphrase, list them, and download an encrypted one through a
  same-origin link. Restore is offline only (`lumarack admin restore`).
  The passphrase lives only in these two fields: it is never stored or
  logged, and both are cleared as soon as a request is sent (T10).
-->
<script lang="ts">
  import EmptyState from '../components/EmptyState.svelte';
  import HardDriveDownload from '@lucide/svelte/icons/hard-drive-download';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import Download from '../save/Download.svelte';
  import { formatSize } from '../terminal/files';
  import { relativeTime } from '../time';
  import {
    backupHref,
    createDBBackup,
    createEncryptedBackup,
    listBackups,
    minPassphraseChars,
    passphraseProblem,
    type Backup,
  } from './api';

  const api = getApi();

  let backups = $state<Backup[] | null>(null);
  let listError = $state('');
  let busy = $state(false);
  let error = $state('');
  let notice = $state('');
  let passphrase = $state('');
  let passphrase2 = $state('');

  const problem = $derived(passphraseProblem(passphrase, passphrase2));

  const kindText = { db: 'Database (server only)', encrypted: 'Encrypted' } as const;
  const reasonText = { manual: 'Manual', pre_migration: 'Before an upgrade' } as const;

  async function load() {
    const res = await listBackups(api);
    if (res.ok) {
      backups = res.data;
      listError = '';
    } else listError = errorText(res);
  }

  function clearSecrets() {
    passphrase = '';
    passphrase2 = '';
  }

  async function created(res: Awaited<ReturnType<typeof createDBBackup>>) {
    busy = false;
    if (res.ok) {
      notice = `Created ${res.data.name}.`;
      await load();
    } else error = errorText(res);
  }

  async function createDB() {
    if (busy) return;
    busy = true;
    error = notice = '';
    await created(await createDBBackup(api));
  }

  async function createEncrypted(event: SubmitEvent) {
    event.preventDefault();
    if (busy || problem) return;
    busy = true;
    error = notice = '';
    const p = passphrase;
    clearSecrets();
    await created(await createEncryptedBackup(api, p));
  }

  void load();
</script>

<section class="backups" aria-labelledby="backups-title">
  <h2 id="backups-title" class="heading-2">Backups</h2>
  <p class="body">
    Backups are written to the <span class="mono-small">backups</span> directory on the server. A database backup stays
    there and needs the same unseal passphrase or key file. An encrypted backup can be downloaded and restored on another
    server with <span class="mono-small">lumarack admin restore</span>; restore is offline only.
  </p>

  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  <div class="forms">
    <div class="card">
      <h3 class="body-strong">Database backup</h3>
      <p class="small">A copy of the database on the server's disk. It cannot be downloaded.</p>
      <div><Button onclick={createDB} disabled={busy}>Create database backup</Button></div>
    </div>

    <form class="card" onsubmit={createEncrypted}>
      <h3 class="body-strong">Encrypted backup</h3>
      <p class="small">
        <strong>Without this passphrase the backup cannot be restored.</strong> Keep it apart from the unseal passphrase,
        which it must differ from.
      </p>
      <Input
        label="Export passphrase"
        type="password"
        autocomplete="section-backup new-password"
        help="At least {minPassphraseChars} characters. Several random words make a strong passphrase."
        bind:value={passphrase}
        disabled={busy}
      />
      <Input label="Export passphrase again" type="password" autocomplete="section-backup new-password" bind:value={passphrase2} disabled={busy} />
      {#if passphrase || passphrase2}<p class="lr-field__help" aria-live="polite">{problem || 'The passphrases match.'}</p>{/if}
      <div>
        <Button type="submit" variant="primary" disabled={busy || !!problem}>Create encrypted backup</Button>
      </div>
    </form>
  </div>

  {#if busy}<p class="small" role="status">Creating the backup…</p>{/if}

  {#if listError}
    <p class="lr-field__error" role="alert">The backups could not be listed. {listError}</p>
  {:else if backups === null}
    <p class="small" role="status">Loading backups…</p>
  {:else if backups.length === 0}
    <EmptyState icon={HardDriveDownload} text="No backups yet.">Create one with the buttons above.</EmptyState>
  {:else}
    <p class="small">After downloading, check that the file's size matches the size listed here; a small file is an error message, not a backup.</p>
    <table class="lr-hosttable">
      <caption class="lr-visually-hidden">Backups on the server</caption>
      <thead>
        <tr><th scope="col">File</th><th scope="col">Kind</th><th scope="col">Reason</th><th scope="col">Size</th><th scope="col">Created</th><th scope="col"><span class="lr-visually-hidden">Download</span></th></tr>
      </thead>
      <tbody>
        {#each backups as b (b.name)}
          {@const href = backupHref(b)}
          <tr>
            <td class="mono-small">{b.name}</td>
            <td>{kindText[b.kind]}</td>
            <td>{reasonText[b.reason]}</td>
            <td>{formatSize(b.size)}</td>
            <td title={b.createdAt}>{relativeTime(new Date(b.createdAt))}</td>
            <td>{#if href}<Download from={href} name={b.name} label="Download {b.name}">Download</Download>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</section>

<style>
  .backups {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  p,
  h2,
  h3 {
    margin: 0;
  }

  .forms {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-4);
  }

  .card {
    flex: 1 1 20rem;
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }
</style>
