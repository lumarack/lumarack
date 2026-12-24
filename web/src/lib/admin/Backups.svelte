<!--
  The Backups section of the admin page (T6.1e item 22), for instance
  admins: create a plain database backup (it stays on the server's disk and
  is never downloadable) or an encrypted backup under a separate export
  passphrase, list them, and download an encrypted one through a
  same-origin link. Restore is offline only (`lumarack admin restore`).
  The passphrase is never stored or logged. Both fields are cleared as soon
  as a request is sent (T10); while the server waits for a confirmation of
  who the user is (T189), it is kept in this component only, until the
  dialog closes.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import HardDriveDownload from '@lucide/svelte/icons/hard-drive-download';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import type { Confirm, Proof } from '../credentials/api';
  import ConfirmIdentity, { type ProofError } from '../credentials/ConfirmIdentity.svelte';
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

  /** The confirmation the server asks for, or null, and the backup's passphrase meanwhile. */
  let ask = $state<Confirm | null>(null);
  let proofError = $state<ProofError | null>(null);
  let waiting = '';
  let alive = true;

  // Refusals of the proof, to be corrected in the dialog. Anything else is about the backup.
  const proofCodes = ['wrong_password', 'wrong_code', 'wrong_passphrase'];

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
      return;
    }
    error = errorText(res);
    // The server finishes a backup whose request ran out of time.
    if (res.kind === 'error' && !res.code && (res.status === 0 || res.status === 503)) {
      error += ' The backup may still be running: look at the list again in a few minutes.';
      await load();
    }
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
    await send(p);
  }

  async function send(p: string, proof?: Proof) {
    busy = true;
    proofError = null;
    const res = await createEncryptedBackup(api, p, proof);
    if (!alive) return;
    if (!res.ok && res.confirm) {
      busy = false;
      // Only a form here sends it again; the provider leaves the page.
      waiting = res.confirm.method === 'provider' || res.confirm.method === 'none' ? '' : p;
      ask = res.confirm;
      return;
    }
    const tooOften = !res.ok && res.kind === 'throttled' && res.code !== 'too_soon';
    if (!res.ok && ask && (tooOften || proofCodes.includes(res.code ?? ''))) {
      busy = false;
      proofError = { message: errorText(res), code: res.code };
      return;
    }
    forget();
    await created(res);
  }

  function forget() {
    waiting = '';
    ask = proofError = null;
  }

  onDestroy(() => {
    alive = false;
    forget();
    clearSecrets();
  });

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
        which it must differ from. You confirm who you are first, because the file holds every stored password.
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

  {#if ask}
    <Dialog title="Create encrypted backup" onClose={forget} dirty={false} locked={busy}>
      <p class="lr-dialog__notice">
        An encrypted backup holds every stored password and key. One confirmation of who you are holds for 5 minutes in
        this session.
      </p>
      <ConfirmIdentity
        {ask}
        {busy}
        error={proofError}
        purpose="backup"
        action="Confirm and create"
        comeBack="The page then comes back to Administration. Type the export passphrase again there, within 5 minutes."
        elsewhere="Create the backup in this server's web app."
        onProof={(proof) => void send(waiting, proof)}
      />
      {#if busy}<p class="lr-dialog__body" role="status">Creating the backup…</p>{/if}
      <div class="lr-dialog__actions"><Button onclick={forget} disabled={busy}>Cancel</Button></div>
    </Dialog>
  {/if}

  {#if busy && !ask}<p class="small" role="status">Creating the backup…</p>{/if}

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
