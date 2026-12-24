<!--
  A new recovery key, shown once (R0.15, T190): read, copy, save or print it.
  Closing before "I have saved it" is ticked asks once. The printed sheet is
  put into the page only to print and removed afterwards.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { saveFilePicker } from '../importexport/api';
  import { saveContent, savesInGo } from '../save/save';
  import { getShell } from '../shell';

  let { recoveryKey, onClose }: { recoveryKey: string; onClose: () => void } = $props();

  const shell = getShell();
  // A window that saves through Go cannot write a file the page made.
  const canSave = !savesInGo(shell);
  const picker = shell?.desktop?.() || shell?.webview?.() ? saveFilePicker() : null;

  let saved = $state(false);
  let asking = $state(false);
  let note = $state('');

  const title = 'Lumarack vault recovery key';
  const guidance = [
    'Keep it offline, not on this computer.',
    'Whoever has this key and the database can open the vault.',
    'If the passphrase is lost, choose "Use the recovery key" where the vault is unsealed.',
  ];

  /** The key in rows of four groups, which read on as one key. */
  const rows = $derived.by(() => {
    const [prefix, ...groups] = recoveryKey.split('-');
    const out: string[] = [];
    for (let i = 0; i < groups.length; i += 4) {
      const row = groups.slice(i, i + 4).join('-');
      out.push((i === 0 ? `${prefix}-` : '') + row + (i + 4 < groups.length ? '-' : ''));
    }
    return out;
  });

  async function copy() {
    try {
      await navigator.clipboard.writeText(recoveryKey);
      note = 'Copied. The clipboard is not cleared later.';
    } catch {
      note = 'Copying failed. Select the key and copy it, or write it down.';
    }
  }

  async function save() {
    const out = await saveContent('lumarack-recovery-key.txt', `${title}\n\n${recoveryKey}\n\n${guidance.join('\n')}\n`, picker);
    note = out.text;
  }

  let sheet: HTMLElement | undefined;

  function removeSheet() {
    window.removeEventListener('afterprint', removeSheet);
    sheet?.remove();
    sheet = undefined;
  }

  function print() {
    removeSheet();
    sheet = document.createElement('div');
    sheet.className = 'lr-printsheet';
    const add = (tag: string, text: string, cls = '') => {
      const el = document.createElement(tag);
      el.textContent = text;
      el.className = cls;
      sheet!.append(el);
    };
    add('h1', title);
    for (const row of rows) add('div', row, 'lr-recoverykey__row');
    for (const line of guidance) add('p', line);
    document.body.append(sheet);
    window.addEventListener('afterprint', removeSheet);
    window.print();
  }

  function close() {
    if (saved) return onClose();
    asking = !asking;
  }

  onDestroy(removeSheet);
</script>

<Dialog title="Your recovery key" onClose={close} dirty={false}>
  <p class="lr-dialog__notice">It is shown only now. {guidance[0]} {guidance[1]}</p>
  <div class="lr-recoverykey" role="group" aria-label="Recovery key">
    {#each rows as row (row)}<div class="lr-recoverykey__row">{row}</div>{/each}
  </div>
  <div class="lr-dialog__actions">
    <Button onclick={copy}>Copy</Button>
    {#if canSave}<Button onclick={save}>Save as file</Button>{/if}
    <Button onclick={print}>Print</Button>
  </div>
  {#if !canSave}<p class="lr-field__help">Saving a file is not available in this window. Copy, print or write the key down.</p>{/if}
  {#if note}<p class="lr-field__help" role="status">{note}</p>{/if}
  <label class="lr-setting__toggle"><input type="checkbox" bind:checked={saved} /> I have saved it</label>
  {#if asking && !saved}
    <p class="lr-field__error" role="alert">You have not said that you saved it. The key cannot be shown again.</p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (asking = false)}>Keep showing</Button>
      <Button variant="danger" onclick={onClose}>Close without saving</Button>
    </div>
  {/if}
  <div class="lr-dialog__actions">
    <Button variant="primary" disabled={!saved} onclick={onClose}>Done</Button>
  </div>
</Dialog>
