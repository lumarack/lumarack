<!--
  Export a workspace's inventory (T6.1e item 20): a format choice, then a
  same-origin download link. The browser fetches it with the session cookie
  and Sec-Fetch-Site, which the export route requires; nothing passes
  through this page's memory. The file holds no secret, profile, pin, host
  key or ID (T6.1 Decision 1).
-->
<script lang="ts">
  import Dialog from '../components/Dialog.svelte';
  import Button from '../components/Button.svelte';
  import { exportHref, type ExportFormat } from './api';

  interface Props {
    workspace: { id: string; name: string };
    onClose: () => void;
  }

  let { workspace, onClose }: Props = $props();

  let format = $state<ExportFormat>('json');
  const uid = $props.id();

  const choices: { value: ExportFormat; label: string; help: string }[] = [
    { value: 'json', label: 'JSON', help: 'Keeps folder settings; best for importing into Lumarack again.' },
    { value: 'csv', label: 'CSV', help: 'One row per endpoint, for spreadsheets. Folder settings are not carried.' },
  ];
</script>

<Dialog title="Export {workspace.name}" {onClose}>
  <div class="lr-dialog__form">
    <p class="lr-dialog__body">
      The file holds folders, hosts, notes, tags, settings and endpoints. It holds no credentials, credential profiles,
      pins or host keys. The export is recorded in the audit log. If the download is a small file holding an error
      message instead, sign in again and retry.
    </p>
    <fieldset class="formats">
      <legend class="lr-field__label">Format</legend>
      {#each choices as c (c.value)}
        <div class="choice">
          <input id="{uid}-{c.value}" type="radio" name="{uid}-format" value={c.value} bind:group={format} aria-describedby="{uid}-{c.value}-help" />
          <label class="body" for="{uid}-{c.value}">{c.label}</label>
          <p id="{uid}-{c.value}-help" class="lr-field__help">{c.help}</p>
        </div>
      {/each}
    </fieldset>
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Close</Button>
      <a class="lr-btn lr-btn--primary" href={exportHref(workspace.id, format)} download="">Download {format.toUpperCase()}</a>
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

  a {
    text-decoration: none;
  }
</style>
