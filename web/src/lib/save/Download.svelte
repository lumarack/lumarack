<!--
  A download: a link in the browser, and a button that opens the system's
  Save panel in a desktop window that cannot follow one (save.ts). With
  checked, the page reads the answer itself, so that a refusal shows its
  message instead of a failed download. What became of it is said beside the
  button, or given to onSaid.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { getApi } from '../api';
  import { getShell } from '../shell';
  import { apiHref } from '../team/team';
  import { saveFilePicker } from '../importexport/api';
  import { saveRead, saveText, savesInGo } from './save';

  interface Props {
    /** The route's path in this API. */
    from: string;
    /** The file name to suggest in the Save panel. */
    name: string;
    class?: string;
    label?: string;
    tabindex?: number;
    /** For a route that can refuse, such as an export with a bound. */
    checked?: boolean;
    onSaid?: (text: string, failed: boolean) => void;
    children: Snippet;
  }

  let { from, name, class: cls = 'lr-btn lr-btn--ghost', label, tabindex, checked = false, onSaid, children }: Props = $props();

  const api = getApi();
  const shell = getShell();
  const native = savesInGo(shell);
  // A desktop window with a picker saves into the chosen file, as an export does.
  const picker = shell?.desktop?.() || shell?.webview?.() ? saveFilePicker() : null;
  let busy = $state(false);
  let said = $state({ text: '', failed: false });

  async function save() {
    if (busy) return;
    busy = true;
    said = { text: '', failed: false };
    onSaid?.('', false);
    const out = native ? await saveText(api, from, name) : await saveRead(api, from, name, picker);
    busy = false;
    if (onSaid) onSaid(out.text, out.failed);
    else said = out;
  }
</script>

{#if native}
  <button type="button" class={cls} {tabindex} aria-label={label} aria-disabled={busy} onclick={save}>{@render children()}</button>
  {#if said.text}<span class="lr-field__help" role={said.failed ? 'alert' : 'status'}>{said.text}</span>{/if}
{:else if checked}
  <a
    class={cls}
    {tabindex}
    draggable="false"
    href={apiHref(from)}
    download=""
    aria-label={label}
    aria-disabled={busy}
    onclick={(e) => {
      e.preventDefault();
      void save();
    }}>{@render children()}</a
  >
  {#if busy}<span class="lr-field__help" role="status">Preparing the download…</span>{/if}
  {#if said.text}<span class="lr-field__help" role={said.failed ? 'alert' : 'status'}>{said.text}</span>{/if}
{:else}
  <a class={cls} {tabindex} draggable="false" href={apiHref(from)} download="" aria-label={label}>{@render children()}</a>
{/if}
