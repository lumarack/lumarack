<!--
  A download: a link in the browser, and a button that opens the system's
  Save panel in a desktop window that cannot follow one (save.ts). What
  became of it is said beside the button, or given to onSaid.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { getApi } from '../api';
  import { getShell } from '../shell';
  import { apiHref } from '../team/team';
  import { saveText, savesInGo } from './save';

  interface Props {
    /** The route's path in this API. */
    from: string;
    /** The file name to suggest in the Save panel. */
    name: string;
    class?: string;
    label?: string;
    tabindex?: number;
    onSaid?: (text: string, failed: boolean) => void;
    children: Snippet;
  }

  let { from, name, class: cls = 'lr-btn lr-btn--ghost', label, tabindex, onSaid, children }: Props = $props();

  const api = getApi();
  const native = savesInGo(getShell());
  let busy = $state(false);
  let said = $state({ text: '', failed: false });

  async function save() {
    if (busy) return;
    busy = true;
    said = { text: '', failed: false };
    onSaid?.('', false);
    const out = await saveText(api, from, name);
    busy = false;
    if (onSaid) onSaid(out.text, out.failed);
    else said = out;
  }
</script>

{#if native}
  <button type="button" class={cls} {tabindex} aria-label={label} aria-disabled={busy} onclick={save}>{@render children()}</button>
  {#if said.text}<span class="lr-field__help" role={said.failed ? 'alert' : 'status'}>{said.text}</span>{/if}
{:else}
  <a class={cls} {tabindex} draggable="false" href={apiHref(from)} download="" aria-label={label}>{@render children()}</a>
{/if}
