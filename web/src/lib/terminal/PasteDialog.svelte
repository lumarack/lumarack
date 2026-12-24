<!--
  Asks before a paste with line breaks or control characters is sent, and
  lets it be edited first (R0.15). Only the Paste button pastes: Enter in the
  box adds a line. The text lives only here and in the pane: never logged or
  stored, and gone when the dialog goes.
-->
<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';

  interface Props {
    text: string;
    prod: boolean;
    hostName: string;
    onCancel: () => void;
    /** Given the text as edited; the pane filters and checks it again. */
    onPaste: (text: string) => void;
  }

  let { text: given, prod, hostName, onCancel, onPaste }: Props = $props();

  /** Above this many characters the box only shows the start. */
  const maxEdit = 256 * 1024;
  const previewChars = 16 * 1024;
  const uid = $props.id();

  // As pasted until edited: the box itself turns every line break into \n.
  let text = $state.raw(untrack(() => given));
  const large = untrack(() => given.length > maxEdit);

  // Tab and line breaks are ordinary text; everything else a box does not show,
  // invisible and direction-changing characters included.
  const hidden = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]|\p{Cf}|\p{Zl}|\p{Zp}/gu;
  const nameOf = (code: number) => {
    const hex = `0x${code.toString(16).padStart(2, '0')}`;
    if (code === 0x1b) return `Escape (${hex})`;
    if (code > 0x9f) return `invisible character U+${code.toString(16).toUpperCase().padStart(4, '0')}`;
    if (code >= 0x80) return `control code ${hex}`;
    return `^${code === 0x7f ? '?' : String.fromCharCode(code + 64)} (${hex})`;
  };
  const controls = $derived.by(() => {
    const counts = new Map<number, number>();
    for (const [c] of text.matchAll(hidden)) counts.set(c.codePointAt(0)!, (counts.get(c.codePointAt(0)!) ?? 0) + 1);
    return [...counts].map(([code, n]) => `${n} × ${nameOf(code)}`);
  });
  const lines = $derived(text === '' ? 0 : text.replace(/(\r\n|\r|\n)$/, '').split(/\r\n|\r|\n/).length);
  const size = $derived.by(() => {
    const n = new TextEncoder().encode(text).length;
    return n < 1024 ? `${n} byte${n === 1 ? '' : 's'}` : `${(n / 1024).toFixed(1)} KiB`;
  });

  const clean = () => (text = text.replace(hidden, ''));

  onDestroy(() => (text = ''));
</script>

<Dialog title="Paste into {prod ? 'prod host ' : ''}{hostName}?" onClose={onCancel} wide>
  <p class="lr-dialog__body">
    The text has {lines} line{lines === 1 ? '' : 's'} ({size}). Line breaks and control characters may run commands{prod
      ? ' on a production host'
      : ''}.
  </p>
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-text">{large ? 'Start of the text' : 'Text to paste'}</label>
    <textarea
      id="{uid}-text"
      class="lr-input lr-input--mono lr-pastebox"
      rows="10"
      wrap="off"
      spellcheck="false"
      autocomplete="off"
      autocorrect="off"
      autocapitalize="off"
      readonly={large}
      value={large ? text.slice(0, previewChars) : text}
      oninput={(e) => (text = e.currentTarget.value)}></textarea>
    {#if large}
      <p class="lr-field__help">The text is too long to edit here. Only its start is shown, and the whole text is pasted.</p>
    {/if}
  </div>
  {#if controls.length > 0}
    <p class="lr-dialog__notice" role="status">Contains {controls.join(', ')}.</p>
    <div><Button onclick={clean}>Remove control characters</Button></div>
  {/if}
  <div class="lr-dialog__actions">
    <Button onclick={onCancel}>Cancel</Button>
    <Button variant={prod ? 'danger' : 'primary'} disabled={text === ''} onclick={() => onPaste(text)}>Paste</Button>
  </div>
</Dialog>
