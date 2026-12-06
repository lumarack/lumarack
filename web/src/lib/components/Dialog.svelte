<!--
  A modal dialog. Focus moves into it when it opens (to the first field or
  button), Tab stays inside it, Escape closes it, and focus returns to where
  it was when it closes. The consumer renders it only while it is open.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';

  interface Props {
    title: string;
    onClose: () => void;
    children: Snippet;
    /** The wide variant, for a form with several sections. */
    wide?: boolean;
  }

  let { title, onClose, children, wide = false }: Props = $props();

  let panel = $state<HTMLDivElement>();
  const uid = $props.id();
  const titleId = `${uid}-title`;
  const focusable = 'input, select, textarea, button, a[href], [tabindex]:not([tabindex="-1"])';

  function items(): HTMLElement[] {
    return [...panel!.querySelectorAll<HTMLElement>(focusable)].filter((el) => !el.hasAttribute('disabled'));
  }

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    (items()[0] ?? panel!).focus();
    return () => {
      if (before?.isConnected) before.focus();
    };
  });

  function keydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== 'Tab') return;
    const list = items();
    if (list.length === 0) {
      event.preventDefault();
      return;
    }
    const first = list[0];
    const last = list[list.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
</script>

<div class="lr-backdrop">
  <div
    bind:this={panel}
    class={wide ? 'lr-dialog lr-dialog--wide' : 'lr-dialog'}
    role="dialog"
    aria-modal="true"
    aria-labelledby={titleId}
    tabindex="-1"
    onkeydown={keydown}
  >
    <h2 id={titleId} class="lr-dialog__title">{title}</h2>
    {@render children()}
  </div>
</div>
