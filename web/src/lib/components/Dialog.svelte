<!--
  A modal dialog. Focus moves into it when it opens (to the first field or
  button), stays inside it when its content changes, and returns to where
  it was when it closes. Tab stays inside, Escape works wherever focus is
  (except in a terminal, which keeps its Escape), and every dialog has a
  close button. Only the topmost of nested dialogs reacts. A form the user
  has changed asks before Escape or the close button throws it away; a
  Cancel button of the consumer is deliberate and does not ask. The
  consumer renders the dialog only while it is open.
-->
<script module lang="ts">
  // The open dialogs, the topmost last.
  const stack: { panel: () => HTMLElement | undefined }[] = [];
  /** The topmost dialog that is on screen: one on a hidden page waits. */
  const topmost = () => stack.findLast((d) => !d.panel()?.closest('[hidden]') && (d.panel()?.checkVisibility?.() ?? true));
  /** The one that has the keys is also the one on top, wherever it stands in the page. */
  const lift = () => {
    const top = topmost();
    for (const d of stack) d.panel()?.closest('.lr-backdrop')?.toggleAttribute('data-top', d === top);
  };
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onMount, tick } from 'svelte';
  import X from '@lucide/svelte/icons/x';
  import Button from './Button.svelte';
  import { teamName } from '../team/name.svelte';

  interface Props {
    title: string;
    onClose: () => void;
    children: Snippet;
    /** The wide variant, for a form with several sections. */
    wide?: boolean;
    /**
     * Whether there is unsaved input. Left out, the dialog watches its own
     * fields; search fields and anything inside [data-transient] do not count.
     */
    dirty?: boolean;
    /** Nothing closes it: a change is under way, and its result is shown here. */
    locked?: boolean;
  }

  let { title, onClose, children, wide = false, dirty, locked = false }: Props = $props();

  let panel = $state<HTMLDivElement>();
  let asking = $state(false);
  const uid = $props.id();
  const titleId = `${uid}-title`;
  const focusable = 'input, select, textarea, button, summary, a[href], [tabindex]:not([tabindex="-1"])';
  const token = { panel: () => panel };
  const top = () => topmost() === token;

  /** The value each field had when the user first reached it, and the fields the user edited. */
  const initial = new Map<Element, string>();
  const edited = new Set<Element>();

  type Field = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

  function valueOf(el: Field): string {
    if (el instanceof HTMLInputElement && (el.type === 'checkbox' || el.type === 'radio')) return String(el.checked);
    if (el instanceof HTMLSelectElement) return [...el.selectedOptions].map((o) => o.value).join('\n');
    return el.value;
  }

  /** The event's field, when it is this dialog's own and worth keeping. */
  function fieldOf(event: Event): Field | null {
    const el = event.target;
    if (!(el instanceof HTMLInputElement || el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement)) return null;
    if (el.closest('[role="dialog"]') !== panel) return null;
    if ((el instanceof HTMLInputElement && el.type === 'search') || el.closest('[data-transient]')) return null;
    return el;
  }

  function remember(event: Event) {
    const el = fieldOf(event);
    if (el && !initial.has(el)) initial.set(el, valueOf(el));
  }

  function changed(event: Event) {
    const el = fieldOf(event);
    if (el) edited.add(el);
  }

  function unsaved(): boolean {
    if (dirty !== undefined) return dirty;
    return [...edited].some((el) => {
      if (!el.isConnected) return false;
      const before = initial.get(el);
      return before === undefined ? valueOf(el as Field) !== '' : valueOf(el as Field) !== before;
    });
  }

  function items(): HTMLElement[] {
    const scope = panel!.querySelector<HTMLElement>('[data-discard]') ?? panel!;
    return [...scope.querySelectorAll<HTMLElement>(focusable)].filter(
      // What a folded section holds cannot be focused; its summary can.
      (el) => !el.hasAttribute('disabled') && (el.tagName === 'SUMMARY' || !el.closest('details:not([open])')),
    );
  }

  /** The first field or button of the content; the close button only when there is nothing else. */
  function focusFirst() {
    const list = items();
    (list.find((el) => !el.closest('.lr-dialog__close')) ?? list[0] ?? panel!).focus();
  }

  async function requestClose() {
    if (locked) return;
    if (!unsaved()) return onClose();
    asking = true;
    await tick();
    panel?.querySelector<HTMLElement>('[data-keep]')?.focus();
  }

  async function keepEditing() {
    asking = false;
    await tick();
    focusFirst();
  }

  function keydown(event: KeyboardEvent) {
    if (!top() || event.defaultPrevented || event.isComposing) return;
    const target = event.target instanceof Element ? event.target : null;
    if (event.key === 'Escape') {
      // A terminal keeps its Escape, and a filled search field clears first.
      if (target?.closest('.xterm')) return;
      if (target instanceof HTMLInputElement && target.type === 'search' && target.value !== '') return;
      event.preventDefault();
      event.stopPropagation();
      if (asking) void keepEditing();
      else void requestClose();
      return;
    }
    if (event.key !== 'Tab' || target?.closest('.xterm')) return;
    const list = items();
    if (list.length === 0) {
      event.preventDefault();
      return;
    }
    const first = list[0];
    const last = list[list.length - 1];
    const at = document.activeElement as HTMLElement | null;
    const outside = !at || !panel!.contains(at);
    if (event.shiftKey && (at === first || at === panel || outside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (at === last || outside)) {
      event.preventDefault();
      first.focus();
    }
  }

  /** Content that changed may have taken the focused element with it. */
  function keepFocus() {
    if (!top() || !panel) return;
    const at = document.activeElement;
    if (at && at !== document.body && !at.matches(':disabled')) return;
    focusFirst();
  }

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    stack.push(token);
    lift();
    const observer = new MutationObserver(keepFocus);
    observer.observe(panel!, { subtree: true, childList: true, attributes: true, attributeFilter: ['disabled', 'hidden'] });
    document.addEventListener('keydown', keydown);
    const capture = ['focusin', 'pointerdown', 'keydown'] as const;
    for (const type of capture) panel!.addEventListener(type, remember, true);
    panel!.addEventListener('input', changed, true);
    panel!.addEventListener('change', changed, true);
    // After the listeners, so that the first field's value is remembered.
    focusFirst();
    return () => {
      observer.disconnect();
      document.removeEventListener('keydown', keydown);
      const i = stack.indexOf(token);
      if (i >= 0) stack.splice(i, 1);
      lift();
      if (before?.isConnected) before.focus();
    };
  });
</script>

<!-- A press on the backdrop must not move focus to the page behind the dialog. -->
<div class="lr-backdrop" role="presentation" onmousedown={(e) => e.target === e.currentTarget && e.preventDefault()}>
  <div
    bind:this={panel}
    class={wide ? 'lr-dialog lr-dialog--wide' : 'lr-dialog'}
    role="dialog"
    aria-modal="true"
    aria-labelledby={titleId}
    tabindex="-1"
  >
    <div class="lr-dialog__header">
      <h2 id={titleId} class="lr-dialog__title">{title}</h2>
      {#if teamName()}<span class="small muted">Server: {teamName()}</span>{/if}
      <span class="lr-dialog__close">
        <Button variant="ghost" aria-label="Close dialog" title="Close (Escape)" onclick={requestClose}>
          {#snippet icon()}<X />{/snippet}
        </Button>
      </span>
    </div>
    {#if asking}
      <div class="lr-dialog__discard" data-discard role="alertdialog" aria-labelledby="{uid}-discard">
        <p id="{uid}-discard" class="lr-dialog__notice">Discard your changes? What you entered here is not saved.</p>
        <div class="lr-dialog__actions">
          <Button data-keep onclick={keepEditing}>Keep editing</Button>
          <Button variant="danger" onclick={onClose}>Discard</Button>
        </div>
      </div>
    {/if}
    {@render children()}
  </div>
</div>
