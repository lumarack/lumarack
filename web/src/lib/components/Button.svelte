<!--
  A button whose label says what will happen. With disabledReason, the button
  stays focusable (aria-disabled) so keyboard and screen reader users can learn
  why it is unavailable. Icon-only buttons must pass aria-label.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { HTMLButtonAttributes } from 'svelte/elements';

  type Variant = 'primary' | 'secondary' | 'ghost' | 'danger';

  interface Props extends Omit<HTMLButtonAttributes, 'class' | 'style' | 'disabled'> {
    variant?: Variant;
    disabled?: boolean;
    /** Why the action is not allowed; shown as a tooltip. */
    disabledReason?: string;
    icon?: Snippet;
    children?: Snippet;
  }

  let {
    variant = 'secondary',
    type = 'button',
    disabled = false,
    disabledReason,
    icon,
    children,
    onclick,
    ...rest
  }: Props = $props();

  const explained = $derived(disabled && !!disabledReason);

  function handleClick(event: MouseEvent & { currentTarget: EventTarget & HTMLButtonElement }) {
    if (disabled) {
      event.preventDefault();
      return;
    }
    onclick?.(event);
  }
</script>

<button
  {...rest}
  {type}
  class="lr-btn lr-btn--{variant}"
  disabled={disabled && !explained}
  aria-disabled={explained ? 'true' : undefined}
  title={explained ? disabledReason : rest.title}
  onclick={handleClick}
>
  {#if icon}{@render icon()}{/if}
  {#if children}{@render children()}{/if}
</button>
