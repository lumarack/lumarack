<!-- A labelled text input with optional help text; an error replaces the help text. -->
<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';

  interface Props extends Omit<HTMLInputAttributes, 'class' | 'style' | 'id' | 'value'> {
    label: string;
    value?: string;
    help?: string;
    error?: string;
    /** For values compared character by character: IPs, CIDRs, hostnames, fingerprints. */
    mono?: boolean;
  }

  let { label, value = $bindable(''), help, error, mono = false, ...rest }: Props = $props();

  const uid = $props.id();
  const inputId = `${uid}-input`;
  const helpId = `${uid}-help`;
  const errorId = `${uid}-error`;
  const describedBy = $derived(error ? errorId : help ? helpId : undefined);
</script>

<div class="lr-field">
  <label class="lr-field__label" for={inputId}>{label}</label>
  <input
    {...rest}
    id={inputId}
    class={mono ? 'lr-input lr-input--mono' : 'lr-input'}
    aria-invalid={error ? 'true' : undefined}
    aria-describedby={describedBy}
    bind:value
  />
  {#if error}
    <p id={errorId} class="lr-field__error">{error}</p>
  {:else if help}
    <p id={helpId} class="lr-field__help">{help}</p>
  {/if}
</div>
