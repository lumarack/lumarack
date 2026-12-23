<!--
  Tries a typed login once, when asked, and says what the device answered. It
  never tries by itself: a few wrong passwords lock accounts on many devices.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, type ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import type { LoginTest } from '../workspace/api';

  interface Props {
    /** What is tried; a change drops the last answer. */
    of: unknown[];
    /** Tries it, or says why it cannot be tried. */
    run: () => Promise<ApiResult<LoginTest>> | string;
    /** Named in the button, when the host is not clear from the page. */
    on?: string;
    refused?: boolean;
  }

  let { of, run, on = '', refused = $bindable(false) }: Props = $props();

  let busy = $state(false);
  let answer = $state<LoginTest | null>(null);
  let error = $state('');
  let turn = 0;

  $effect.pre(() => {
    void of.map(String);
    untrack(() => {
      turn++;
      busy = false;
      answer = null;
      error = '';
      refused = false;
    });
  });

  async function test() {
    if (busy) return;
    const started = run();
    answer = null;
    error = '';
    if (typeof started === 'string') {
      error = started;
      return;
    }
    const at = ++turn;
    busy = true;
    const res = await started;
    if (at !== turn) return;
    busy = false;
    if (res.ok) {
      answer = res.data;
      refused = res.data.result === 'refused';
    } else error = errorText(res);
  }
</script>

<div class="test">
  <Button onclick={test} aria-disabled={busy}>Test login{on ? ` on ${on}` : ''}</Button>
  <div role="status" class="small">
    {#if busy}Trying it once…
    {:else if answer}<span class={answer.result === 'refused' ? 'lr-field__error' : ''}>{answer.message}</span>
    {:else if error}<span class="lr-field__error">{error}</span>{/if}
  </div>
</div>

<style>
  .test {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }
</style>
