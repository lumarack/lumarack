<!--
  Whether a workspace requires two-factor login (T1.8b), for its admins and,
  on the admin page, for instance admins. The server refuses turning it on
  for an actor it would lock out (enrol_first).
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import { getRequireTotp, setRequireTotp, type RequireRoute } from './api';

  let { route, workspace, name }: { route: RequireRoute; workspace: string; name?: string } = $props();

  const api = getApi();
  let required = $state<boolean | null>(null);
  let busy = $state(false);
  let error = $state('');
  let enrolFirst = $state(false);
  let gen = 0;

  async function load(id: string) {
    const at = ++gen;
    required = null;
    busy = enrolFirst = false;
    error = '';
    const res = await getRequireTotp(api, route, id);
    if (at !== gen) return;
    if (res.ok) required = res.data;
    else error = errorText(res);
  }

  $effect(() => {
    const id = workspace;
    untrack(() => void load(id));
  });

  async function change(event: Event) {
    const box = event.currentTarget as HTMLInputElement;
    const on = box.checked;
    const at = gen;
    busy = true;
    error = '';
    enrolFirst = false;
    const res = await setRequireTotp(api, route, workspace, on);
    if (at !== gen) return;
    busy = false;
    if (res.ok) required = res.data;
    else {
      // Show what the server has.
      box.checked = !on;
      enrolFirst = res.code === 'enrol_first';
      error = errorText(res);
    }
  }
</script>

<div class="require">
  {#if required !== null}
    <label class="check">
      <input type="checkbox" checked={required} disabled={busy} onchange={change} />
      Require two-factor login{name ? ` in ${name}` : ''}
    </label>
    <p class="small help">
      Members who sign in with a password and have no two-factor login are refused everything here until they set it up. It takes effect at once.
    </p>
  {/if}
  {#if error}
    <p class="lr-field__error" role="alert">{error}{#if enrolFirst}{' '}<a href="/account">Set up two-factor login</a>{/if}</p>
  {/if}
</div>

<style>
  .require {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  p {
    margin: 0;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .help {
    color: var(--ink-200);
  }
</style>
