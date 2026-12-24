<!--
  The "Local terminal" setting (R0.11, desktop only): off by default. Turning
  it on waits, without a time limit, for the operating system's own
  confirmation dialog, which this page cannot answer.
-->
<script lang="ts">
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { settingOf, type LocalSetting } from './local';

  const api = getApi();
  const uid = $props.id();
  let setting = $state<LocalSetting | null>(null);
  let waiting = $state(false);
  let error = $state('');

  async function load() {
    const res = await api.send<unknown>('GET', '/api/desktop/local-terminal');
    // 404: this desktop app has no local terminals, so there is nothing to set.
    if (res.ok) setting = settingOf(res.data);
    else if (res.status !== 404) error = res.message;
  }

  async function change(enabled: boolean) {
    error = '';
    waiting = true;
    const res = await api.setLocalTerminal(enabled);
    waiting = false;
    const next = res.ok ? settingOf(res.data) : null;
    if (next) setting = next;
    else error = res.ok ? 'The server sent an answer the page cannot read.' : res.message;
  }

  void load();
</script>

{#if setting || error}
  <section aria-labelledby="{uid}-title">
    <h2 id="{uid}-title" class="heading-2">Local terminal</h2>
    {#if setting}
      <div class="group">
        <p class="body">Local terminals are {setting.enabled ? 'on' : 'off'}.</p>
        <p>
          <Button
            variant={setting.enabled ? 'secondary' : 'primary'}
            disabled={waiting}
            aria-describedby="{uid}-help"
            onclick={() => void change(!setting?.enabled)}
          >
            {setting.enabled ? 'Turn off' : 'Turn on'}
          </Button>
        </p>
        <p id="{uid}-help" class="small muted">
          Turning them on lets you open shells of this computer, with your user's rights, in Lumarack's terminal tabs.
          Your system will ask you to confirm: choose “Turn on” there.
        </p>
      </div>
    {/if}
    {#if waiting}<p class="small" role="status">Waiting for your answer in the dialog…</p>{/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  </section>
{/if}

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-width: 40rem;
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
    flex: none;
  }

  .group {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
