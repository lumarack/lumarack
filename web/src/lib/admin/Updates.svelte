<!--
  Desktop only (T8.D6): whether Lumarack asks GitHub once a day for a newer
  release, and whether prereleases count. Every change is audited. The app
  only tells you; it never downloads or installs anything.
-->
<script lang="ts">
  import { errorText, getApi, type UpdateStatus } from '../api';
  import { relativeTime } from '../time';

  const api = getApi();
  let status = $state<UpdateStatus | null>(null);
  let error = $state('');
  let busy = $state(false);

  async function load() {
    const res = await api.updateStatus();
    if (res.ok) status = res.data;
    else error = `The update setting could not be read. ${errorText(res)}`;
  }

  async function change(enabled: boolean, prereleases: boolean) {
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.setUpdate(enabled, prereleases);
    busy = false;
    if (res.ok) status = res.data;
    else {
      error = errorText(res);
      await load();
    }
  }

  void load();
</script>

<section class="updates" aria-labelledby="updates-title">
  <h2 id="updates-title" class="heading-2">Updates</h2>
  {#if status && !status.supported}
    <p class="body">This build does not check for updates: it has no release version.</p>
  {:else if status}
    <p class="body">
      Lumarack {status.current}. When this is on, Lumarack asks GitHub once a day whether a newer release exists and tells you.
      It sends nothing about you or your hosts, and it never downloads or installs anything.
    </p>
    <label class="check">
      <input
        type="checkbox"
        checked={status.enabled}
        disabled={busy}
        onchange={(e) => change(e.currentTarget.checked, status?.prereleases ?? false)}
      />
      Check for updates once a day
    </label>
    <label class="check">
      <input
        type="checkbox"
        checked={status.prereleases}
        disabled={busy || !status.enabled}
        onchange={(e) => change(true, e.currentTarget.checked)}
      />
      Include prereleases
    </label>
    {#if status.enabled}
      <p class="small" role="status">
        {#if status.latest}Lumarack {status.latest} is available.{:else if status.checkedAt}Up to date.{:else}Not checked yet.{/if}
        {#if status.checkedAt}Last checked {relativeTime(new Date(status.checkedAt))}.{/if}
      </p>
    {/if}
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
</section>

<style>
  .updates {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h2,
  p {
    margin: 0;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
