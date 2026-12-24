<!--
  About Lumarack (R0.14, T183): the version this server tells a signed-in
  user, the licence and the links. Nothing here calls outside: a link opens
  only when the user chooses it. In the desktop app and a team window the
  system's browser opens it.
-->
<script lang="ts">
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { getShell } from '../shell';
  import { teamId } from '../team/team';
  import ThirdPartyNotices from './ThirdPartyNotices.svelte';

  let { onClose }: { onClose: () => void } = $props();

  const api = getApi();
  const webview = getShell()?.webview?.() ?? getShell()?.desktop?.() ?? false;
  const repository = 'https://github.com/lumarack/lumarack';

  let version = $state('');
  let versionError = $state('');
  let linkError = $state('');

  /** A release such as 0.14.0 or 0.14.0-rc.1 has its own page of notes. */
  const notes = $derived(
    /^\d+\.\d+\.\d+(-rc\.\d+)?$/.test(version) ? `${repository}/releases/tag/v${version}` : `${repository}/releases`,
  );

  const isAbout = (v: unknown): v is { version: string } =>
    !!v && typeof v === 'object' && 'version' in v && typeof v.version === 'string' && v.version !== '' && v.version.length <= 64;

  async function load() {
    versionError = '';
    const res = await api.send('GET', '/api/about', undefined, isAbout);
    if (res.ok) version = res.data.version;
    else if (res.status === 404) versionError = 'This server does not tell its version.';
    else versionError = `The version could not be read. ${res.message}`;
  }

  async function open(e: MouseEvent, url: string) {
    linkError = '';
    if (!webview) return;
    e.preventDefault();
    const res = await api.send<undefined>('POST', '/api/desktop/open-link', { url });
    if (!res.ok) linkError = `${res.message} The address is ${url}`;
  }

  void load();
</script>

{#snippet external(url: string, text: string)}
  <a href={url} target="_blank" rel="noopener noreferrer" onclick={(e) => open(e, url)}>{text}</a>
{/snippet}

<Dialog title="About Lumarack" {onClose}>
  <div class="about body">
    <p class="body-strong">Lumarack</p>
    {#if versionError}
      <p class="lr-field__error" role="alert">{versionError}</p>
    {:else}
      <p role="status">{version ? `Version ${version}` : 'Reading the version…'}</p>
    {/if}
    {#if teamId}
      <p class="small">This window works on a team server: the version is that server's.</p>
    {/if}
    <p>Free software under the GNU Affero General Public License, version 3 (AGPL-3.0).</p>
    <ul>
      <li>{@render external(repository, 'Source code on GitHub')}</li>
      <li>{@render external(notes, 'Release notes')}</li>
      <li><ThirdPartyNotices />: the licences of the software Lumarack includes.</li>
    </ul>
    {#if linkError}<p class="lr-field__error address" role="alert">{linkError}</p>{/if}
  </div>
  <div class="lr-dialog__actions">
    <Button onclick={onClose}>Close</Button>
  </div>
</Dialog>

<style>
  .about {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  p,
  ul {
    margin: 0;
  }

  ul {
    padding-left: var(--space-6);
  }

  a {
    color: var(--accent-text);
  }

  .address {
    overflow-wrap: anywhere;
  }
</style>
