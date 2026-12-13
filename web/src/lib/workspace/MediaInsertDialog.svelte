<!--
  Inserts an image into a virtual media slot (T9.9c): a library image with
  the link's lifetime, or an http(s) URL the operator gives (T9.9 Decisions
  3, 4 and 6). It states the scheme the BMC fetches over, warns about plain
  HTTP in the brief's words, and shows a library image's SHA-256 to compare
  after install. The link Lumarack makes is never shown: it holds a token.
  Errors stay in the dialog, in our own words; a second request while one
  is pending is impossible.
-->
<script lang="ts">
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import {
    checkURL,
    defaultLifetime,
    httpWarning,
    lifetimes,
    maxURL,
    mediaErrorText,
    sizeText,
    slotTakes,
    urlFileName,
    type MediaLibrary,
    type MediaSlot,
    type MediaSource,
  } from '../redfish/media';
  import type { Environment } from '../types';

  interface Props {
    hostName: string;
    environment: Environment | null;
    address: string;
    systemId: string;
    slot: MediaSlot;
    /** Null while it loads or when it could not be read. */
    library: MediaLibrary | null;
    libraryError: string;
    /** The desktop app: no library, mount by URL only. */
    urlOnly: boolean;
    send: (src: MediaSource) => Promise<ApiResult<unknown>>;
    /** The BMC took the image; what says which, in words. */
    onSent: (what: string) => void;
    onClose: () => void;
  }

  let { hostName, environment, address, systemId, slot, library, libraryError, urlOnly, send, onSent, onClose }: Props = $props();

  const uid = $props.id();

  /** Library images this slot can take. */
  const images = $derived((library?.enabled ? library.images : []).filter((i) => slotTakes(slot, i.name)));
  const libraryOn = $derived(!urlOnly && !!library?.enabled);

  let source = $state<'library' | 'url'>('library');
  let image = $state('');
  let ttl = $state(defaultLifetime);
  let url = $state('');
  let urlTouched = $state(false);
  let pending = $state(false);
  let error = $state('');

  // Without the library, only a URL can be mounted.
  const using = $derived(libraryOn ? source : 'url');
  const chosen = $derived(images.find((i) => i.name === image) ?? null);
  const urlCheck = $derived(checkURL(url));
  /** The URL's problem: the server's checks, and a disk image (.img) path needing a USB slot. */
  const urlProblem = $derived(
    urlCheck.error || (slotTakes(slot, urlFileName(url)) ? '' : /\.img$/i.test(urlFileName(url)) ? 'A disk image (.img) needs a USB slot.' : 'This slot takes no CD or DVD image.'),
  );
  const scheme = $derived(using === 'library' ? (library?.scheme ?? 'https') : urlCheck.scheme);
  const ready = $derived(using === 'library' ? chosen !== null : urlProblem === '');

  function close() {
    if (!pending) onClose();
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    urlTouched = true;
    if (pending || !ready) return;
    pending = true;
    error = '';
    const src: MediaSource = using === 'library' ? { image: chosen!.name, ttlMinutes: ttl } : { url: url.trim() };
    const what = using === 'library' ? chosen!.name : `the image from ${new URL(url.trim()).hostname}`;
    const res = await send(src);
    pending = false;
    if (res.ok) {
      // The operator's URL may carry a signed query: do not keep it.
      url = '';
      onSent(what);
      return;
    }
    error = mediaErrorText(res);
  }
</script>

<Dialog title="Insert into {slot.id} on {hostName}" onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <dl class="facts">
      <dt class="label">Host</dt>
      <dd><span class="mono-small lr-dialog__value">{hostName}</span> <EnvironmentTag {environment} /></dd>
      <dt class="label">Endpoint</dt>
      <dd class="mono-small">{address}</dd>
      <dt class="label">System</dt>
      <dd class="mono-small">{systemId}</dd>
      <dt class="label">Slot</dt>
      <dd class="mono-small">{slot.id} <span class="small">({slot.mediaTypes.join(', ')})</span></dd>
    </dl>
    <p class="lr-dialog__body">The image is mounted read-only. Inserting does not restart the server or change how it boots.</p>

    {#if libraryOn}
      <fieldset class="sources" disabled={pending}>
        <legend class="lr-field__label">Image from</legend>
        <label class="choice body"><input type="radio" name="{uid}-source" value="library" bind:group={source} /> This server's image library</label>
        <label class="choice body"><input type="radio" name="{uid}-source" value="url" bind:group={source} /> A URL</label>
      </fieldset>
    {:else if urlOnly}
      <p class="small">The desktop app mounts images by URL only.</p>
    {:else if libraryError}
      <p class="small lr-field__error">Could not read the image library: {libraryError} You can still mount by URL.</p>
    {:else if library && !library.enabled}
      <p class="small">Built-in image serving is off on this server. Mount by URL.</p>
    {/if}

    {#if using === 'library'}
      {#if images.length === 0}
        <p class="lr-dialog__notice">The library holds no image this slot can take. {slot.mediaTypes.includes('USBStick') ? '' : 'Disk images (.img) need a USB slot.'}</p>
      {:else}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-image">Image</label>
          <select id="{uid}-image" class="lr-input lr-input--mono" bind:value={image} disabled={pending}>
            <option value="">Choose an image</option>
            {#each images as i (i.name)}<option value={i.name}>{i.name} ({sizeText(i.size)})</option>{/each}
          </select>
        </div>
        {#if chosen}
          <div class="lr-field">
            <span class="lr-field__label">SHA-256</span>
            {#if chosen.sha256}
              <span class="mono-small hash">{chosen.sha256}</span>
              <p class="lr-field__help">Compare it with the image's published checksum, and after install if you can.</p>
            {:else}
              <p class="lr-field__help">{chosen.hashFailed ? 'Could not be computed: the file changed while it was read.' : 'Being computed. Open the dialog again to see it.'}</p>
            {/if}
          </div>
        {/if}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-ttl">Link works for</label>
          <select id="{uid}-ttl" class="lr-input" bind:value={ttl} disabled={pending} aria-describedby="{uid}-ttl-help">
            {#each lifetimes as l (l.minutes)}<option value={l.minutes}>{l.label}</option>{/each}
          </select>
          <p id="{uid}-ttl-help" class="lr-field__help">
            Only this BMC can fetch the image, until the link expires or you eject it. Choose a lifetime that covers the whole install.
          </p>
        </div>
      {/if}
    {:else}
      <Input
        label="Image URL"
        help="An http:// or https:// URL the BMC can reach. The BMC fetches it; Lumarack does not. The audit log records its host and a hash, not the path."
        error={urlTouched && urlProblem ? urlProblem : undefined}
        mono
        autocomplete="off"
        spellcheck={false}
        maxlength={maxURL}
        disabled={pending}
        onblur={() => (urlTouched = true)}
        bind:value={url}
      />
    {/if}

    {#if scheme === 'http'}
      <p class="lr-dialog__notice" role="note">The BMC fetches this image over plain HTTP. {httpWarning}</p>
    {:else if scheme === 'https'}
      <p class="small">The BMC fetches this image over HTTPS. Some BMCs need the server's CA uploaded first.</p>
    {/if}

    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={pending}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={pending || !ready}>{pending ? 'Inserting…' : 'Insert'}</Button>
    </div>
  </form>
</Dialog>

<style>
  .facts {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-1) var(--space-3);
    margin: 0;
    align-items: baseline;
  }

  .facts dd {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .sources {
    border: 0;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .choice {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .hash {
    overflow-wrap: anywhere;
  }

  p {
    margin: 0;
  }
</style>
