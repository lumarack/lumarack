<!--
  The fields only a VNC or RDP endpoint has (R0.11): how it is reached, and
  for RDP the user name, domain and what of this computer is shared (all off
  unless chosen).
-->
<script lang="ts">
  import { getShell } from '../shell';

  interface Props {
    kind: 'vnc' | 'rdp';
    via: 'network' | 'ssh';
    username: string;
    domain: string;
    share: { drives?: boolean; printers?: boolean; clipboard?: boolean };
    /** The host has an SSH endpoint, or a jump host. */
    hasSsh: boolean;
    hasJump: boolean;
    /** The address, which follows the path: through SSH it is the host's own. */
    address: string;
  }

  let {
    kind,
    via = $bindable(),
    username = $bindable(),
    domain = $bindable(),
    share = $bindable(),
    hasSsh,
    hasJump,
    address = $bindable(),
  }: Props = $props();

  const uid = $props.id();
  const desktop = getShell()?.desktop?.() ?? false;
  const sharing = [
    ['drives', 'Share this computer’s drives (not with Remmina on Linux)'],
    ['printers', 'Share this computer’s printers'],
    ['clipboard', 'Share the clipboard'],
  ] as const;

  function changed() {
    if (via === 'ssh' && !address.trim()) address = '127.0.0.1';
    else if (via === 'network' && address.trim() === '127.0.0.1') address = '';
  }
</script>

<div class="lr-field">
  <label class="lr-field__label" for="{uid}-via">Connect</label>
  <select id="{uid}-via" class="lr-input" bind:value={via} onchange={changed} aria-describedby="{uid}-via-help">
    <option value="network">Directly, or through the host’s jump host</option>
    <option value="ssh">Through this host’s SSH connection</option>
  </select>
  <p id="{uid}-via-help" class="lr-field__help">
    {#if via === 'ssh'}
      The address is as the host sees it; 127.0.0.1 is the host itself.
      {#if kind === 'vnc'}VNC is not encrypted by itself; through SSH it travels inside the SSH connection.{/if}
      {#if !hasSsh}This needs an SSH endpoint on the host.{/if}
    {:else if kind === 'vnc' && hasSsh}
      VNC is not encrypted by itself. Through SSH is suggested for a host with SSH.
    {:else if hasJump}
      Goes through the jump host, encrypted only up to the jump host.
    {:else if kind === 'vnc'}
      VNC is not encrypted by itself: a direct connection can be read on the network.
    {/if}
    {#if kind === 'rdp' && !desktop}
      An .rdp file cannot go through SSH or a jump host: such a target opens in the desktop app only.
    {/if}
  </p>
</div>

{#if kind === 'rdp'}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-user">User name</label>
    <input id="{uid}-user" class="lr-input lr-input--mono" autocomplete="off" spellcheck="false" bind:value={username} />
  </div>
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-domain">Domain</label>
    <input id="{uid}-domain" class="lr-input lr-input--mono" autocomplete="off" spellcheck="false" bind:value={domain} />
    <p class="lr-field__help">
      Windows asks for the password; Lumarack never stores or passes it.
      {#if desktop}
        Through SSH or a jump host, Windows will warn about the certificate name, because it connects to a local tunnel address.
        Check that the certificate is the one you expect.
      {/if}
      The audit log records that a client was started or a file downloaded, not that the session succeeded.
    </p>
  </div>
  <fieldset class="share">
    <legend class="lr-field__label">Sharing</legend>
    {#each sharing as [key, label] (key)}
      <label class="lr-setting__toggle small">
        <input type="checkbox" checked={!!share[key]} onchange={(e) => (share = { ...share, [key]: e.currentTarget.checked })} />
        {label}
      </label>
    {/each}
  </fieldset>
{/if}

<style>
  .share {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    border: none;
    color: var(--ink-100);
  }
</style>
