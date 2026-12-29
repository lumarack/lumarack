<!--
  What stands before a host's server tools: they are off, the host cannot be
  reached, its key or login needs a look, or it runs no Linux. Past it, children
  get the context (R0.15, R0.16).
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import Button from '../components/Button.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import SshAskForm from '../credentials/SshAsk.svelte';
  import { SshAsk } from '../credentials/ssh-ask.svelte';
  import { getApi } from '../api';
  import { untrack } from 'svelte';
  import { credentialCodes, hostKeyButton, hostKeyCodes } from '../terminal/session.svelte';
  import type { ToolsConnection, ToolsPlace } from './connection.svelte';
  import type { LogPick, ToolsContext } from './context';

  interface Props {
    tools: ToolsConnection;
    place: ToolsPlace;
    /** Shows the host's key and settings. */
    onShowHost: () => void;
    /** False while another page or view covers this one. */
    onScreen?: boolean;
    askSudo?: () => void;
    openLog?: (pick: LogPick) => void;
    children: Snippet<[ToolsContext]>;
  }

  let { tools, place, onShowHost, onScreen = true, askSudo, openLog, children }: Props = $props();
  const changeLogin = getChangeLogin();
  const failure = $derived(tools.failure);
  const ask = untrack(() => new SshAsk(getApi(), place));
  const ctx = $derived(tools.context({ askSudo, openLog, onScreen }));
</script>

{#if failure?.code === 'tools_off'}
  <p class="small">
    Server tools show a Linux host's Docker containers, systemd services, cron jobs and logs, and can start, stop and change them. They
    are off in this workspace.
  </p>
  {#if tools.admin}
    <div class="st-bar">
      <Button variant="primary" onclick={() => void tools.allow('view')}>Turn on: view only</Button>
      <Button onclick={() => void tools.allow('change')}>Turn on: view and change</Button>
    </div>
    <p class="small st-muted">{failure.message}</p>
  {:else}
    <p class="small">Ask a workspace admin to turn them on.</p>
  {/if}
{:else if (failure?.code === 'key_locked' || failure?.code === 'second_password') && failure.key}
  <SshAskForm {ask} code={failure.code} message={failure.message} key_={failure.key} onRetry={() => void tools.connect()} />
{:else if failure}
  <p class="lr-field__error" role="alert">{failure.message}</p>
  <div class="st-bar">
    {#if hostKeyCodes.includes(failure.code)}
      <Button onclick={onShowHost}>{hostKeyButton(failure.code)}</Button>
    {:else if credentialCodes.includes(failure.code)}
      {#if changeLogin?.can(place.workspace)}
        {@const code = failure.code}
        <Button
          variant="primary"
          onclick={() =>
            changeLogin.open({ workspace: place.workspace, hostId: place.hostId, hostName: place.hostName, endpointId: place.endpointId, kind: 'ssh', refused: code === 'auth_failed' })}
          >{code === 'auth_failed' ? 'Enter the new login' : 'Enter a login'}</Button
        >
      {/if}
      <Button onclick={onShowHost}>Show host settings</Button>
    {/if}
    <Button onclick={() => void tools.connect()}>Try again</Button>
  </div>
{:else if !ctx}
  <p class="small st-muted" role="status">Connecting…</p>
{:else if !ctx.overview.linux}
  <p class="small">This host does not run Linux. The server tools work on Linux hosts only.</p>
{:else}
  {#if Math.abs(ctx.overview.skewSeconds) > 60}
    <p class="st-note small" role="alert">
      The host's clock is {Math.abs(ctx.overview.skewSeconds)} seconds {ctx.overview.skewSeconds > 0 ? 'ahead of' : 'behind'} this server's. Times of logs and jobs
      follow the host's clock.
    </p>
  {/if}
  {@render children(ctx)}
{/if}
