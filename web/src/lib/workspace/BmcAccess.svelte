<!--
  Beside "Open BMC panel" (R0.19): the quiet way past Lumarack, and what went
  wrong when Lumarack last logged in to the card by itself. A failed login is
  never silent: it says why, and what to do. Where Lumarack could log in but
  the switch is off, it says that too, since a stored login alone does nothing.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { teamId } from '../team/team';
  import { bmcLogin, loginDrivers, loginTried, turnOnBmcLogin, type BmcLogin, type Endpoint, type Workspace } from './api';
  import { loginProblem } from './bmc-login';
  import BmcLoginCopy from './BmcLoginCopy.svelte';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    endpoint: Endpoint;
    onOpenPanel?: () => void;
    onOpenDirect: () => void;
    /** The switch was turned on here. */
    onChanged?: (e: Endpoint) => void;
    visible?: boolean;
  }
  let { workspace, hostId, hostName, endpoint, onOpenPanel, onOpenDirect, onChanged, visible = true }: Props = $props();
  const api = getApi();

  let login = $state.raw<BmcLogin | null>(null);
  let run = 0;

  async function load() {
    // Only a card Lumarack logs in to has something to tell.
    if (!endpoint.experimentalLogin) return;
    const mine = ++run;
    const res = await bmcLogin(api, workspace.id, hostId, endpoint.id);
    // Without an answer the panel itself still says why it does not open.
    if (mine === run) login = res.ok ? res.data : null;
  }

  $effect(() => {
    if (visible) untrack(() => void load());
  });

  const byHand = $derived(!!onOpenPanel && endpoint.kind === 'bmc' && !endpoint.experimentalLogin && Object.hasOwn(loginDrivers, endpoint.driver ?? ''));
  let busy = $state(false);
  let error = $state('');

  async function turnOn() {
    if (busy) return;
    busy = true;
    error = '';
    const res = await turnOnBmcLogin(api, workspace.id, hostId, endpoint.id);
    busy = false;
    if (res.ok) onChanged?.(res.data);
    else error = errorText(res);
  }

  const problem = $derived(login ? loginProblem(login) : null);
  const clock = (d: Date) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
</script>

<svelte:window onfocus={() => visible && void load()} />

{#if problem && login}
  <div class="lr-dialog__notice problem" role="status">
    <p class="small">
      Lumarack could not keep a login to this BMC{#if login.at}{' '}at {clock(login.at)}{/if}. {problem}
      {#if login.until && login.until.getTime() > Date.now()}It tries again after {clock(login.until)}.{/if}
    </p>
    {#if onOpenPanel}<div><Button onclick={onOpenPanel}>Try again</Button></div>{/if}
  </div>
{/if}
{#if byHand}
  <div class="direct">
    {#if workspace.role === 'admin' && onChanged}
      <Button disabled={busy} onclick={() => void turnOn()}>Log in by itself</Button>
      <span class="small muted">Off now: you log in on the card's page yourself. When on, Lumarack logs in with the stored BMC login (experimental).</span>
    {:else}
      <span class="small muted">You log in on the card's page yourself. An admin can let Lumarack log in with the stored BMC login.</span>
    {/if}
  </div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{/if}
{#if onOpenPanel && endpoint.kind === 'bmc' && endpoint.driver === 'ilo'}
  <p class="small muted">{loginTried.ilo} Parts of its panel or console may not work{teamId ? '.' : ': then use “Open directly”.'}</p>
{/if}
{#if !teamId}
  <div class="direct">
    <Button variant="ghost" aria-label="Open the BMC of {hostName} directly" onclick={onOpenDirect}>Open directly</Button>
    {#if endpoint.kind === 'bmc'}<BmcLoginCopy {workspace} {hostId} {hostName} endpointId={endpoint.id} {visible} />{/if}
    <span class="small muted">Opens the card's own address in your browser, without Lumarack. You log in there yourself, and nothing checks the card's certificate but your browser.</span>
  </div>
{/if}

<style>
  p {
    margin: 0;
  }

  .problem {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .direct {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
