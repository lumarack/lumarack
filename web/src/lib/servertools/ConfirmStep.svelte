<!--
  The last look before a change on a host (R0.15): where, what and the
  command in words. On a prod host its name is typed; what can cut the
  connection needs a tick; what needs root asks for the sudo password in the
  same dialog, unless sudo is on (R0.16). The server asks for all of it again.
-->
<script lang="ts">
  import { onDestroy, untrack, type Snippet } from 'svelte';
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { failureText, unknownOutcome, type Confirm } from './api';
  import type { Outcome, ToolsContext } from './context';
  import SudoField from './SudoField.svelte';

  interface Props {
    ctx: ToolsContext;
    /** The change needs root. */
    root?: boolean;
    object: string;
    /** The command in words. */
    command: string;
    prod: boolean;
    /** Why the object can carry the connection, or ''. */
    critical?: string;
    submit: string;
    /** What the children ask for is given. */
    complete?: boolean;
    cancel?: string;
    run: (confirm: Confirm) => Promise<ApiResult<unknown>>;
    onDone: (outcome: Outcome) => void;
    onCancel: () => void;
    /** The change is under way; the dialog around stays until its result is known. */
    pending?: boolean;
    children?: Snippet;
  }

  let { ctx, root = false, object, command, prod, critical = '', submit, complete = true, cancel = 'Cancel', run, onDone, onCancel, pending = $bindable(false), children }: Props = $props();

  let typed = $state('');
  let understood = $state(false);
  let error = $state('');
  let prodAsked = $state(false);
  let criticalAsked = $state('');

  const needsProd = $derived(prod || prodAsked);
  const why = $derived(critical || criticalAsked);
  const hostName = $derived(ctx.hostName);
  let password = $state('');
  const needsPassword = $derived(root && ctx.root.state === 'ask');
  const blocked = $derived(root && ctx.root.state === 'blocked' ? ctx.root.reason : '');
  const ready = $derived(complete && (!needsProd || typed.trim() === hostName) && (!why || understood) && (!needsPassword || password !== '') && !blocked);

  /** The dialog went with its page while the host was asked. */
  let gone = false;
  onDestroy(() => {
    gone = true;
    pending = false; // nothing here can end it any more
    password = typed = '';
  });

  // The page is left: nothing typed stays behind it, and the question goes.
  $effect(() => {
    if (ctx.onScreen) return;
    untrack(() => {
      password = typed = '';
      understood = false;
      if (!pending) onCancel();
    });
  });

  const reasons: Record<string, string> = {
    ssh: 'This service carries the SSH connection.',
    network: 'This service runs the network of the host.',
    firewall: 'This service runs the firewall of the host.',
    vpn: 'This service runs a VPN or tunnel to the host.',
    system: 'This is a core service of the system.',
    restart: 'All terminals and sessions on this host end. A server is usually back in a few minutes.',
    off: 'All terminals and sessions on this host end, and the server stays off until somebody turns it on. This host has a BMC in Lumarack, which can do that.',
    off_no_bmc: 'All terminals and sessions on this host end, and Lumarack cannot turn it on again: it knows no BMC for this host. Somebody has to press its power button, or start it where it is hosted.',
    login: 'This service handles logins on the host.',
  };

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (!ready || pending) return;
    pending = true;
    error = '';
    if (needsPassword) {
      // One entry is one try: the field is empty before the answer is here.
      const typedPassword = password;
      password = '';
      const sudo = await ctx.turnOnSudo(typedPassword);
      if (!sudo.ok) {
        pending = false;
        error = failureText(sudo);
        return;
      }
      if (gone) return; // nothing is changed that nobody sees any more
      if (!ctx.onScreen) {
        pending = false;
        error = 'You left the page. Nothing was changed.';
        return;
      }
    }
    const res = await run({ host: needsProd ? typed.trim() : '', critical: !!why && understood });
    pending = false;
    if (res.ok) return onDone({ kind: 'ok', message: '' });
    if (unknownOutcome(res)) return onDone({ kind: 'unknown', message: 'The result is not known. The list was read again: check the state.' });
    const code = res.kind === 'error' || res.kind === 'unauthorized' ? res.code : undefined;
    if (code === 'unrecorded') return onDone({ kind: 'ok', message: res.message });
    if (code === 'changed') return onDone({ kind: 'changed', message: res.message });
    if (code === 'prod_unconfirmed') prodAsked = true;
    // The server saw a risk the page did not: the warning and its tick, not an error.
    if (code === 'critical') {
      criticalAsked = 'other';
      return;
    }
    error = failureText(res);
    // Sudo ended meanwhile: the dialog asks for the password again.
    if (code && ['sudo_off', 'sudo_wrong', 'sudo_wrong_last', 'needs_root', 'login_changed'].includes(code)) void ctx.reload();
  }
</script>

<form class="lr-dialog__form" onsubmit={go}>
  <dl class="st-facts">
    <dt>Host</dt>
    <dd>{hostName} <EnvironmentTag environment={needsProd ? 'prod' : ctx.environment} /></dd>
    <dt>What</dt>
    <dd class="mono-small">{object}</dd>
    <dt>Command</dt>
    <dd>{command}</dd>
  </dl>
  {@render children?.()}
  {#if why}
    <div class="lr-dialog__notice" role="note">
      <p>
        <strong>Warning.</strong> {reasons[why] ?? 'This service can carry your connection to the host.'}
        {#if !['restart', 'off', 'off_no_bmc'].includes(why)}
          Lumarack's own connection to the host may be cut, and you may need the BMC console to get back.
        {/if}
      </p>
      <label><input type="checkbox" bind:checked={understood} /> I understand</label>
    </div>
  {/if}
  {#if needsProd}
    <Input label="Type {hostName} to confirm" mono autocomplete="off" autocapitalize="off" spellcheck={false} bind:value={typed} />
  {/if}
  {#if needsPassword}
    <SudoField user={ctx.overview.user} {hostName} bind:value={password} />
  {:else if blocked}
    <p class="lr-field__error" role="alert">{blocked}</p>
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <div class="lr-dialog__actions">
    <Button onclick={onCancel} disabled={pending}>{cancel}</Button>
    <Button type="submit" variant={needsProd || why ? 'danger' : 'primary'} disabled={pending || !ready}>{submit}</Button>
  </div>
</form>
