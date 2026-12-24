<!--
  The last look before a change on a host (R0.15): where, what and the
  command in words. A prod host needs "prod" typed; a service the connection
  may depend on needs a tick. The server asks for both again.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { failureText, unknownOutcome, type Confirm } from './api';
  import type { Outcome } from './context';

  interface Props {
    hostName: string;
    object: string;
    /** The command in words. */
    command: string;
    prod: boolean;
    /** Why the object can carry the connection, or ''. */
    critical?: string;
    submit: string;
    cancel?: string;
    run: (confirm: Confirm) => Promise<ApiResult<unknown>>;
    onDone: (outcome: Outcome) => void;
    onCancel: () => void;
    /** The change is under way; the dialog around stays until its result is known. */
    pending?: boolean;
    children?: Snippet;
  }

  let { hostName, object, command, prod, critical = '', submit, cancel = 'Cancel', run, onDone, onCancel, pending = $bindable(false), children }: Props = $props();

  let typed = $state('');
  let understood = $state(false);
  let error = $state('');
  let prodAsked = $state(false);
  let criticalAsked = $state('');

  const needsProd = $derived(prod || prodAsked);
  const why = $derived(critical || criticalAsked);
  const ready = $derived((!needsProd || typed === 'prod') && (!why || understood));

  const reasons: Record<string, string> = {
    ssh: 'This service carries the SSH connection.',
    network: 'This service runs the network of the host.',
    firewall: 'This service runs the firewall of the host.',
    vpn: 'This service runs a VPN or tunnel to the host.',
    system: 'This is a core service of the system.',
    login: 'This service handles logins on the host.',
  };

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (!ready || pending) return;
    pending = true;
    error = '';
    const res = await run({ environment: needsProd ? typed : '', critical: !!why && understood });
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
  }
</script>

<form class="lr-dialog__form" onsubmit={go}>
  <dl class="st-facts">
    <dt>Host</dt>
    <dd>{hostName} {#if needsProd}<EnvironmentTag environment="prod" />{/if}</dd>
    <dt>What</dt>
    <dd class="mono-small">{object}</dd>
    <dt>Command</dt>
    <dd>{command}</dd>
  </dl>
  {@render children?.()}
  {#if why}
    <div class="lr-dialog__notice" role="note">
      <p>
        <strong>Warning.</strong> {reasons[why] ?? 'This service can carry your connection to the host.'} Lumarack's own connection to the
        host may be cut, and you may need the BMC console to get back.
      </p>
      <label><input type="checkbox" bind:checked={understood} /> I understand</label>
    </div>
  {/if}
  {#if needsProd}
    <Input label="Type prod to confirm" help="Type prod exactly." mono autocomplete="off" spellcheck={false} bind:value={typed} />
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <div class="lr-dialog__actions">
    <Button onclick={onCancel} disabled={pending}>{cancel}</Button>
    <Button type="submit" variant={needsProd || why ? 'danger' : 'primary'} disabled={pending || !ready}>{submit}</Button>
  </div>
</form>
