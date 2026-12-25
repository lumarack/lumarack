<!--
  Restart and shut down the host from the head of its page (R0.17, T213). It
  is always there; where it cannot work it says why. The confirmation, sudo and
  the rights are those of every other change that needs root.
-->
<script lang="ts">
  import Power from '@lucide/svelte/icons/power';
  import RotateCw from '@lucide/svelte/icons/rotate-cw';
  import { getApi } from '../api';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import MenuButton from '../components/MenuButton.svelte';
  import { restartHost, shutDownHost } from '../servertools/api';
  import ConfirmStep from '../servertools/ConfirmStep.svelte';
  import { whyNot, type Outcome, type ToolsContext } from '../servertools/context';
  import { getHost } from '../workspace/api';
  import type { HostPage } from './host-pages.svelte';

  let { page, ctx }: { page: HostPage; ctx: ToolsContext | null | undefined } = $props();
  const api = getApi();

  let ask = $state.raw<{ off: boolean; prod: boolean; bmc: boolean } | null>(null);
  let pending = $state(false);
  let notice = $state('');

  const refused = $derived(
    !page.endpointId
      ? 'This needs an SSH address. A host with a BMC can be switched in the BMC section.'
      : !ctx
        ? 'Lumarack is not connected to this host.'
        : !ctx.overview.linux || !ctx.overview.systemd.available
          ? 'This needs a Linux host with systemd.'
          : whyNot(ctx, true),
  );

  // Without the connection the question is over: it must not come back by itself.
  $effect(() => {
    if (ctx) return;
    ask = null;
    pending = false;
  });

  async function begin(off: boolean) {
    if (!ctx) return;
    notice = '';
    const mine = question();
    const [prod, host] = await Promise.all([ctx.prod(), off ? getHost(api, page.workspace, page.hostId) : null]);
    if (!mine() || !ctx) return;
    // What could not be read counts as no BMC: the stronger warning.
    ask = { off, prod, bmc: !!host?.ok && host.data.endpoints.some((e) => e.kind === 'bmc') };
  }

  function done(outcome: Outcome) {
    const off = ask?.off;
    ask = null;
    notice = outcome.kind === 'ok' && !outcome.message ? (off ? 'The server is shutting down.' : 'The server is restarting. It is usually back in a few minutes.') : outcome.message;
  }
</script>

{#snippet icon()}<Power size={16} aria-hidden="true" />{/snippet}

{#if refused}
  <Button {icon} disabled disabledReason={refused}>Power</Button>
{:else}
  <MenuButton
    label="Power"
    alignRight
    {icon}
    items={() => [
      { id: 'restart', label: 'Restart…', icon: RotateCw, run: () => void begin(false) },
      { id: 'off', label: 'Shut down…', icon: Power, danger: true, run: () => void begin(true) },
    ]}
  />
{/if}
{#if notice}<span class="small" role="status">{notice}</span>{/if}

{#if ask && ctx}
  {@const a = ask}
  <Dialog title={a.off ? 'Shut down the server?' : 'Restart the server?'} onClose={() => (ask = null)} dirty={false} locked={pending}>
    <ConfirmStep
      {ctx}
      root
      object="the whole server"
      command={a.off ? 'systemctl poweroff' : 'systemctl reboot'}
      prod={a.prod}
      critical={a.off ? (a.bmc ? 'off' : 'off_no_bmc') : 'restart'}
      submit={a.off ? 'Shut down server' : 'Restart server'}
      run={(confirm) => (a.off ? shutDownHost : restartHost)(ctx.api, ctx.target, confirm)}
      onDone={done}
      bind:pending
      onCancel={() => (ask = null)}
    />
  </Dialog>
{/if}
