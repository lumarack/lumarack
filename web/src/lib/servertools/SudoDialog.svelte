<!-- Turning on sudo by itself, without an action (R0.16). -->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';
  import { failureText } from './api';
  import type { ToolsContext } from './context';
  import SudoField from './SudoField.svelte';

  let { ctx, environment, onClose }: { ctx: ToolsContext; environment: Environment | null; onClose: () => void } = $props();

  let password = $state('');
  let pending = $state(false);
  let error = $state('');

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !password) return;
    pending = true;
    error = '';
    const typed = password;
    // One entry is one try: the field is empty before the answer is here.
    password = '';
    const res = await ctx.turnOnSudo(typed);
    pending = false;
    if (res.ok) onClose();
    else error = failureText(res);
  }
  const blocked = $derived(ctx.root.state === 'blocked');
</script>

<Dialog title="Turn on sudo?" {onClose} dirty={false} locked={pending}>
  <form class="lr-dialog__form" onsubmit={go}>
    <p class="lr-dialog__body">
      Actions that need root will work on {ctx.hostName}
      <EnvironmentTag {environment} /> for 5 minutes. Every change still asks you first.
    </p>
    <SudoField user={ctx.overview.user} hostName={ctx.hostName} bind:value={password} />
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={pending || !password || blocked}>{pending ? 'Asking the host…' : 'Turn on sudo'}</Button>
    </div>
  </form>
</Dialog>
