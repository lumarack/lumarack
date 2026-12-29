<!-- Gives SshAsk the workspace screen's say over who may change logins. -->
<script lang="ts">
  import type { ComponentProps } from 'svelte';
  import { untrack } from 'svelte';
  import { setChangeLogin } from './change-login';
  import SshAsk from './SshAsk.svelte';

  let { admin, ...rest }: ComponentProps<typeof SshAsk> & { admin: boolean } = $props();
  const may = untrack(() => admin);
  setChangeLogin({ can: () => may, open: () => {} });
</script>

<SshAsk {...rest} />
