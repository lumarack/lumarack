<!--
  The sudo password (R0.16, T195). It names whose it is and where it goes. The
  browser is asked not to offer or save it.
-->
<script lang="ts">
  import Input from '../components/Input.svelte';

  let { user, hostName, value = $bindable('') }: { user: string; hostName: string; value: string } = $props();
</script>

<Input
  label="Sudo password of {user} on {hostName}"
  help="Never saved. Lumarack's server remembers it for 5 minutes, for this host and this sign-in only, then forgets it."
  type="password"
  autocomplete="new-password"
  autocapitalize="off"
  spellcheck={false}
  maxlength={255}
  data-1p-ignore
  data-lpignore="true"
  bind:value
/>
