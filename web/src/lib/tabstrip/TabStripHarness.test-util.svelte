<!-- A TabStrip with plain tabs, for its test. -->
<script lang="ts">
  import TabStrip from './TabStrip.svelte';

  interface Props {
    names: string[];
    active: number;
    onPick: (id: number) => void;
  }

  let { names, active, onPick }: Props = $props();
  const entries = $derived(names.map((label, id) => ({ id, label, detail: id === 2 ? 'Serial' : '', environments: [id === 1 ? ('prod' as const) : null] })));
</script>

<TabStrip label="Tabs" {entries} {active} {onPick}>
  {#each names as name, id (name)}
    <li class:current={id === active}>
      <button type="button" aria-current={id === active ? 'true' : undefined} onclick={() => onPick(id)}><span class="name">{name}</span></button>
    </li>
  {/each}
  {#snippet after()}<button type="button">New tab</button>{/snippet}
</TabStrip>
