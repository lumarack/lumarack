<!-- A column header that sorts its table: aria-sort says how, an arrow shows it. -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    label: string;
    /** Set while this column sorts the table. */
    asc?: boolean;
    onSort: () => void;
    /** Before the button, such as a box that chooses every row. */
    lead?: Snippet;
  }

  let { label, asc, onSort, lead }: Props = $props();
</script>

<th scope="col" aria-sort={asc === undefined ? undefined : asc ? 'ascending' : 'descending'}>
  {@render lead?.()}
  <button type="button" class="lr-hosttable__sort" onclick={onSort}>
    {label}{#if asc !== undefined}<span aria-hidden="true">{asc ? ' ↑' : ' ↓'}</span>{/if}
  </button>
</th>
