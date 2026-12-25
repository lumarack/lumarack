<!-- The look shared by the server tools' sections, in the pane and on the host's page (R0.15, R0.16). -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<div class="tools-body">{@render children()}</div>

<style>
  .tools-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    min-width: 0;
  }

  .tools-body :global(p),
  .tools-body :global(h3),
  .tools-body :global(dl),
  .tools-body :global(dd) {
    margin: 0;
  }

  .tools-body :global([aria-pressed='true']) {
    background: var(--accent-subtle);
  }

  .tools-body :global(.st-bar) {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .tools-body :global(.st-pick) {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .tools-body :global(.st-muted) {
    color: var(--ink-200);
  }

  .tools-body :global(.st-note) {
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    border-left: 4px solid var(--status-warn);
    border-radius: var(--radius-sm);
  }

  .tools-body :global(.st-table th),
  .tools-body :global(.st-table td) {
    vertical-align: top;
    overflow-wrap: break-word;
  }

  /* Names, commands and paths may break anywhere, so that they do not push the table wide. */
  .tools-body :global(.st-table tbody th),
  .tools-body :global(.st-table .mono-small) {
    overflow-wrap: anywhere;
  }

  .tools-body :global(.st-table tbody th) {
    min-width: 8rem;
  }

  .tools-body :global(.st-table td) {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }

  /* Short words stay whole; long names may break anywhere. */
  .tools-body :global(.st-table thead th),
  .tools-body :global(.st-table .st-state) {
    white-space: nowrap;
  }

  .tools-body :global(.st-table strong) {
    overflow-wrap: normal;
  }

  .tools-body :global(.st-actions) {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }

  /* As a cell it stays one, so that its line is the row's. */
  .tools-body :global(td.st-actions) {
    display: table-cell;
    white-space: nowrap;
  }

  .tools-body :global(td.st-actions > * + *) {
    margin-left: var(--space-1);
  }

  .tools-body :global(.st-link) {
    border: 0;
    padding: 0;
    background: none;
    color: var(--accent-text);
    text-align: left;
    cursor: pointer;
  }

  .tools-body :global(.st-link:focus-visible) {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .tools-body :global(.st-state) {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .tools-body :global(.st-state--running svg),
  .tools-body :global(.st-state--active) {
    color: var(--status-ok);
  }

  .tools-body :global(.st-state--dead svg),
  .tools-body :global(.st-state--failed) {
    color: var(--status-crit);
  }

  .tools-body :global(.st-facts) {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-3);
    overflow-wrap: anywhere;
  }

  .tools-body :global(.st-log) {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .tools-body :global(.st-lines) {
    height: 24rem;
    overflow: auto;
    padding: var(--space-2);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-sm);
  }

  .tools-body :global(.st-line) {
    display: flex;
    flex-wrap: wrap;
    column-gap: var(--space-2);
    border-left: 3px solid transparent;
    padding-left: var(--space-1);
  }

  .tools-body :global(.st-line.crit) {
    border-left-color: var(--status-crit);
  }

  .tools-body :global(.st-line.warn) {
    border-left-color: var(--status-warn);
  }

  .tools-body :global(.st-text),
  .tools-body :global(.st-command) {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .tools-body :global(.st-priority) {
    font-weight: 600;
  }

  .tools-body :global(.st-jobs) {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .tools-body :global(.st-job) {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-3);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  .tools-body :global(.st-job--off) {
    border-style: dashed;
    color: var(--ink-200);
  }

  .tools-body :global(.st-words) {
    font-size: 16px;
    line-height: 24px;
    font-weight: 600;
  }

  .tools-body :global(.st-runs) {
    margin: 0;
    padding-left: var(--space-6);
  }

  .tools-body :global(.st-warning) {
    display: flex;
    align-items: flex-start;
    gap: var(--space-1);
    padding: var(--space-1) var(--space-2);
    border-left: 4px solid var(--border-200);
  }

  .tools-body :global(.st-warning--warn) {
    border-left-color: var(--status-warn);
    background: var(--bg-200);
  }

  .tools-body :global(.st-preview),
  .tools-body :global(.st-fields) {
    display: grid;
    gap: var(--space-2);
  }

  .tools-body :global(.st-fields) {
    grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr));
  }

  .tools-body :global(.st-days) {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .tools-body :global(.st-compare) {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr));
    gap: var(--space-2);
  }

  .tools-body :global(.st-plain) {
    margin: 0;
    max-height: 20rem;
    overflow: auto;
    padding: var(--space-2);
    background: var(--bg-200);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .tools-body :global(.st-diff--add) {
    font-weight: 600;
  }

  .tools-body :global(.st-diff--del) {
    text-decoration: line-through;
  }

  /* On a wide table the actions stay on one line. */
  .tools-body :global(.st-table .st-actions) {
    flex-wrap: nowrap;
  }

  /* The queries measure a table's own box, never one a dialog sits in. */
  .tools-body :global(.st-cq) {
    container: st / inline-size;
  }

  /* A narrow pane shows each row of a table as a block. */
  @container st (max-width: 40rem) {
    .tools-body :global(.st-table thead) {
      display: none;
    }

    .tools-body :global(.st-table tr),
    .tools-body :global(.st-table th),
    .tools-body :global(.st-table td) {
      display: block;
    }

    .tools-body :global(.st-table td:not(:empty)[data-label]::before) {
      content: attr(data-label) ': ';
      color: var(--ink-200);
    }

    .tools-body :global(.st-table .st-actions) {
      display: flex;
      flex-wrap: wrap;
    }
  }

  /* A table with many words needs more room to stay one. */
  @container st (max-width: 52rem) {
    .tools-body :global(.st-table--wide thead) {
      display: none;
    }

    .tools-body :global(.st-table--wide tr),
    .tools-body :global(.st-table--wide th),
    .tools-body :global(.st-table--wide td) {
      display: block;
    }

    .tools-body :global(.st-table--wide td:not(:empty)[data-label]::before) {
      content: attr(data-label) ': ';
      color: var(--ink-200);
    }

    .tools-body :global(.st-table--wide .st-actions) {
      display: flex;
      flex-wrap: wrap;
    }
  }

  /* A coloured dot stands beside a word, never alone. */
  .tools-body :global(.st-dot) {
    display: inline-block;
    flex: none;
    width: var(--space-2);
    height: var(--space-2);
    border-radius: var(--radius-full);
    background: var(--status-unknown);
  }

  .tools-body :global(.st-dot--ok) {
    background: var(--status-ok);
  }

  .tools-body :global(.st-dot--warn) {
    background: var(--status-warn);
  }

  .tools-body :global(.st-dot--crit) {
    background: var(--status-crit);
  }

  .tools-body :global(.st-name) {
    display: block;
    font-weight: 600;
  }

  .tools-body :global(.st-block) {
    display: block;
  }
</style>
