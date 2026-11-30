<!--
  The workspace: organization tree, tabs and host detail. Each pane shows an
  honest empty state until T2.4 fills it.
-->
<main class="workspace">
  <nav class="pane tree" aria-label="Organization">
    <h2 class="pane-title label">Organization</h2>
    <p class="empty small">No workspaces yet.</p>
  </nav>

  <section class="pane tabs" aria-label="Tabs">
    <div class="empty-state">
      <h1 class="heading-2">No host open</h1>
      <p class="body">Select a host in the tree to open its terminal, BMC panel or console.</p>
    </div>
  </section>

  <aside class="pane detail" aria-label="Host detail">
    <h2 class="pane-title label">Host detail</h2>
    <p class="empty small">No host selected.</p>
  </aside>
</main>

<style>
  /* Pane widths are layout dimensions, kept here in one place. */
  .workspace {
    --tree-width: minmax(14rem, 18rem);
    --detail-width: minmax(16rem, 22rem);

    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: var(--tree-width) 1fr var(--detail-width);
  }

  .pane {
    min-width: 0;
    overflow: auto;
    background: var(--bg-100);
    padding: var(--space-4);
  }

  .tree {
    border-right: 1px solid var(--border-100);
  }

  .detail {
    border-left: 1px solid var(--border-100);
  }

  .tabs {
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--bg-000);
  }

  .pane-title {
    margin: 0 0 var(--space-3);
    color: var(--ink-200);
  }

  .empty {
    margin: 0;
    color: var(--ink-200);
  }

  .empty-state {
    text-align: center;
    padding: var(--space-12);
  }

  .empty-state h1 {
    margin: 0 0 var(--space-2);
  }

  .empty-state p {
    margin: 0;
    color: var(--ink-200);
  }
</style>
