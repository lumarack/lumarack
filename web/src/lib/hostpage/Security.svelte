<!--
  The security check of a host (R0.17, T210): a user starts it, it only looks,
  and it repairs nothing. A question without an answer is never a pass.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import Button from '../components/Button.svelte';
  import { saveFilePicker } from '../importexport/api';
  import { saveContent, savesInGo } from '../save/save';
  import { checkSecurity, failureText, type SecurityResult } from '../servertools/api';
  import type { ToolsContext } from '../servertools/context';
  import { getShell } from '../shell';
  import type { HostPage } from './host-pages.svelte';
  import { csv, found, questions, stateWords, titleOf } from './security';

  let { ctx, page }: { ctx: ToolsContext; page: HostPage } = $props();

  const shell = getShell();
  const canSave = !savesInGo(shell);
  const picker = shell?.desktop?.() || shell?.webview?.() ? saveFilePicker() : null;

  let checking = $state(false);
  let error = $state('');
  let note = $state('');
  let gone = false;
  const report = $derived(page.security);
  const order = { problem: 0, unknown: 1, ok: 2 } as const;
  const rows = $derived([...(report?.results ?? [])].sort((a, b) => order[a.state] - order[b.state]));
  const count = (state: SecurityResult['state']) => rows.filter((r) => r.state === state).length;
  const dot = { ok: 'st-dot--ok', problem: 'st-dot--warn', unknown: '' } as const;
  const when = (at: string) => new Date(at).toLocaleString();

  async function check() {
    if (checking) return;
    checking = true;
    error = note = '';
    const res = await checkSecurity(ctx.api, ctx.target);
    if (gone) return;
    checking = false;
    if (!res.ok) {
      error = failureText(res);
      return;
    }
    page.security = res.data;
    const bad = res.data.results.filter((r) => r.state === 'problem').length;
    page.notes = { ...page.notes, security: bad ? String(bad) : '' };
  }

  async function save() {
    if (!report) return;
    const name = page.hostName.replace(/[^\w.-]+/g, '-').slice(0, 60) || 'host';
    note = (await saveContent(`security-check-${name}.csv`, csv(page.hostName, report), picker)).text;
  }

  let sheet: HTMLElement | undefined;
  function removeSheet() {
    window.removeEventListener('afterprint', removeSheet);
    sheet?.remove();
    sheet = undefined;
  }
  /** Puts the result into the page only to print it. All of it is text. */
  function print() {
    if (!report) return;
    removeSheet();
    const el = document.createElement('div');
    el.className = 'lr-printsheet';
    const add = (tag: string, text: string) => {
      const x = document.createElement(tag);
      x.textContent = text;
      el.append(x);
    };
    add('h1', `Security check of ${page.hostName}`);
    add('p', `${report.system} · ${when(report.at)} · ${report.asRoot ? 'with' : 'without'} root rights`);
    for (const r of rows) {
      add('h2', `${stateWords[r.state]}: ${titleOf(r)}`);
      if (found(r)) add('p', found(r));
      if (r.state === 'problem') {
        add('p', questions[r.id]?.means ?? '');
        add('p', `How to fix it: ${questions[r.id]?.fix ?? ''}`);
      }
    }
    sheet = el;
    document.body.append(el);
    window.addEventListener('afterprint', removeSheet);
    window.print();
  }
  onDestroy(() => {
    gone = true;
    removeSheet();
  });
</script>

<div class="st-bar">
  <h2 class="heading-2 grow">Security check</h2>
  {#if report}
    {#if canSave}<Button onclick={() => void save()}>Save as CSV</Button>{/if}
    <Button onclick={print}>Print</Button>
  {/if}
  <Button variant="primary" disabled={checking} disabledReason="Checking…" onclick={() => void check()}>{checking ? 'Checking…' : report ? 'Check again' : 'Check this server'}</Button>
</div>
<p class="small st-muted intro">
  Asks this server {Object.keys(questions).length} common questions. It only looks and changes nothing. It does not find every weak spot, and a server that is already
  taken over can lie.
</p>
{#if ctx.root.state !== 'ready'}
  <div class="st-note st-bar">
    <p class="grow">Some answers can be read only by root. Without sudo they show as "Could not be checked".</p>
    {#if ctx.askSudo && ctx.root.state === 'ask'}<Button onclick={ctx.askSudo}>Turn on sudo</Button>{/if}
  </div>
{/if}
{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{#if note}<p class="small" role="status">{note}</p>{/if}

{#if report}
  <p role="status">
    <strong>{count('problem')} {count('problem') === 1 ? 'problem' : 'problems'}</strong>, {count('unknown')} could not be checked, {count('ok')} passed.
    <span class="small st-muted">{when(report.at)}, {report.asRoot ? 'with' : 'without'} root rights</span>
  </p>
  <ul class="checks">
    {#each rows as r (r.id)}
      {@const q = questions[r.id]}
      <li>
        <span class="st-state"><span class="st-dot {dot[r.state]}" aria-hidden="true"></span>{stateWords[r.state]}</span>
        <div class="text">
          <strong>{titleOf(r)}</strong>
          {#if found(r)}<p class="small found">{found(r)}</p>{/if}
          {#if r.state === 'problem' && q}
            <p class="small">{q.means}</p>
            <p class="small"><strong>How to fix it:</strong> {q.fix}</p>
          {:else if q}
            <details class="small"><summary>What this means</summary><p>{q.means}</p></details>
          {/if}
        </div>
      </li>
    {/each}
  </ul>
{/if}

<style>
  .grow {
    flex: 1;
    min-width: 0;
  }

  h2,
  p {
    margin: 0;
  }

  h2.grow {
    flex-basis: 12rem;
  }

  .intro {
    max-width: 48rem;
  }

  .checks {
    display: flex;
    flex-direction: column;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  li {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2) var(--space-4);
    padding: var(--space-3) 0;
    border-top: 1px solid var(--border-100);
  }

  li > .st-state {
    flex: 0 0 12rem;
    align-self: flex-start;
  }

  .text {
    display: flex;
    flex: 1 1 20rem;
    flex-direction: column;
    gap: var(--space-1);
    min-width: 0;
    max-width: 48rem;
  }

  .found {
    overflow-wrap: anywhere;
  }
</style>
