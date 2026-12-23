<!--
  The broadcast bar (T9.4): the group's members with their environments,
  prod first, and how each joined; a line field that sends through the
  server (audited with its hash and first 1 KiB); a password field, "Send
  secret", audited by length only and chosen by itself when a member shows
  a password prompt; live mode behind a warning; and Stop. Results and
  refusals are constant words; host names are text.
-->
<script lang="ts">
  import Radio from '@lucide/svelte/icons/radio';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import { escapeControls } from '../runs/text';
  import { joinTexts, leaveTexts, lineProblem, type LineAnswer } from './multiexec';
  import { prodFirst, type Broadcast } from './multiexec.svelte';
  import type { Pane } from './tabs.svelte';

  interface Props {
    broadcast: Broadcast;
    pane: (id: number) => Pane | undefined;
  }

  let { broadcast, pane }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  let line = $state('');
  let secret = $state('');
  /** The user chose the normal line while a prompt shows; reset when it goes. */
  let lineChosen = $state(false);
  let secretChosen = $state(false);
  let busy = $state(false);
  let status = $state('');
  let error = $state('');
  /** A line that matched a destructive pattern, waiting for the second confirmation. */
  let destructive = $state<string | null>(null);
  let liveWarning = $state(false);

  const members = $derived(prodFirst(broadcast.members.flatMap((id) => pane(id) ?? [])));
  const joined = $derived(broadcast.joined.length);
  const localPanes = $derived(broadcast.all.filter((id) => pane(id)?.kind === 'local').flatMap((id) => pane(id) ?? []));
  /** Added local panes the input reaches now. */
  const reached = $derived(broadcast.locals.filter((id) => broadcast.localReached(id)).length);
  const live = $derived(broadcast.live);
  const prompt = $derived(
    broadcast.joined.some((id) => broadcast.sessionOf(id)?.passwordPrompt) ||
      broadcast.locals.some((id) => broadcast.localSession(id)?.passwordPrompt),
  );
  $effect(() => {
    if (!prompt) lineChosen = false;
  });
  const secretMode = $derived(secretChosen || (prompt && !lineChosen));

  function stateText(id: number): string {
    const g = broadcast.sessionOf(id)?.group;
    if (!g) return 'Not in the group';
    if (g.state === 'pending') return 'Joining…';
    if (g.state === 'joined') return g.live ? 'Live' : 'Joined';
    if (g.state === 'refused') return joinTexts[g.code] ?? 'Refused.';
    return leaveTexts[g.reason] ?? 'Left the group.';
  }

  function localText(id: number): string {
    if (broadcast.localReached(id)) return live ? 'Live' : 'Added';
    return broadcast.locals.includes(id) ? 'Waiting for a server terminal' : 'Not connected any more';
  }

  function summary(a: LineAnswer, local: number): string {
    const sent = a.members.filter((m) => m.result === 'sent').length;
    const other = a.members.length - sent;
    const here = sent && local ? ` and ${local} on this computer` : '';
    return `Sent to ${sent} of ${a.members.length} terminal${a.members.length === 1 ? '' : 's'}${other ? ` (${other} did not take it)` : ''}${here}.`;
  }

  async function send(text: string, isSecret: boolean, confirmDestructive = false) {
    error = '';
    status = '';
    const problem = lineProblem(text);
    if (problem) {
      error = problem;
      return;
    }
    const id = broadcast.id;
    if (!id || busy) return;
    busy = true;
    const here = reached;
    const res = await broadcast.sendLine(api, broadcast.workspace, { group: id, line: text, secret: isSecret, confirmDestructive });
    busy = false;
    if (isSecret) secret = '';
    if (res.ok) {
      if (!isSecret) line = '';
      status = summary(res.data, here);
      return;
    }
    if (res.code === 'confirm_destructive' && !isSecret) {
      destructive = text;
      return;
    }
    if (res.code === 'confirm_destructive') {
      error = 'The secret matches a destructive pattern. Send it as a normal line to confirm it.';
      return;
    }
    error = res.message;
  }

  function submitLine(e: SubmitEvent) {
    e.preventDefault();
    if (secretMode) void send(secret, true);
    else void send(line, false);
  }

  function confirmDestructive() {
    const text = destructive;
    destructive = null;
    if (text !== null) void send(text, false, true);
  }

  function useLine() {
    secretChosen = false;
    lineChosen = true;
  }

  function useSecret() {
    secretChosen = true;
    lineChosen = false;
  }

  // Live mode ends after ten minutes without input, here and on the server.
  $effect(() => {
    if (!live) return;
    const t = setInterval(() => broadcast.idleCheck(), 15_000);
    return () => clearInterval(t);
  });
</script>

<section class="bar" aria-label="Broadcast">
  <div class="top">
    <Radio size={16} aria-hidden="true" />
    <h2 class="label">Broadcast to {joined + reached} of {members.length + localPanes.length} terminal{members.length + localPanes.length === 1 ? '' : 's'}</h2>
    <span class="mode small">{live ? 'Broadcast: live' : 'Broadcast: line'}</span>
    <span class="grow"></span>
    {#if live}
      <Button onclick={() => broadcast.setLive(false)}>Turn off live mode</Button>
    {:else}
      <Button disabled={joined === 0} disabledReason="No terminal has joined yet." onclick={() => (liveWarning = true)}>Live mode…</Button>
    {/if}
    <Button variant="ghost" onclick={() => broadcast.stop()}>Stop broadcast</Button>
  </div>
  <ul class="members" aria-label="Members">
    {#each members as p (p.id)}
      <li>
        <span class="name">{p.hostName}</span>
        <EnvironmentTag environment={p.environment} />
        <span class="small muted">{stateText(p.id)}</span>
        <button type="button" class="drop small" aria-label="Remove {p.hostName} from the broadcast" onclick={() => broadcast.remove(p.id)}>
          Remove
        </button>
      </li>
    {/each}
    {#each localPanes as p (p.id)}
      <li>
        <span class="name">{p.hostName}</span>
        <LocalBadges elevated={p.local?.elevated} />
        <span class="small muted">{localText(p.id)}</span>
        <button type="button" class="drop small" aria-label="Remove {p.hostName} on this computer from the broadcast" onclick={() => broadcast.remove(p.id)}>
          Remove
        </button>
      </li>
    {/each}
  </ul>
  {#if live}
    <p class="small note" role="status">
      Live mode: keystrokes in a member pane go to every pane in the group, including passwords. They are not audited
      as text.
    </p>
  {:else}
    <form class="send" onsubmit={submitLine}>
      {#if secretMode}
        <label class="lr-visually-hidden" for="{uid}-secret">Secret for every terminal</label>
        <input
          id="{uid}-secret"
          class="lr-input lr-input--mono"
          type="password"
          autocomplete="off"
          placeholder={prompt ? 'A member asks for a password' : 'Secret'}
          bind:value={secret}
        />
        <Button type="submit" variant="primary" disabled={busy || joined === 0}>Send secret</Button>
        <Button variant="ghost" onclick={useLine}>Type a normal line</Button>
      {:else}
        <label class="lr-visually-hidden" for="{uid}-line">Line for every terminal</label>
        <input
          id="{uid}-line"
          class="lr-input lr-input--mono"
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="A line for every terminal"
          bind:value={line}
        />
        <Button type="submit" variant="primary" disabled={busy || joined === 0}>Send line</Button>
        <Button variant="ghost" onclick={useSecret}>Send secret…</Button>
      {/if}
    </form>
    <p class="small muted">Lines are stored in the audit log with their first 1 KiB. Secrets are recorded by length only.</p>
  {/if}
  {#if error}
    <p class="small" role="alert">{error}</p>
  {:else if status}
    <p class="small" role="status">{status}</p>
  {/if}
</section>

{#if destructive !== null}
  <Dialog title="Send a destructive line to {joined + reached} terminal{joined + reached === 1 ? '' : 's'}?" onClose={() => (destructive = null)}>
    <p class="lr-dialog__body">This line matches a destructive pattern. The patterns are a guard, not a boundary.</p>
    <pre class="mono-small shown">{escapeControls(destructive)}</pre>
    <div class="lr-dialog__actions">
      <Button onclick={() => (destructive = null)}>Cancel</Button>
      <Button variant="danger" onclick={confirmDestructive}>Send to {joined + reached} terminal{joined + reached === 1 ? '' : 's'}</Button>
    </div>
  </Dialog>
{/if}

{#if liveWarning}
  <Dialog title="Turn on live mode?" onClose={() => (liveWarning = false)}>
    <p class="lr-dialog__body">
      Keystrokes, including passwords, go to every pane in the group as you type them. Only byte counts are audited.
      Live mode turns itself off after ten minutes without input.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (liveWarning = false)}>Cancel</Button>
      <Button
        variant="danger"
        onclick={() => {
          liveWarning = false;
          broadcast.setLive(true);
        }}>Turn on live mode</Button
      >
    </div>
  </Dialog>
{/if}

<style>
  .bar {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
    box-shadow: inset 3px 0 0 var(--broadcast);
  }

  .top,
  .send,
  .members li {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .top h2 {
    margin: 0;
  }

  .mode {
    padding: 0 var(--space-2);
    border: 1px solid var(--broadcast);
    border-radius: var(--radius-md);
    color: var(--broadcast);
  }

  .grow {
    flex: 1;
  }

  .members {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1) var(--space-4);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted,
  .note {
    color: var(--ink-200);
    margin: 0;
  }

  .send input {
    flex: 1;
    min-width: 12rem;
  }

  .drop {
    border: none;
    background: none;
    color: var(--accent-text);
    cursor: pointer;
    text-decoration: underline;
    padding: 0;
  }

  .drop:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .shown {
    margin: 0;
    padding: var(--space-2);
    background: var(--bg-200);
    color: var(--ink-100);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  p[role='alert'],
  p[role='status'] {
    margin: 0;
    color: var(--ink-100);
  }
</style>
