<!--
  The Macros panel (T9.5b): the workspace's shared macros and the user's
  own, a search, and an editor. Operators keep personal macros; only
  workspace admins write shared ones (the server decides every write).
  Names and bodies are shown as text with hidden characters escaped. A
  body that looks like it holds a password is warned about, not blocked:
  macros are not a secret store. Shortcuts are Ctrl+Alt and a letter or
  digit; a shortcut or pinned button never runs anything.
-->
<script lang="ts">
  import Pin from '@lucide/svelte/icons/pin';
  import PinOff from '@lucide/svelte/icons/pin-off';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { escapeControls } from '../runs/text';
  import {
    bodyProblem,
    isSnippet,
    linesOf,
    looksSecret,
    maxBodyBytes,
    maxLines,
    nameProblem,
    paramProblem,
    paramsFor,
    reservedShortcuts,
    shortcutProblem,
    type Macro,
    type Param,
    type Scope,
  } from './macro';
  import type { MacroStore } from './store.svelte';
  import { recordingNotes, type Recording } from './recorder.svelte';
  import { untrack } from 'svelte';

  interface Props {
    store: MacroStore;
    /** Operators and admins keep personal macros (connect). */
    canPersonal: boolean;
    /** Workspace admins write shared macros (manage_workspace). */
    canShared: boolean;
    onSend: (m: Macro) => void;
    onClose: () => void;
    /** A recording (R0.10) to review and save; the panel then opens in the editor. */
    recorded?: Recording | null;
    /** The recording was saved or set aside. */
    onRecordedDone?: () => void;
    /** A command from the assistant (R0.12) to review and save; the panel then opens in the editor. */
    prefill?: string;
  }

  let { store, canPersonal, canShared, onSend, onClose, recorded = null, onRecordedDone, prefill = '' }: Props = $props();

  const uid = $props.id();
  let query = $state('');
  let notice = $state('');
  /** The macro being deleted, waiting for the confirmation. */
  let deleting = $state<Macro | null>(null);

  interface Draft {
    macro: Macro | null;
    scope: Scope;
    name: string;
    body: string;
    params: Param[];
    /** Choices as typed, one per line, per parameter. */
    choices: Record<string, string>;
    shortcut: string;
  }
  let draft = $state<Draft | null>(null);
  /** The recording under review, while its draft is open. */
  let recording = $state.raw(untrack(() => recorded));
  /** The assistant's text, while its draft is open. */
  let assisted = $state(false);
  untrack(() => {
    if (prefill && !recorded) {
      assisted = true;
      draft = { macro: null, scope: 'personal', name: '', body: prefill, params: paramsFor(prefill, []), choices: {}, shortcut: '' };
    }
    if (!recorded) return;
    const body = recorded.lines.map((l) => l.text).join('\n');
    draft = { macro: null, scope: 'personal', name: '', body, params: paramsFor(body, []), choices: {}, shortcut: '' };
  });
  const toReview = $derived(recording?.lines.flatMap((l, i) => (l.review ? [{ n: i + 1, text: l.text }] : [])) ?? []);

  function leaveDraft() {
    draft = null;
    assisted = false;
    if (recording) {
      recording = null;
      onRecordedDone?.();
    }
  }
  let saving = $state(false);
  let saveError = $state('');

  const keys = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789']
    .map((k) => `Ctrl+Alt+${k}`)
    .filter((k) => !reservedShortcuts.includes(k));

  const q = $derived(query.trim().toLocaleLowerCase());
  const matches = (m: Macro) => !q || m.name.toLocaleLowerCase().includes(q) || m.body.toLocaleLowerCase().includes(q);
  const shared = $derived(store.macros.filter((m) => m.scope === 'shared' && matches(m)));
  const personal = $derived(store.macros.filter((m) => m.scope === 'personal' && matches(m)));

  const canEdit = (m: Macro) => (m.scope === 'shared' ? canShared : canPersonal);

  function startNew(scope: Scope) {
    saveError = '';
    draft = { macro: null, scope, name: '', body: '', params: [], choices: {}, shortcut: '' };
  }

  function startEdit(m: Macro) {
    saveError = '';
    draft = {
      macro: m,
      scope: m.scope,
      name: m.name,
      body: m.body,
      params: m.params.map((p) => ({ ...p, choices: [...p.choices] })),
      choices: Object.fromEntries(m.params.map((p) => [p.name, p.choices.join('\n')])),
      shortcut: store.shortcutOf(m),
    };
  }

  /** The draft's parameters follow its body: one per placeholder, in order. */
  $effect(() => {
    const d = draft;
    if (!d) return;
    const next = paramsFor(d.body, d.params);
    if (next.map((p) => p.name).join() !== d.params.map((p) => p.name).join()) d.params = next;
  });

  const draftParams = $derived(
    draft ? draft.params.map((p) => ({ ...p, choices: (draft!.choices[p.name] ?? '').split('\n').filter((c) => c !== '') })) : [],
  );
  const problems = $derived.by(() => {
    if (!draft) return { name: '', body: '', params: '', shortcut: '' };
    const taken = draft.shortcut ? store.shortcutTaken(draft.shortcut, draft.macro?.id ?? null) : undefined;
    return {
      name: draft.name === '' ? '' : nameProblem(draft.name),
      body: draft.body === '' ? '' : bodyProblem(draft.body),
      params: draftParams.map(paramProblem).find((p) => p !== '') ?? '',
      shortcut: shortcutProblem(draft.shortcut) || (taken ? `${draft.shortcut} already opens ${taken.name}.` : ''),
    };
  });
  const draftOk = $derived(
    !!draft && draft.name !== '' && draft.body !== '' && !problems.name && !problems.body && !problems.params && !problems.shortcut,
  );
  const secretWarning = $derived(!!draft && looksSecret(draft.body));
  /** A shared macro opened by a member who is no admin: only their own shortcut changes. */
  const editable = $derived(!draft?.macro || canEdit(draft.macro));
  const bodyBytes = $derived(draft ? new TextEncoder().encode(draft.body).length : 0);
  const bodyLines = $derived(draft ? linesOf(draft.body).length : 0);

  async function save(e: SubmitEvent) {
    e.preventDefault();
    const d = draft;
    if (!d || !draftOk || saving) return;
    saving = true;
    saveError = '';
    if (d.macro && !canEdit(d.macro)) {
      const message = await store.setSharedShortcut(d.macro, d.shortcut);
      saving = false;
      if (message) saveError = message;
      else {
        notice = `Saved your shortcut for ${d.name}.`;
        draft = null;
      }
      return;
    }
    const input = { name: d.name, body: d.body, params: draftParams, ...(d.scope === 'personal' ? { shortcut: d.shortcut } : {}) };
    const res = d.macro ? await store.update(d.macro, input) : await store.create(d.scope, input);
    let message = res.ok ? '' : res.message;
    if (res.ok && d.scope === 'shared' && d.shortcut !== store.shortcutOf(res.macro)) message = await store.setSharedShortcut(res.macro, d.shortcut);
    saving = false;
    if (message) {
      saveError = message;
      if (!res.ok && res.changed) draft = null;
      return;
    }
    notice = `Saved ${d.name}.`;
    leaveDraft();
  }

  async function togglePin(m: Macro) {
    notice = (await store.setPinned(m, !store.isPinned(m))) || (store.isPinned(m) ? `${m.name} is on the button bar.` : `${m.name} left the button bar.`);
  }

  async function confirmDelete() {
    const m = deleting;
    if (!m) return;
    deleting = null;
    notice = (await store.remove(m)) || `Deleted ${m.name}.`;
  }

  const firstLine = (m: Macro) => {
    const ls = linesOf(m.body);
    return escapeControls(ls[0]) + (ls.length > 1 ? ` … (${ls.length} lines)` : '');
  };
</script>

{#if deleting}
  {@const m = deleting}
  <Dialog title="Delete macro {m.name}?" onClose={() => (deleting = null)}>
    <p class="body">
      {m.scope === 'shared' ? 'Every member of the workspace loses this shared macro, with its kept revisions.' : 'Your macro is deleted.'}
      The audit log keeps its name and the SHA-256 of its text.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (deleting = null)}>Cancel</Button>
      <Button variant="danger" onclick={confirmDelete}>Delete</Button>
    </div>
  </Dialog>
{:else}
  <Dialog
    title={draft ? (draft.macro ? `Edit macro ${draft.macro.name}` : recording ? 'Save the recorded macro' : `New ${draft.scope} macro`) : 'Macros'}
    wide
    dirty={recording || assisted ? true : undefined}
    {onClose}
  >
    {#if draft}
      {@const d = draft}
      <form class="editor" onsubmit={save}>
        <p class="small">
          {d.scope === 'shared'
            ? 'A shared macro: every member of the workspace can send it, and each change is audited. Members see what changed before they send it again.'
            : 'A personal macro: only you see it.'}
        </p>
        {#if assisted}
          <p class="small strong">This command came from the assistant. Read it before you save it.</p>
          {#if canShared}
            <div class="lr-field">
              <label class="lr-field__label" for="{uid}-assisted-scope">Save as</label>
              <select id="{uid}-assisted-scope" class="lr-input" bind:value={d.scope}>
                <option value="personal">Personal: only you see it</option>
                <option value="shared">Shared: every member of the workspace</option>
              </select>
            </div>
          {/if}
        {/if}
        {#if recording}
          <div class="recorded" role="group" aria-label="Recording review">
            <p class="small">
              These are the lines the screen showed while you typed. Nothing is saved until you press Save.
              {#if recording.lines.length === 0}No line was recorded.{/if}
            </p>
            {#each recordingNotes(recording) as note (note)}
              <p class="small strong">{note}</p>
            {/each}
            {#if toReview.length > 0}
              <p class="small">Review these lines: history, completion or other keys changed them, or the screen differs from what was typed.</p>
              <ul class="small">
                {#each toReview as l (l.n)}
                  <li>Line {l.n}, review this line: <span class="mono-small">{escapeControls(l.text)}</span></li>
                {/each}
              </ul>
            {/if}
          </div>
          {#if canShared}
            <div class="lr-field">
              <label class="lr-field__label" for="{uid}-scope">Save as</label>
              <select id="{uid}-scope" class="lr-input" bind:value={d.scope}>
                <option value="personal">Personal: only you see it</option>
                <option value="shared">Shared: every member of the workspace</option>
              </select>
            </div>
          {/if}
        {/if}
        {#if !editable}
          <p class="small">Only workspace admins change a shared macro. You can choose your own shortcut for it.</p>
        {/if}
        <Input label="Name" bind:value={d.name} maxlength={64} error={problems.name} required disabled={!editable} />
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-body">Command</label>
          <textarea
            id="{uid}-body"
            class="lr-input lr-input--mono body-field"
            rows="6"
            spellcheck="false"
            autocomplete="off"
            autocapitalize="off"
            disabled={!editable}
            bind:value={d.body}
            aria-invalid={problems.body ? 'true' : undefined}
            aria-describedby="{uid}-body-help{problems.body ? ` ${uid}-body-error` : ''}{secretWarning ? ` ${uid}-secret` : ''}"
          ></textarea>
          <p id="{uid}-body-help" class="lr-field__help">
            {bodyLines} of {maxLines} lines, {bodyBytes.toLocaleString('en')} of {maxBodyBytes.toLocaleString('en')} bytes. Write a parameter as
            <span class="mono-small">{'{{name}}'}</span> (lower-case letters, digits and _). Each line runs as its own command.
          </p>
          {#if problems.body}<p id="{uid}-body-error" class="lr-field__error">{problems.body}</p>{/if}
          {#if secretWarning}
            <p id="{uid}-secret" class="lr-field__error" role="status">
              This looks like it holds a password or key. Macros are stored as plain text and are not for secrets; use a credential profile.
            </p>
          {/if}
        </div>
        {#if d.params.length > 0}
          <fieldset class="params">
            <legend class="label">Parameters</legend>
            {#each d.params as p (p.name)}
              <div class="param">
                <span class="mono-small strong">{p.name}</span>
                <Input label="Default" mono bind:value={p.default} maxlength={256} disabled={!editable} />
                <div class="lr-field">
                  <label class="lr-field__label" for="{uid}-choices-{p.name}">Choices, one per line (optional)</label>
                  <textarea id="{uid}-choices-{p.name}" class="lr-input lr-input--mono" rows="2" disabled={!editable} bind:value={d.choices[p.name]}></textarea>
                </div>
                <Input label="Description" bind:value={p.description} maxlength={128} disabled={!editable} />
              </div>
            {/each}
            {#if problems.params}<p class="lr-field__error" role="alert">{problems.params}</p>{/if}
          </fieldset>
        {/if}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-shortcut">Shortcut{d.scope === 'shared' ? ' (yours only)' : ''}</label>
          <select id="{uid}-shortcut" class="lr-input" bind:value={d.shortcut}>
            <option value="">None</option>
            {#each keys as k (k)}<option value={k}>{k}</option>{/each}
          </select>
          {#if problems.shortcut}
            <p class="lr-field__error">{problems.shortcut}</p>
          {:else}
            <p class="lr-field__help">A shortcut never runs a macro: it opens it, or types a one-line snippet without Enter.</p>
          {/if}
        </div>
        {#if saveError}<p class="lr-field__error" role="alert">{saveError}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={leaveDraft}>{recording ? 'Discard recording' : 'Back'}</Button>
          <Button type="submit" variant="primary" disabled={!draftOk || saving}>{saving ? 'Saving…' : 'Save'}</Button>
        </div>
      </form>
    {:else}
      <div class="lr-formrow">
        <Input label="Search macros" type="search" bind:value={query} maxlength={64} />
        {#if canPersonal}<Button onclick={() => startNew('personal')}>New personal macro</Button>{/if}
        {#if canShared}<Button onclick={() => startNew('shared')}>New shared macro</Button>{/if}
      </div>
      <p class="small muted">Macros are plain text, not for passwords or keys. Sending always shows the final text first.</p>
      {#if store.phase === 'loading'}
        <p class="small muted" role="status">Loading macros…</p>
      {:else if store.phase === 'failed'}
        <p class="lr-field__error" role="alert">{store.error}</p>
        <Button onclick={() => store.load()}>Try again</Button>
      {:else}
        {#each [['Shared in this workspace', shared], ['Yours', personal]] as [title, list] (title)}
          {@const items = list as Macro[]}
          <section aria-label={title as string}>
            <h3 class="label">{title}</h3>
            {#if items.length === 0}
              <p class="small muted">{q ? 'No match.' : 'None yet.'}</p>
            {:else}
              <ul class="list">
                {#each items as m (m.id)}
                  {@const key = store.shortcutOf(m)}
                  <li>
                    <div class="what">
                      <span class="body strong name">{m.name}</span>
                      <span class="small muted">
                        {isSnippet(m) ? 'Snippet' : `${m.params.length} parameter${m.params.length === 1 ? '' : 's'}`}{m.scope === 'shared'
                          ? `, revision ${m.revision}`
                          : ''}{key ? `, ${key}` : ''}{store.needsReview(m) && store.lastSent(m) !== null ? ', changed since you sent it' : ''}
                      </span>
                      <span class="mono-small preview">{firstLine(m)}</span>
                    </div>
                    <div class="actions">
                      <Button variant="primary" onclick={() => onSend(m)}>Send…</Button>
                      <Button
                        variant="ghost"
                        aria-label="{store.isPinned(m) ? 'Unpin' : 'Pin'} {m.name}"
                        title={store.isPinned(m) ? 'Remove from the button bar' : 'Pin to the button bar'}
                        onclick={() => togglePin(m)}
                      >
                        {#snippet icon()}{#if store.isPinned(m)}<PinOff />{:else}<Pin />{/if}{/snippet}
                      </Button>
                      {#if canEdit(m) || m.scope === 'shared'}
                        <Button variant="ghost" onclick={() => startEdit(m)}>{canEdit(m) ? 'Edit' : 'Shortcut'}</Button>
                      {/if}
                      {#if canEdit(m)}
                        <Button variant="ghost" onclick={() => (deleting = m)}>Delete</Button>
                      {/if}
                    </div>
                  </li>
                {/each}
              </ul>
            {/if}
          </section>
        {/each}
      {/if}
      {#if notice}<p class="small" role="status">{notice}</p>{/if}
    {/if}
  </Dialog>
{/if}

<style>
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0 0 var(--space-4);
    padding: 0;
    list-style: none;
    max-height: 24rem;
    overflow: auto;
  }

  .list li {
    display: flex;
    gap: var(--space-3);
    align-items: center;
    justify-content: space-between;
    padding: var(--space-2);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
  }

  .what {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .name,
  .preview {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .actions {
    display: flex;
    gap: var(--space-1);
    flex: none;
  }

  .editor,
  .params {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .params {
    margin: 0;
    padding: 0;
    border: none;
  }

  .param {
    display: grid;
    grid-template-columns: 8rem 1fr 1fr 1fr;
    gap: var(--space-2);
    align-items: start;
  }

  .body-field {
    width: 100%;
    resize: vertical;
  }

  .muted {
    color: var(--ink-200);
  }

  .recorded {
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    border-left: 4px solid var(--status-warn);
    overflow-wrap: anywhere;
  }

  .recorded p,
  .recorded ul {
    margin: 0;
  }
</style>
