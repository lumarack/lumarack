<!--
  Ask the assistant (R0.12). Always two steps: the preview shows exactly what
  would be sent and where, and only then can it be sent, with the preview's
  hash. Any change to the inputs, the provider among them, discards the
  preview. Another provider is never chosen for the user. Closing cancels. The
  answer is carried into an editor by the user, never run (T147, T149).
-->
<script lang="ts">
  import X from '@lucide/svelte/icons/x';
  import { onDestroy, tick, untrack } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { byteLength } from '../runs/text';
  import Answer from './Answer.svelte';
  import { parseAnswer, runbookDraft } from './answer';
  import {
    cancelRequest,
    getRequest,
    kindNames,
    maxHosts,
    maxQuestionBytes,
    maxTextBytes,
    offeredProviders,
    previewRequest,
    providerNames,
    startRequest,
    type Input,
    type Job,
    type Kind,
    type Offer,
    type Preview,
    type Provider,
  } from './api';
  import Untrusted from './Untrusted.svelte';

  interface Props {
    workspace: string;
    /** The hosts chosen when the panel opened; the user can remove them. */
    hosts: { id: string; name: string }[];
    /** Text the user selected, for Explain. Nothing else is ever filled in. */
    text?: string;
    /** What is wanted when the panel opens; without it, the text decides. */
    initialKind?: Kind;
    onClose: () => void;
    /** Each is absent where the user could not use that editor. */
    onRun?: (command: string, hostIds: string[]) => void;
    onMacro?: (body: string) => void;
    onRunbook?: (yaml: string) => void;
  }
  let { workspace, hosts, text = '', initialKind, onClose, onRun, onMacro, onRunbook }: Props = $props();

  const pollMs = 700;
  /** Failed reads in a row before the request is given up. */
  const maxFailures = 5;

  const api = getApi();
  const uid = $props.id();

  let kind = $state<Kind>(untrack(() => initialKind ?? (text ? 'explain' : 'command')));
  let question = $state('');
  let selected = $state(untrack(() => text));
  let chosen = $state.raw(untrack(() => hosts.slice(0, maxHosts)));
  const left = untrack(() => hosts.length - Math.min(hosts.length, maxHosts));

  let providers = $state.raw<Offer[] | null>(null);
  let providerId = $state('');
  let providersError = $state('');

  /** Preselects only the first time: after that the choice is the user's. */
  async function loadProviders() {
    providersError = '';
    const first = providers === null;
    const res = await offeredProviders(api, untrack(() => workspace));
    if (gone) return;
    if (!res.ok) {
      providersError = errorText(res);
      return;
    }
    providers = res.data.providers;
    if (first) providerId = (providers.find((p) => p.default) ?? (providers.length === 1 ? providers[0] : undefined))?.id ?? '';
    else if (!providers.some((p) => p.id === providerId)) providerId = '';
  }

  const input = $derived<Input>({ kind, question, hostIds: chosen.map((h) => h.id), text: selected, providerId });
  const inputKey = $derived(JSON.stringify(input));
  const problem = $derived(
    byteLength(question) > maxQuestionBytes
      ? `The question is longer than ${maxQuestionBytes} bytes. Shorten it.`
      : byteLength(selected) > maxTextBytes
        ? 'The selected text is longer than 32 KiB. Shorten it.'
        : '',
  );
  const complete = $derived(providerId !== '' && (kind === 'explain' ? selected.trim() !== '' : question.trim() !== ''));

  let preview = $state.raw<Preview | null>(null);
  let previewKey = '';
  let busy = $state(false);
  let error = $state('');
  let job = $state.raw<Job | null>(null);
  /** What the request on screen was sent with. */
  let asked = $state.raw<Input | null>(null);
  /** The name of the provider it went to. */
  let answering = $state('');
  let sending = $state(false);
  const running = $derived(job?.state === 'running');
  /**
   * The inputs hold still while a request runs. Each control is disabled by
   * itself: the dialog's focus handling does not see a disabled fieldset.
   */
  const locked = $derived(running || sending);
  let previewElement = $state<HTMLElement>();

  // A preview belongs to what it was made for.
  $effect(() => {
    if (preview && inputKey !== previewKey) preview = null;
  });

  let gone = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let failures = 0;

  async function show(e: SubmitEvent) {
    e.preventDefault();
    if (busy || running || !complete || problem) return;
    const key = inputKey;
    busy = true;
    error = '';
    preview = null;
    const res = await previewRequest(api, workspace, input);
    busy = false;
    if (gone || key !== inputKey) return;
    if (!res.ok) {
      failed(res);
      return;
    }
    previewKey = key;
    preview = res.data;
    await tick();
    previewElement?.scrollIntoView?.({ block: 'nearest' });
  }

  async function send() {
    if (!preview || busy || running || inputKey !== previewKey) return;
    const sent = input;
    const { hash, name } = preview;
    busy = sending = true;
    error = '';
    job = null;
    const res = await startRequest(api, workspace, sent, hash);
    busy = sending = false;
    // Sent once or refused: asking again takes another look.
    preview = null;
    if (gone) {
      if (res.ok) void cancelRequest(api, workspace, res.data.id);
      return;
    }
    if (!res.ok) {
      failed(res);
      return;
    }
    asked = sent;
    answering = name;
    job = res.data;
    failures = 0;
    schedule(res.data.id);
  }

  /** A 409 may mean the provider is off or gone: the list is read again, and the user chooses. */
  function failed(res: ApiError & { ok: false }) {
    error = errorText(res);
    if (res.status === 409) void loadProviders();
  }

  function schedule(id: string) {
    clearTimeout(timer);
    if (job?.state === 'running') timer = setTimeout(() => void poll(id), pollMs);
  }

  async function poll(id: string) {
    const res = await getRequest(api, workspace, id);
    // Cancelled, closed or replaced meanwhile.
    if (gone || job?.id !== id || job.state !== 'running') return;
    if (res.ok) {
      failures = 0;
      job = res.data;
    } else if (++failures >= maxFailures || res.status === 404 || res.kind === 'unauthorized') {
      void cancelRequest(api, workspace, id);
      job = { ...job, state: 'failed', error: errorText(res) };
    }
    schedule(id);
  }

  async function cancel() {
    const j = job;
    if (!j || j.state !== 'running') return;
    clearTimeout(timer);
    job = { ...j, state: 'cancelled' };
    const res = await cancelRequest(api, workspace, j.id);
    if (!gone && !res.ok && res.status !== 404) error = `The request may still be running: ${errorText(res)}`;
  }

  onDestroy(() => {
    gone = true;
    clearTimeout(timer);
    if (job?.state === 'running') void cancelRequest(api, workspace, job.id);
  });

  const status = $derived(
    !job
      ? ''
      : job.state === 'running'
        ? job.text
          ? `${answering} is answering…`
          : `Waiting for ${answering} to answer…`
        : job.state === 'done'
          ? job.truncated
            ? `The answer from ${answering} was cut short because it reached its size limit.`
            : `The answer from ${answering} is complete.`
          : job.state === 'cancelled'
            ? `Cancelled the request to ${answering}.`
            : `${answering}: ${job.error ?? 'The request failed.'}`,
  );

  const title = () => asked?.question.trim() || 'assistant-draft';

  void loadProviders();
</script>

<Dialog title="Assistant" wide dirty={question.trim() !== '' || job !== null} {onClose}>
  <form class="lr-dialog__form" onsubmit={show}>
    <p class="small muted">
      Nothing is sent until you have seen it and chosen Send. The assistant only writes text; it cannot reach your hosts.
    </p>
    <fieldset class="inputs">
      <legend class="lr-visually-hidden">What to ask</legend>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-provider">Provider</label>
        <select id="{uid}-provider" class="lr-input" disabled={locked || !providers?.length} bind:value={providerId}>
          {#if !providerId}<option value="">Choose a provider</option>{/if}
          {#each providers ?? [] as p (p.id)}<option value={p.id}>{p.name}{p.default ? ' (default)' : ''}</option>{/each}
        </select>
        {#if providersError}
          <p class="lr-field__error" role="alert">{providersError}</p>
          <div><Button onclick={loadProviders}>Read the providers again</Button></div>
        {:else if !providers}
          <p class="small muted" role="status">Loading providers…</p>
        {:else if providers.length === 0}
          <p class="small muted">No AI provider is turned on.</p>
        {/if}
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-kind">What is wanted</label>
        <select id="{uid}-kind" class="lr-input" disabled={locked} bind:value={kind}>
          {#each Object.entries(kindNames) as [value, label] (value)}<option {value}>{label}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-question">{kind === 'explain' ? 'Question (optional)' : 'Question'}</label>
        <textarea id="{uid}-question" class="lr-input" rows="3" maxlength={maxQuestionBytes} disabled={locked} bind:value={question}></textarea>
      </div>
      <div class="lr-field">
        <span class="lr-field__label" id="{uid}-hosts">Hosts whose name, environment and system are sent</span>
        {#if chosen.length === 0}
          <p class="small muted">No host.</p>
        {:else}
          <ul class="hosts" aria-labelledby="{uid}-hosts">
            {#each chosen as h (h.id)}
              <li>
                <span class="small">{h.name}</span>
                <Button variant="ghost" aria-label="Remove {h.name}" title="Remove {h.name}" disabled={locked} onclick={() => (chosen = chosen.filter((x) => x.id !== h.id))}>
                  {#snippet icon()}<X />{/snippet}
                </Button>
              </li>
            {/each}
          </ul>
        {/if}
        {#if left > 0}<p class="small muted">{left} more were chosen; a request names {maxHosts} hosts at most.</p>{/if}
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-text">Selected text{kind === 'explain' ? '' : ' (optional)'}</label>
        <textarea id="{uid}-text" class="lr-input lr-input--mono" rows="4" spellcheck="false" autocomplete="off" disabled={locked} bind:value={selected}></textarea>
        <p class="lr-field__help">Only the text in this field is sent with the question. Terminal output is never added by itself.</p>
      </div>
    </fieldset>
    {#if problem}<p class="lr-field__error" role="alert">{problem}</p>{/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button type="submit" variant={preview ? 'secondary' : 'primary'} disabled={locked || !complete || !!problem}>
        Show what will be sent
      </Button>
    </div>
  </form>

  {#if preview}
    <section class="preview" aria-labelledby="{uid}-preview" bind:this={previewElement}>
      <h3 id="{uid}-preview" class="body strong">What will be sent</h3>
      <dl class="small">
        <dt>Provider</dt>
        <dd>{preview.name} ({providerNames[preview.provider as Provider] ?? preview.provider})</dd>
        <dt>Address</dt>
        <dd class="mono-small">{preview.address}</dd>
        <dt>Model</dt>
        <dd class="mono-small">{preview.model}</dd>
      </dl>
      {#if preview.fallback}
        <p class="small">If this model declines, another model of the same provider may answer.</p>
      {/if}
      {#if preview.unencrypted}
        <p class="lr-dialog__notice">This goes over the network without encryption: others on the way can read it.</p>
      {/if}
      {#each [['Instructions', preview.system], ['Message', preview.message]] as [label, value] (label)}
        <p class="label">{label}</p>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex (it scrolls, so the keyboard must reach it) -->
        <pre class="mono-small sent" tabindex="0" aria-label={label}><Untrusted text={value} /></pre>
      {/each}
      <p class="small">
        {preview.redacted === 0 ? 'Nothing was' : preview.redacted === 1 ? '1 part was' : `${preview.redacted} parts were`} blanked out
        because it looked like a secret. This can miss some: read the message before you send it.
      </p>
      <div class="lr-dialog__actions">
        <Button variant="primary" disabled={busy} onclick={send}>Send to {preview.name}</Button>
      </div>
    </section>
  {/if}

  {#if job}
    <p class="small" role="status">{status}</p>
    {#if running}
      <div class="lr-dialog__actions"><Button onclick={cancel}>Cancel request</Button></div>
    {/if}
    {#if job.text}
      {@const current = job}
      {@const sent = asked}
      <Answer
        text={current.text}
        finished={current.state !== 'running'}
        onRun={onRun && ((command) => onRun(command, sent?.hostIds ?? []))}
        {onMacro}
        onRunbook={onRunbook && sent?.kind === 'runbook' && current.state === 'done' && !current.truncated
          ? () => onRunbook(runbookDraft(title(), parseAnswer(current.text)))
          : undefined}
      />
    {/if}
  {/if}
</Dialog>

<style>
  .inputs {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    min-width: 0;
    margin: 0;
    padding: 0;
    border: none;
  }

  textarea {
    width: 100%;
    box-sizing: border-box;
    resize: vertical;
  }

  p,
  h3,
  dl,
  dd {
    margin: 0;
  }

  .hosts {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .hosts li {
    display: flex;
    align-items: center;
    gap: var(--space-1);
    padding-left: var(--space-2);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
    overflow-wrap: anywhere;
  }

  .preview {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    min-width: 0;
  }

  dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-3);
    overflow-wrap: anywhere;
  }

  .sent {
    margin: 0;
    max-height: 16rem;
    overflow: auto;
    padding: var(--space-3);
    background: var(--bg-000);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }
</style>
