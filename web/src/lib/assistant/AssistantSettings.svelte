<!--
  The assistant's providers (R0.12, several since R0.16), for instance admins
  and the desktop's user. They hold for everyone on this server. An API key is
  write-only: it is never read back (T150).
-->
<script lang="ts">
  import { tick } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import {
    createProvider,
    defaultDailyLimit,
    getProviders,
    maxDailyLimit,
    maxNameLength,
    maxProviders,
    providerDefaults,
    providerNames,
    removeProvider,
    updateProvider,
    type Change,
    type Provider,
    type ProviderConfig,
  } from './api';

  const api = getApi();
  const uid = $props.id();

  let list = $state.raw<ProviderConfig[] | null>(null);
  let loadError = $state('');
  let listError = $state('');
  let said = $state('');
  let busy = $state(false);

  /** The provider in the form; null for a new one. */
  let stored = $state.raw<ProviderConfig | null>(null);
  let editing = $state(false);
  let removing = $state.raw<ProviderConfig | null>(null);
  let name = $state('');
  /** The name put there by the form, which a change of kind may replace. */
  let suggested = '';
  let enabled = $state(false);
  let provider = $state<Provider>('claude');
  let address = $state('');
  let model = $state('');
  let limit = $state(String(defaultDailyLimit));
  let key = $state('');
  let removeKey = $state(false);
  let error = $state('');
  let heading = $state<HTMLHeadingElement>();

  const shortNames: Record<Provider, string> = { claude: 'Claude', gemini: 'Gemini', openai: 'OpenAI-compatible', local: 'Local model' };

  /** A name from the kind that no other provider has. */
  function suggest(kind: Provider): string {
    const taken = new Set((list ?? []).map((p) => p.name.toLocaleLowerCase()));
    let out = shortNames[kind];
    for (let n = 2; taken.has(out.toLocaleLowerCase()); n++) out = `${shortNames[kind]} ${n}`;
    return out;
  }

  async function load() {
    loadError = '';
    const res = await getProviders(api);
    if (res.ok) list = res.data.providers;
    else loadError = errorText(res);
  }

  function edit(p: ProviderConfig | null) {
    stored = p;
    provider = p?.provider ?? 'claude';
    suggested = p ? '' : suggest(provider);
    name = p?.name ?? suggested;
    enabled = p?.enabled ?? false;
    address = p?.baseUrl ?? providerDefaults.claude.address;
    model = p?.model ?? providerDefaults.claude.model;
    limit = String(p?.dailyLimit ?? defaultDailyLimit);
    key = '';
    removeKey = false;
    error = said = listError = '';
    editing = true;
  }

  function pickProvider(next: Provider) {
    provider = next;
    const mine = stored?.provider === next ? stored : null;
    address = mine?.baseUrl ?? providerDefaults[next].address;
    model = mine?.model ?? providerDefaults[next].model;
    key = '';
    removeKey = false;
    if (!stored && name === suggested) name = suggested = suggest(next);
  }

  /** The server drops a key that would go somewhere it was not entered for. */
  const moved = $derived(!!stored?.hasKey && (provider !== stored.provider || address.trim().replace(/\/+$/, '') !== stored.baseUrl));
  const count = $derived(Number(limit));
  const limitProblem = $derived(
    Number.isInteger(count) && count >= 1 && count <= maxDailyLimit ? '' : `Give a whole number from 1 to ${maxDailyLimit}.`,
  );
  const nameProblem = $derived([...name.trim()].length > maxNameLength ? `A name has ${maxNameLength} characters at most.` : '');

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (busy || limitProblem || nameProblem || !name.trim()) return;
    busy = true;
    error = '';
    const change: Change = {
      name: name.trim(),
      enabled,
      default: stored?.default ?? false,
      provider,
      baseUrl: address.trim(),
      model: model.trim(),
      dailyLimit: count,
      apiKey: removeKey ? '' : key,
      removeKey,
    };
    const res = stored ? await updateProvider(api, stored.id, change) : await createProvider(api, change);
    if (!res.ok) {
      busy = false;
      error = errorText(res);
      return;
    }
    key = '';
    await load();
    busy = false;
    // Closed once the buttons are enabled again, so that focus returns to one.
    await tick();
    editing = false;
    said = `Saved ${res.data.name}.`;
  }

  async function makeDefault(p: ProviderConfig) {
    if (busy) return;
    busy = true;
    said = listError = '';
    const res = await updateProvider(api, p.id, {
      name: p.name,
      enabled: p.enabled,
      default: true,
      provider: p.provider,
      baseUrl: p.baseUrl,
      model: p.model,
      dailyLimit: p.dailyLimit,
      apiKey: '',
      removeKey: false,
    });
    await load();
    busy = false;
    if (res.ok) said = `${res.data.name} is the default now.`;
    else listError = errorText(res);
  }

  async function remove() {
    const p = removing;
    if (!p || busy) return;
    busy = true;
    said = listError = '';
    const res = await removeProvider(api, p.id);
    await load();
    busy = false;
    await tick();
    removing = null;
    if (res.ok) {
      said = p.default ? `Removed ${p.name}. No provider is the default now.` : `Removed ${p.name}.`;
      // Its buttons are gone.
      await tick();
      heading?.focus();
    } else listError = errorText(res);
  }

  void load();
</script>

<section id="assistant" aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="heading-2" tabindex="-1" bind:this={heading}>Assistant</h2>
  <div class="group">
    <p class="small">
      It proposes commands, macros and runbooks and explains selected text. Nothing is sent until a user asks and sees what will be sent. These
      AI providers hold for everyone on this server.
    </p>
    {#if !list}
      {#if loadError}
        <p class="lr-field__error" role="alert">{loadError}</p>
        <Button onclick={load}>Try again</Button>
      {:else}
        <p class="small" role="status">Loading…</p>
      {/if}
    {:else}
      {#if loadError}<p class="lr-field__error" role="alert">{loadError}</p>{/if}
      {#if list.length === 0}
        <p class="small">No provider is set up.</p>
      {:else}
        <ul aria-label="AI providers">
          {#each list as p (p.id)}
            <li>
              <div class="row">
                <span class="body name">{p.name}</span>
                {#if p.default}<span class="small tag">Default</span>{/if}
              </div>
              <p class="small muted">
                {providerNames[p.provider]}, <span class="mono-small">{p.model}</span>. {p.enabled ? 'On' : 'Off'}.
                {p.hasKey ? 'A key is stored.' : 'No key stored.'}
              </p>
              <div class="row">
                <Button aria-label="Edit {p.name}" disabled={busy} onclick={() => edit(p)}>Edit</Button>
                <Button aria-label="Remove {p.name}" disabled={busy} onclick={() => (removing = p)}>Remove</Button>
                {#if !p.default}
                  <Button aria-label="Make {p.name} the default" disabled={busy} onclick={() => makeDefault(p)}>Make default</Button>
                {/if}
              </div>
            </li>
          {/each}
        </ul>
        {#if !list.some((p) => p.default)}
          <p class="small muted">No provider is the default. With more than one turned on, users choose each time.</p>
        {/if}
      {/if}
      {#if listError}<p class="lr-field__error" role="alert">{listError}</p>{/if}
      <div><Button disabled={busy || list.length >= maxProviders} onclick={() => edit(null)}>Add provider</Button></div>
      {#if list.length >= maxProviders}<p class="small muted">There are {maxProviders} providers, the most there can be.</p>{/if}
      <p class="small" role="status">{said}</p>
    {/if}
  </div>
</section>

{#if editing}
  <Dialog title={stored ? `Edit ${stored.name}` : 'Add provider'} locked={busy} onClose={() => (editing = false)}>
    <form class="lr-dialog__form" onsubmit={save}>
      <Input label="Name" bind:value={name} autocomplete="off" error={nameProblem} required />
      <label class="check body" for="{uid}-on">
        <input id="{uid}-on" type="checkbox" bind:checked={enabled} />
        <span>Turn this provider on</span>
      </label>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-provider">Provider</label>
        <select
          id="{uid}-provider"
          class="lr-input"
          value={provider}
          aria-describedby={provider === 'claude' || provider === 'gemini' ? `${uid}-provider-help` : undefined}
          onchange={(e) => pickProvider(e.currentTarget.value as Provider)}
        >
          {#each Object.entries(providerNames) as [value, label] (value)}<option {value}>{label}</option>{/each}
        </select>
        {#if provider === 'claude'}
          <p id="{uid}-provider-help" class="lr-field__help">The model may require 30-day data retention to be turned on for the account.</p>
        {:else if provider === 'gemini'}
          <p id="{uid}-provider-help" class="lr-field__help">
            Create an API key in Google AI Studio and use the model name shown there. On Google's free tier, what you send may be used to improve
            its products.
          </p>
        {/if}
      </div>
      <Input label="Address" mono bind:value={address} readonly={provider === 'gemini'} maxlength={300} autocomplete="off" spellcheck={false} required />
      <Input label="Model" mono bind:value={model} maxlength={120} autocomplete="off" spellcheck={false} required />
      <Input label="Requests per day" type="number" bind:value={limit} min={1} max={maxDailyLimit} error={limitProblem} />
      <Input
        label="API key"
        type="password"
        bind:value={key}
        maxlength={4096}
        autocomplete="new-password"
        disabled={removeKey}
        help="{stored?.hasKey ? 'A key is stored. Leave this empty to keep it.' : 'The key is stored encrypted and never shown again.'} Changing the provider or address drops the stored key. A local model on another computer takes a key only over https."
      />
      {#if moved}
        <p class="lr-dialog__notice" role="status">Saving drops the stored key, because the provider or address changed. Enter the key again.</p>
      {/if}
      {#if stored?.hasKey}
        <label class="check body" for="{uid}-remove">
          <input id="{uid}-remove" type="checkbox" bind:checked={removeKey} />
          <span>Remove the stored key when saving</span>
        </label>
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button disabled={busy} onclick={() => (editing = false)}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !!limitProblem || !!nameProblem || !name.trim()}>
          {busy ? 'Saving…' : 'Save provider'}
        </Button>
      </div>
    </form>
  </Dialog>
{/if}

{#if removing}
  <Dialog title="Remove {removing.name}?" locked={busy} onClose={() => (removing = null)}>
    <p class="lr-dialog__body">
      {removing.name} and its stored key are deleted, and its running requests stop.
      {removing.default ? 'No other provider becomes the default by itself.' : ''}
    </p>
    <div class="lr-dialog__actions">
      <Button disabled={busy} onclick={() => (removing = null)}>Cancel</Button>
      <Button variant="danger" disabled={busy} onclick={remove}>Remove {removing.name}</Button>
    </div>
  </Dialog>
{/if}

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-width: 40rem;
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
    flex: none;
  }

  .group,
  li {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  li {
    gap: var(--space-2);
    padding-bottom: var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  h2,
  p {
    margin: 0;
  }

  .check,
  .row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .name {
    font-weight: 600;
    overflow-wrap: anywhere;
  }

  .tag {
    padding: 0 var(--space-2);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-sm);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
