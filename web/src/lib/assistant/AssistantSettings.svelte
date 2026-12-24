<!--
  The assistant's configuration (R0.12), for instance admins and the
  desktop's user. It holds for everyone on this server. The API key is
  write-only: it is never read back (T150).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import {
    defaultDailyLimit,
    getConfig,
    maxDailyLimit,
    providerDefaults,
    providerNames,
    saveConfig,
    type Config,
    type Provider,
  } from './api';

  const api = getApi();
  const uid = $props.id();

  let stored = $state.raw<Config | null>(null);
  let enabled = $state(false);
  let provider = $state<Provider>('claude');
  let address = $state('');
  let model = $state('');
  let limit = $state(String(defaultDailyLimit));
  let key = $state('');
  let removeKey = $state(false);
  let busy = $state(false);
  let error = $state('');
  let saved = $state('');

  function adopt(c: Config) {
    stored = c;
    enabled = c.enabled;
    provider = c.provider || 'claude';
    address = c.provider ? c.baseUrl : providerDefaults.claude.address;
    model = c.provider ? c.model : providerDefaults.claude.model;
    limit = String(c.dailyLimit);
    key = '';
    removeKey = false;
  }

  async function load() {
    error = '';
    const res = await getConfig(api);
    if (res.ok) adopt(res.data);
    else error = errorText(res);
  }

  function pickProvider(next: Provider) {
    provider = next;
    const mine = stored?.provider === next ? stored : null;
    address = mine?.baseUrl ?? providerDefaults[next].address;
    model = mine?.model ?? providerDefaults[next].model;
    key = '';
    removeKey = false;
  }

  /** The server drops a key that would go somewhere it was not entered for. */
  const moved = $derived(!!stored?.hasKey && (provider !== stored.provider || address.trim().replace(/\/+$/, '') !== stored.baseUrl));
  const count = $derived(Number(limit));
  const limitProblem = $derived(
    Number.isInteger(count) && count >= 1 && count <= maxDailyLimit ? '' : `Give a whole number from 1 to ${maxDailyLimit}.`,
  );

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!stored || busy || limitProblem) return;
    busy = true;
    error = saved = '';
    const res = await saveConfig(api, {
      enabled,
      provider,
      baseUrl: address.trim(),
      model: model.trim(),
      dailyLimit: count,
      apiKey: removeKey ? '' : key,
      removeKey,
    });
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    adopt(res.data);
    saved = 'Saved.';
  }

  void load();
</script>

<section id="assistant" aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="heading-2" tabindex="-1">Assistant</h2>
  <div class="group">
    <p class="small">
      It proposes commands, macros and runbooks and explains selected text. Nothing is sent until a user asks and sees what will be sent. This
      setting holds for everyone on this server.
    </p>
    {#if !stored}
      {#if error}
        <p class="lr-field__error" role="alert">{error}</p>
        <Button onclick={load}>Try again</Button>
      {:else}
        <p class="small" role="status">Loading…</p>
      {/if}
    {:else}
      <form class="lr-dialog__form" onsubmit={save}>
        <label class="check body" for="{uid}-on">
          <input id="{uid}-on" type="checkbox" bind:checked={enabled} />
          <span>Turn the assistant on</span>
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
        <Input
          label="Requests per day"
          type="number"
          bind:value={limit}
          min={1}
          max={maxDailyLimit}
          error={limitProblem}
        />
        <Input
          label="API key"
          type="password"
          bind:value={key}
          maxlength={4096}
          autocomplete="new-password"
          disabled={removeKey}
          help="{stored.hasKey ? 'A key is stored. Leave this empty to keep it.' : 'The key is stored encrypted and never shown again.'} Changing the provider or address drops the stored key. A local model on another computer takes a key only over https."
        />
        {#if moved}
          <p class="lr-dialog__notice" role="status">Saving drops the stored key, because the provider or address changed. Enter the key again.</p>
        {/if}
        {#if stored.hasKey}
          <label class="check body" for="{uid}-remove">
            <input id="{uid}-remove" type="checkbox" bind:checked={removeKey} />
            <span>Remove the stored key when saving</span>
          </label>
        {/if}
        {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
        <div class="row">
          <Button type="submit" variant="primary" disabled={busy || !!limitProblem}>{busy ? 'Saving…' : 'Save assistant'}</Button>
          <span class="small" role="status">{saved}</span>
        </div>
      </form>
    {/if}
  </div>
</section>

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

  .group {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .check,
  .row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
