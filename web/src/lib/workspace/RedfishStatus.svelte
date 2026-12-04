<!--
  A BMC endpoint's Redfish status in the host detail panel (T5.2a): the
  collection state and what to do about it, the last poll, and per System
  and Chassis the power, health, alerts, temperatures and fans. It reads
  the server's cache every 30 s and when the window gets focus; it never
  makes a BMC poll happen. Every string from the BMC is shown as text only,
  after the client cleaned it again (T21).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import { getEndpointStatus, type Condition, type EndpointStatus, type Reading } from '../redfish/api';
  import { healthStatus, healthWords, powerStatus, powerWords, stateHelp } from '../redfish/summary';
  import { relativeTime } from '../time';
  import type { Health } from '../types';
  import type { Workspace } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    endpointId: string;
  }

  let { workspace, hostId, endpointId }: Props = $props();

  /** The cache changes in the background; read it again this often. */
  const REFRESH_MS = 30_000;
  /** Readings shown before "Show all". */
  const FOLD = 8;
  /** Messages longer than this are clamped to two lines until opened. */
  const LONG = 120;

  const api = getApi();
  const uid = $props.id();

  let status = $state<EndpointStatus | null>(null);
  /** The endpoint has no entry in the cache yet. */
  let missing = $state(false);
  let error = $state('');
  let now = $state(new Date());
  /** Opened reading lists and messages, by key. */
  let opened = $state<Record<string, boolean>>({});
  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    try {
      const res = await getEndpointStatus(api, workspace.id, hostId, endpointId);
      now = new Date();
      if (res.ok) {
        status = res.data;
        missing = false;
        error = '';
      } else if (res.status === 404) {
        status = null;
        missing = true;
        error = '';
      } else {
        // Keep what was shown; say it may be old.
        error = errorText(res);
      }
    } finally {
      inFlight = false;
    }
  }

  const worse = (a: Health, b: Health): Health => {
    const order: Health[] = ['unknown', 'ok', 'warning', 'critical'];
    return order.indexOf(b) > order.indexOf(a) ? b : a;
  };

  const polled = $derived(status?.collectedAt ? `Last poll ${relativeTime(status.collectedAt, now)}` : 'Not polled yet');
  const help = $derived(status ? stateHelp[status.state] : '');

  function shown(key: string, list: Reading[]): Reading[] {
    return opened[key] ? list : list.slice(0, FOLD);
  }

  function value(r: Reading): string {
    if (r.value === null) return 'No reading';
    const n = r.value.toLocaleString(undefined, { maximumFractionDigits: 1 });
    if (r.units === 'Cel') return `${n} °C`;
    if (r.units === 'RPM') return `${n} RPM`;
    if (r.units === 'Percent') return `${n} %`;
    return n;
  }

  function toggle(key: string) {
    opened = { ...opened, [key]: !opened[key] };
  }

  $effect(() => {
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, REFRESH_MS);
    const onFocus = () => void load();
    window.addEventListener('focus', onFocus);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  });
  void load();
</script>

{#snippet conditions(key: string, list: Condition[])}
  {#if list.length > 0}
    <ul class="alerts" aria-label="Alerts">
      {#each list as c, i (i)}
        {@const k = `${key}:msg:${i}`}
        <li class="alert">
          <Badge status={healthStatus[c.severity]} label={c.severity === 'unknown' ? 'Alert' : healthWords[c.severity]} />
          <span class="message" class:message--clamped={c.message.length > LONG && !opened[k]}>{c.message || c.messageId || 'No message'}</span>
          {#if c.messageId && c.message}<span class="mono-small muted">{c.messageId}</span>{/if}
          {#if c.timestamp}<span class="small muted">{c.timestamp}</span>{/if}
          {#if c.message.length > LONG}
            <button type="button" class="link small" aria-expanded={!!opened[k]} onclick={() => toggle(k)}>
              {opened[k] ? 'Show less' : 'Show full message'}
            </button>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
{/snippet}

{#snippet readings(key: string, label: string, list: Reading[])}
  {#if list.length > 0}
    <table class="readings">
      <caption class="label">{label}</caption>
      <tbody>
        {#each shown(key, list) as r, i (i)}
          <tr>
            <th scope="row" class="mono-small name" title={r.name}>{r.name || 'Unnamed'}</th>
            <td class="mono-small">{value(r)}</td>
            <td>{#if r.health !== 'unknown'}<Badge status={healthStatus[r.health]} label={healthWords[r.health]} />{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if list.length > FOLD}
      <button type="button" class="link small" aria-expanded={!!opened[key]} onclick={() => toggle(key)}>
        {opened[key] ? `Show fewer ${label.toLowerCase()}` : `Show all ${list.length} ${label.toLowerCase()}`}
      </button>
    {/if}
  {/if}
{/snippet}

<section class="redfish" aria-labelledby="{uid}-title">
  <h4 id="{uid}-title" class="label">Redfish status</h4>
  {#if missing}
    <p class="small muted">No Redfish status yet.</p>
  {:else if status}
    <p class="small muted">
      {polled}{#if status.stale}{' '}<Badge status="unknown" label="Stale" />{/if}
    </p>
    {#if help}<p class="small help">{help}</p>{/if}
    {#if status.snapshot}
      {@const snap = status.snapshot}
      {#each snap.systems as s, i (i)}
        <div class="part">
          <p class="part-head">
            <span class="label">System <span class="mono-small">{s.id}</span></span>
            <Badge status={powerStatus[s.power]} label="Power: {powerWords[s.power]}" />
            <Badge status={healthStatus[worse(s.health, s.healthRollup)]} label="Health: {healthWords[worse(s.health, s.healthRollup)]}" />
          </p>
          {@render conditions(`s${i}`, s.conditions)}
        </div>
      {/each}
      {#each snap.chassis as c, i (i)}
        <div class="part">
          <p class="part-head">
            <span class="label">Chassis <span class="mono-small">{c.id}</span></span>
            <Badge status={healthStatus[worse(c.health, c.healthRollup)]} label="Health: {healthWords[worse(c.health, c.healthRollup)]}" />
          </p>
          {@render conditions(`c${i}`, c.conditions)}
          {@render readings(`c${i}:temps`, 'Temperatures', c.temperatures)}
          {@render readings(`c${i}:fans`, 'Fans', c.fans)}
        </div>
      {/each}
      {#if snap.dropped > 0 || snap.skipped > 0}
        <p class="small muted">Some items were not shown (BMC answer over limits).</p>
      {/if}
    {/if}
  {:else if !error}
    <p class="small muted">Loading Redfish status…</p>
  {/if}
  {#if error}<p class="small lr-field__error">Could not refresh the Redfish status: {error}</p>{/if}
</section>

<style>
  .redfish {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    flex-basis: 100%;
  }

  .redfish p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  .help {
    color: var(--ink-100);
  }

  .part {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .part-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .alerts {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .alert {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: var(--space-1) var(--space-2);
  }

  .message {
    flex-basis: 100%;
    overflow-wrap: anywhere;
    color: var(--ink-100);
  }

  .message--clamped {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    overflow: hidden;
  }

  .readings {
    border-collapse: collapse;
    width: 100%;
  }

  .readings caption {
    text-align: left;
  }

  .readings th,
  .readings td {
    text-align: left;
    padding: 0 var(--space-2) 0 0;
    font-weight: normal;
  }

  .name {
    max-width: 0;
    width: 50%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .link {
    align-self: flex-start;
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent-text);
    cursor: pointer;
    text-decoration: underline;
  }

  .link:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
</style>
