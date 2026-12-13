<!--
  The rows a scan found (T5.3 item 17). Every device string is plain text,
  already cleaned and cut by the API module; nothing here is a link, a
  class or a style taken from a device. Rows already in the inventory, rows
  of an unknown type and rows without a suggested endpoint cannot be picked.
-->
<script lang="ts" module>
  import type { DeviceType, Row, Vendor } from './api';

  export const typeText: Record<DeviceType, string> = { bmc: 'BMC', https: 'HTTPS panel', ssh: 'SSH host', unknown: 'Unknown' };
  export const vendorText: Record<Vendor, string> = { dell: 'Dell', hpe: 'HPE', supermicro: 'Supermicro', redfish: 'Redfish' };

  /** Whether a row can be added as a host. */
  export const selectable = (r: Row) => !r.inInventory && r.type !== 'unknown' && r.suggest !== null;
</script>

<script lang="ts">
  import Badge from '../components/Badge.svelte';
  import { deviceTypes } from './api';

  interface Props {
    rows: Row[];
    /** Addresses picked for adding. */
    selected: string[];
  }

  let { rows, selected = $bindable() }: Props = $props();

  const uid = $props.id();
  type Key = 'address' | 'type' | 'vendor';
  let sortKey = $state<Key>('address');
  let ascending = $state(true);
  let filter = $state<DeviceType | ''>('');

  /** Sorts IPv4 addresses by number; IPv6 sorts after them, as text. */
  const addrKey = (a: string) => (a.includes(':') ? `1${a}` : `0${a.split('.').map((o) => o.padStart(3, '0')).join('.')}`);
  const keyOf = (r: Row, k: Key) =>
    k === 'address' ? addrKey(r.address) : k === 'type' ? typeText[r.type] : r.vendor ? vendorText[r.vendor] : '';

  const visible = $derived.by(() => {
    const list = filter ? rows.filter((r) => r.type === filter) : [...rows];
    list.sort((a, b) => {
      const c = keyOf(a, sortKey).localeCompare(keyOf(b, sortKey)) || addrKey(a.address).localeCompare(addrKey(b.address));
      return ascending ? c : -c;
    });
    return list;
  });

  const pickable = $derived(visible.filter(selectable).map((r) => r.address));
  const allPicked = $derived(pickable.length > 0 && pickable.every((a) => selected.includes(a)));

  function sortBy(k: Key) {
    if (sortKey === k) ascending = !ascending;
    else [sortKey, ascending] = [k, true];
  }

  function toggle(address: string, on: boolean) {
    selected = on ? [...selected, address] : selected.filter((a) => a !== address);
  }

  function toggleAll(on: boolean) {
    const rest = selected.filter((a) => !pickable.includes(a));
    selected = on ? [...rest, ...pickable] : rest;
  }

  // A picked row that stops being pickable (now in inventory) is dropped.
  $effect.pre(() => {
    const ok = new Set(rows.filter(selectable).map((r) => r.address));
    if (selected.some((a) => !ok.has(a))) selected = selected.filter((a) => ok.has(a));
  });

  const sortState = (k: Key) => (sortKey === k ? (ascending ? 'ascending' : 'descending') : 'none');
</script>

{#snippet head(k: Key, label: string)}
  <th scope="col" aria-sort={sortState(k)}>
    <button type="button" class="lr-btn lr-btn--ghost sort" onclick={() => sortBy(k)}>
      {label}<span class="lr-visually-hidden">, sort</span>
    </button>
  </th>
{/snippet}

{#snippet answer(label: string, h: { status: number; server: string; title: string })}
  <div><dt>{label}</dt><dd>HTTP {h.status}{#if h.server}, server {h.server}{/if}{#if h.title}, title {h.title}{/if}</dd></div>
{/snippet}

<div class="filters">
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-type">Show type</label>
    <select id="{uid}-type" class="lr-input" bind:value={filter}>
      <option value="">All types</option>
      {#each deviceTypes as t (t)}<option value={t}>{typeText[t]}</option>{/each}
    </select>
  </div>
  <p class="small muted" role="status">{visible.length} of {rows.length} shown, {selected.length} selected</p>
</div>

<table class="lr-hosttable results">
  <thead>
    <tr>
      <th scope="col">
        <input
          type="checkbox"
          aria-label="Select all shown rows that can be added"
          checked={allPicked}
          disabled={pickable.length === 0}
          onchange={(e) => toggleAll(e.currentTarget.checked)}
        />
      </th>
      {@render head('address', 'Address')}
      {@render head('type', 'Type')}
      {@render head('vendor', 'Vendor')}
      <th scope="col">Product</th>
      <th scope="col">Open ports</th>
      <th scope="col">Details</th>
    </tr>
  </thead>
  <tbody>
    {#each visible as r (r.address)}
      <tr>
        <td>
          <input
            type="checkbox"
            aria-label="Select {r.address}"
            checked={selected.includes(r.address)}
            disabled={!selectable(r)}
            onchange={(e) => toggle(r.address, e.currentTarget.checked)}
          />
        </td>
        <td class="mono-small">
          {r.address}
          {#if r.isNew}<Badge status="warn" label="New since last run" />{/if}
          {#if r.changed}<Badge status="unknown" label="Changed since last run" />{/if}
          {#if r.inInventory}<Badge status="unknown" label="In inventory" />{/if}
        </td>
        <td>{typeText[r.type]}</td>
        <td>{r.vendor ? vendorText[r.vendor] : ''}</td>
        <td class="text">{r.product}</td>
        <td class="mono-small">{r.ports.join(', ')}{#if r.ipmi}{r.ports.length ? ', ' : ''}623/udp{/if}</td>
        <td>
          <details>
            <summary>Details</summary>
            <dl class="small">
              {#if r.sshBanner}<div><dt>SSH banner</dt><dd class="text">{r.sshBanner}</dd></div>{/if}
              {#if r.https}{@render answer('HTTPS', r.https)}{/if}
              {#if r.http}{@render answer('HTTP', r.http)}{/if}
              {#if r.redfishVersion}<div><dt>Redfish</dt><dd>{r.redfishVersion}</dd></div>{/if}
              {#if r.ipmi}<div><dt>IPMI</dt><dd>{r.ipmi}</dd></div>{/if}
              {#if r.tls}
                <div>
                  <dt>Certificate seen by the scan (unverified: never use it to confirm a pin)</dt>
                  <dd class="mono-small">{r.tls.fingerprint}, {r.tls.keyType}, {r.tls.version}{r.tls.legacy ? ', legacy TLS' : ''}</dd>
                </div>
              {/if}
              <div>
                <dt>Adds</dt>
                <dd>
                  {#if r.suggest}{r.suggest.kind.toUpperCase()} endpoint on port {r.suggest.port}{#if r.suggest.kind === 'bmc'}, driver {r.suggest.driver || 'detected on connect'}{/if}
                  {:else}Nothing: no endpoint to suggest{/if}
                </dd>
              </div>
            </dl>
          </details>
        </td>
      </tr>
    {/each}
  </tbody>
</table>

<style>
  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-4);
  }

  .filters p,
  dl {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .text {
    overflow-wrap: anywhere;
  }

  .sort {
    justify-content: flex-start;
  }

  dt {
    color: var(--ink-200);
  }

  dd {
    margin: 0 0 var(--space-1);
    overflow-wrap: anywhere;
  }
</style>
