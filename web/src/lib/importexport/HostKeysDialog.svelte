<!--
  Trust the SSH host keys that another program already trusts (R0.19, T223),
  for workspace admins: choose a file, see which hosts it has a key for, take
  some out, confirm. A key that differs from a confirmed one is only listed.
-->
<script lang="ts">
  import { SvelteSet } from 'svelte/reactivity';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { confirmHostKeys, planHostKeys, readKeyFile, type KnownHost, type KnownPlan, type KnownState } from './host-keys';

  interface Props {
    workspace: { id: string; name: string };
    onClose: () => void;
  }
  let { workspace, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  /** Rows drawn of the lists that only inform. */
  const shown = 300;
  /** Keys offered at once. Every one of them is drawn: none is confirmed that was not on the list. */
  const atOnce = 2000;

  let content = '';
  let plan = $state.raw<KnownPlan | null>(null);
  const left = new SvelteSet<string>();
  let busy = $state(false);
  let error = $state('');
  let done = $state<number | null>(null);
  let gen = 0;

  const of = (...states: KnownState[]) => plan?.hosts.filter((h) => states.includes(h.state)) ?? [];
  const allNew = $derived(of('new'));
  const fresh = $derived(allNew.slice(0, atOnce));
  const chosen = $derived(fresh.filter((h) => !left.has(h.endpointId)));
  const differs = $derived(of('differs'));
  const other = $derived(of('unclear', 'revoked'));
  const same = $derived(of('same').length);

  async function pick(event: Event) {
    const file = (event.currentTarget as HTMLInputElement).files?.[0];
    const at = ++gen;
    plan = null;
    left.clear();
    error = '';
    content = '';
    if (!file) return;
    busy = true;
    const read = await readKeyFile(file).catch(() => '');
    if (at !== gen) return;
    if (!read) {
      busy = false;
      error = read === null ? 'The file is too large: at most 2 MiB of host keys.' : 'The file is empty or could not be read.';
      return;
    }
    const res = await planHostKeys(api, workspace.id, read);
    if (at !== gen) return;
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    content = read;
    plan = res.data;
    // Behind a jump host the same address can be another machine than from here.
    for (const h of plan.hosts) if (h.via) left.add(h.endpointId);
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !chosen.length) return;
    busy = true;
    error = '';
    const res = await confirmHostKeys(api, workspace.id, content, chosen);
    busy = false;
    if (res.ok) done = res.data.confirmed;
    else error = errorText(res);
  }

  const hosts = (n: number) => `${n} ${n === 1 ? 'host' : 'hosts'}`;
  const where = (h: KnownHost) => `${h.address}:${h.port}${h.via ? `, through ${h.via}` : ''}`;
</script>

{#snippet more(list: KnownHost[])}
  {#if list.length > shown}<li>and {list.length - shown} more</li>{/if}
{/snippet}

<Dialog title="Import host keys into {workspace.name}" {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    {#if done !== null}
      <p class="lr-dialog__body" role="status">
        {hosts(done)} confirmed. Lumarack still compares the key at every connection: a host that shows another one gets no login.
      </p>
      <div class="lr-dialog__actions"><Button variant="primary" onclick={onClose}>Close</Button></div>
    {:else}
      <p class="lr-dialog__body">
        Takes over the SSH host keys that another program on your computer already trusts. Nothing is confirmed before you have seen
        the list.
      </p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-file">File</label>
        <input id="{uid}-file" class="lr-input" type="file" aria-describedby="{uid}-help" onchange={pick} disabled={busy} />
        <p id="{uid}-help" class="lr-field__help">
          OpenSSH: the file known_hosts in the folder .ssh. PuTTY: in the Registry Editor, export
          HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\SshHostKeys. MobaXterm: MobaXterm.ini; only its host keys are read and sent.
        </p>
      </div>
      {#if plan}
        <p class="small" role="status">
          {plan.keys} {plan.keys === 1 ? 'key' : 'keys'} read. {hosts(allNew.length)} can be confirmed, {same} already confirmed, {plan.unmatched} without
          a key in the file.{#if plan.skipped} {plan.skipped} {plan.skipped === 1 ? 'line was' : 'lines were'} not usable.{/if}
        </p>
        {#if fresh.length}
          <section aria-labelledby="{uid}-new">
            <h3 id="{uid}-new" class="label">To confirm</h3>
            <ul class="small">
              {#each fresh as h (h.endpointId)}
                <li>
                  <label>
                    <input
                      type="checkbox"
                      checked={!left.has(h.endpointId)}
                      disabled={busy}
                      onchange={(e) => (e.currentTarget.checked ? left.delete(h.endpointId) : left.add(h.endpointId))}
                    />
                    <span>{h.hostName} <span class="muted">{where(h)}</span><br /><span class="mono-small">{h.type} {h.fingerprint}</span></span>
                  </label>
                </li>
              {/each}
            </ul>
            {#if allNew.length > fresh.length}
              <p class="small">These are the first {fresh.length} of {allNew.length}. Confirm them, then choose the file again for the next ones.</p>
            {/if}
            {#if fresh.some((h) => h.via)}
              <p class="small">Hosts behind a jump host are not ticked: from there, the same address can be another machine.</p>
            {/if}
          </section>
        {/if}
        {#if differs.length}
          <section aria-labelledby="{uid}-differs">
            <h3 id="{uid}-differs" class="label">Another key is known: not changed</h3>
            <p class="small">Lumarack has confirmed or seen a different key for these hosts. Compare it on the host’s page.</p>
            <ul class="small">
              {#each differs.slice(0, shown) as h (h.endpointId)}
                <li>
                  {h.hostName} <span class="muted">{where(h)}</span><br />
                  <span class="mono-small">in the file {h.fingerprint}<br />in Lumarack {h.otherFingerprint}</span>
                </li>
              {/each}
              {@render more(differs)}
            </ul>
          </section>
        {/if}
        {#if other.length}
          <section aria-labelledby="{uid}-other">
            <h3 id="{uid}-other" class="label">Not usable</h3>
            <ul class="small">
              {#each other.slice(0, shown) as h (h.endpointId)}
                <li>
                  {h.hostName} <span class="muted">{where(h)}</span>:
                  {h.state === 'revoked' ? 'the file marks this key as revoked.' : 'the file has several keys of one type, or none that Lumarack accepts.'}
                </li>
              {/each}
              {@render more(other)}
            </ul>
          </section>
        {/if}
      {/if}
      {#if busy}<p class="small" role="status">{plan ? 'Confirming…' : 'Reading the file…'}</p>{/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !chosen.length} disabledReason={busy ? undefined : 'Nothing to confirm.'}>
          Confirm {hosts(chosen.length)}
        </Button>
      </div>
    {/if}
  </form>
</Dialog>

<style>
  p,
  h3 {
    margin: 0;
  }

  ul {
    margin: 0;
    padding: 0;
    list-style: none;
    max-height: 30vh;
    overflow: auto;
  }

  li {
    padding: var(--space-1) 0;
    overflow-wrap: anywhere;
  }

  label {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
