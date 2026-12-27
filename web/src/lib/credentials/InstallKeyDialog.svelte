<!--
  Installs the public half of an SSH key credential on a host (R0.14): a
  preview of who gets it, the choice of the key, a confirmation on prod, and
  what the host answered. The host's login changes only when the key was
  accepted and the user asks for it. No private key reaches this page.
-->
<script lang="ts">
  import { tick, untrack } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Environment } from '../types';
  import { installKey, keyPlan, setHostLogin, type Endpoint, type KeyInstalled, type KeyPlan } from '../workspace/api';
  import { createProfile, listProfiles, type Profile } from './api';
  import { emptyDraft, profileText, type LoginDraft } from './login';
  import LoginFields from './LoginFields.svelte';

  interface Props {
    workspace: string;
    hostId: string;
    hostName: string;
    environment: Environment | null;
    /** The host's SSH endpoints; at least one. */
    endpoints: Endpoint[];
    /** The host now logs in with the key; the text says so. */
    onSwitched: (message: string) => void;
    /** The way to the host's SSH login, when the preview has none. */
    onLogin: (endpointId: string) => void;
    /** The way to the endpoint's host key. */
    onHostKey: (endpointId: string) => void;
    onClose: () => void;
  }

  let { workspace, hostId, hostName, environment, endpoints, onSwitched, onLogin, onHostKey, onClose }: Props = $props();

  type Step = 'preview' | 'key' | 'confirm' | 'installing' | 'result';

  const api = getApi();
  const uid = $props.id();

  let step = $state<Step>('preview');
  let endpointId = $state(untrack(() => endpoints[0].id));
  let plan = $state<KeyPlan | null>(null);
  let profiles = $state<Profile[]>([]);
  let failed = $state<ApiError | null>(null);
  let mode = $state<'stored' | 'new'>('new');
  let storedId = $state('');
  let name = $state('');
  let draft = $state<LoginDraft>({ ...emptyDraft(), secretType: 'private_key', source: 'generate' });
  let typed = $state('');
  /** A credential this dialog made: it stays when the installation fails. */
  let made = $state<Profile | null>(null);
  let problem = $state('');
  let done = $state<KeyInstalled | null>(null);
  let used = $state<Profile | null>(null);
  let busy = $state(false);
  let turn = 0;

  const prod = $derived(!!plan?.prod);
  const shown = $derived<Environment | null>(prod ? 'prod' : environment);
  const fitting = $derived(
    profiles.filter((p) => p.kind === 'ssh' && p.secretType === 'private_key' && (plan?.anyUser || p.username === plan?.username)),
  );
  // Exact and case-sensitive, as for power actions; an empty name never confirms.
  const confirmed = $derived(hostName !== '' && typed === hostName);
  const hostKeyError = $derived(!!failed?.code?.startsWith('host_key'));
  const loginError = $derived(failed?.code === 'no_credential');

  const at = (address: string, port: number) => (address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`);

  function freeName(base: string): string {
    const taken = new Set(profiles.map((p) => p.name.toLowerCase()));
    let out = base.slice(0, 128);
    for (let n = 2; taken.has(out.toLowerCase()); n++) out = `${base.slice(0, 124)} ${n}`;
    return out;
  }

  /**
   * What holds the focus while the preview is read. Without it the focus
   * would rest on the close button, and Enter would close the dialog.
   */
  let waiting = $state<HTMLParagraphElement>();
  let first = $state<HTMLFormElement>();
  $effect(() => {
    const p = waiting;
    // After the dialog has placed the focus itself; a chosen field keeps it.
    if (p) void tick().then(() => (!p.closest('[role="dialog"]')?.contains(document.activeElement) || document.activeElement?.closest('.lr-dialog__close')) && p.focus());
  });

  /** Reads the preview and the stored keys; it opens no connection to the host. */
  async function load() {
    const mine = ++turn;
    plan = null;
    failed = null;
    const [p, list] = await Promise.all([keyPlan(api, workspace, hostId, endpointId), listProfiles(api, workspace)]);
    if (mine !== turn) return;
    const held = !!waiting && document.activeElement === waiting;
    if (!p.ok) failed = p;
    else if (!list.ok) failed = list;
    else {
      profiles = list.data;
      plan = p.data;
    }
    if (!held) return;
    await tick();
    first?.querySelector<HTMLElement>('.lr-btn--primary')?.focus();
  }

  function choose() {
    if (!plan) return;
    problem = '';
    if (!fitting.some((p) => p.id === storedId)) storedId = fitting.length === 1 ? fitting[0].id : '';
    mode = fitting.length ? 'stored' : 'new';
    if (!name) name = freeName(`${plan.username} key on ${hostName}`);
    step = 'key';
  }

  /**
   * Enter counts on a button only, and not while it is held: the one that
   * opened this step must not install a key nobody has seen.
   */
  function keydown(event: KeyboardEvent) {
    if (event.key === 'Enter' && (event.repeat || !(event.target instanceof HTMLButtonElement))) event.preventDefault();
  }

  function next(event: SubmitEvent) {
    event.preventDefault();
    problem = '';
    if (mode === 'stored' && !fitting.some((p) => p.id === storedId)) problem = 'Choose a key credential.';
    else if (mode === 'new' && !name.trim()) problem = 'Enter a name for the new credential.';
    if (problem) return;
    typed = '';
    if (prod) step = 'confirm';
    else void install();
  }

  function confirm(event: SubmitEvent) {
    event.preventDefault();
    if (confirmed) void install();
  }

  async function install() {
    if (busy || !plan) return;
    const to = plan;
    busy = true;
    problem = '';
    failed = null;
    step = 'installing';
    let profile = mode === 'stored' ? fitting.find((p) => p.id === storedId) : undefined;
    if (!profile) {
      const res = await createProfile(api, workspace, {
        name: name.trim(),
        kind: 'ssh',
        secretType: 'private_key',
        username: to.username,
        generate: draft.generate,
      });
      if (!res.ok) {
        busy = false;
        problem = errorText(res);
        step = 'key';
        return;
      }
      profile = res.data;
      made = profile;
      profiles = [...profiles, profile];
      mode = 'stored';
      storedId = profile.id;
    }
    const res = await installKey(api, workspace, hostId, endpointId, {
      profileId: profile.id,
      username: to.username,
      ...(to.prod ? { confirm: 'prod' as const } : {}),
    });
    busy = false;
    if (res.ok) {
      used = profile;
      done = res.data;
      step = 'result';
      return;
    }
    problem = errorText(res);
    failed = res;
    // What the preview showed no longer holds: it is read again.
    if (res.code === 'prod_unconfirmed' || res.code === 'login_changed') {
      step = 'preview';
      void load();
    } else step = 'key';
  }

  async function switchLogin() {
    if (busy || !used || done?.test.result !== 'accepted') return;
    busy = true;
    problem = '';
    const res = await setHostLogin(api, workspace, hostId, { kind: 'ssh', profileId: used.id });
    busy = false;
    if (!res.ok) {
      problem = errorText(res);
      return;
    }
    onSwitched(`The SSH login of ${hostName} is now ${used.name}. The old login stays saved under Credential profiles.`);
  }

  function close() {
    if (!busy) onClose();
  }

  void load();
</script>

{#snippet kept()}
  {#if made && !done}
    <p class="lr-dialog__notice">
      The new credential <span class="lr-dialog__value">{made.name}</span> is kept under Credential profiles and is selected for the
      next try.
    </p>
  {/if}
{/snippet}

<Dialog title="Install SSH key on {hostName}" dirty={false} onClose={close}>
  <p class="small"><span class="lr-dialog__value">{hostName}</span> <EnvironmentTag environment={shown} /></p>

  {#if step === 'preview'}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form
      class="lr-dialog__form"
      bind:this={first}
      onkeydown={keydown}
      onsubmit={(e) => {
        e.preventDefault();
        choose();
      }}
    >
      {#if endpoints.length > 1}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-endpoint">SSH endpoint</label>
          <select
            id="{uid}-endpoint"
            class="lr-input lr-input--mono"
            bind:value={endpointId}
            onchange={() => {
              problem = '';
              void load();
            }}
          >
            {#each endpoints as e (e.id)}<option value={e.id}>{at(e.address, e.port)}</option>{/each}
          </select>
        </div>
      {/if}
      {#if problem}<p class="lr-field__error" role="alert">{problem}</p>{/if}
      {@render kept()}
      {#if plan}
        <p class="lr-dialog__body">
          The key goes to the user <span class="lr-dialog__value">{plan.username}</span> on
          <span class="lr-dialog__value">{plan.host}</span> at <span class="mono-small">{at(plan.address, plan.port)}</span
          >{plan.jumps ? `, through ${plan.jumps} jump ${plan.jumps === 1 ? 'host' : 'hosts'}` : ''}.
        </p>
        <p class="lr-dialog__body">
          Lumarack logs in with the saved login <span class="lr-dialog__value">{plan.profile.name}</span> and adds the key to
          <span class="mono-small">~/.ssh/authorized_keys</span> of exactly that user. Nothing else in the file changes.
        </p>
        <div class="lr-dialog__actions">
          <Button onclick={close}>Cancel</Button>
          <Button type="submit" variant="primary">Choose a key</Button>
        </div>
      {:else if failed}
        <p class="lr-field__error" role="alert">{errorText(failed)}</p>
        <div class="lr-dialog__actions">
          <Button onclick={close}>Close</Button>
          {#if loginError}
            <Button onclick={load}>Try again</Button>
            <Button variant="primary" onclick={() => onLogin(endpointId)}>Enter login</Button>
          {:else if hostKeyError}
            <Button onclick={load}>Try again</Button>
            <Button variant="primary" onclick={() => onHostKey(endpointId)}>Show host key</Button>
          {:else}
            <Button variant="primary" onclick={load}>Try again</Button>
          {/if}
        </div>
      {:else}
        <p class="lr-dialog__body" role="status" tabindex="-1" bind:this={waiting}>Reading what would be changed…</p>
      {/if}
    </form>
  {:else if step === 'key' && plan}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form class="lr-dialog__form" onsubmit={next} onkeydown={keydown} novalidate>
      <fieldset class="modes">
        <legend class="lr-field__label">Which key for the user {plan.username}?</legend>
        {#if fitting.length}
          <label class="lr-setting__toggle small">
            <input type="radio" name="{uid}-mode" value="stored" bind:group={mode} />
            Use a stored key
          </label>
        {/if}
        <label class="lr-setting__toggle small">
          <input type="radio" name="{uid}-mode" value="new" bind:group={mode} />
          Generate a new key
        </label>
      </fieldset>
      {#if !fitting.length}<p class="lr-field__help">No stored SSH key fits this user.</p>{/if}
      {#if mode === 'stored'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-stored">Stored key</label>
          <select id="{uid}-stored" class="lr-input" bind:value={storedId}>
            <option value="" disabled>Choose a key</option>
            {#each fitting as p (p.id)}<option value={p.id}>{profileText(p)}</option>{/each}
          </select>
        </div>
      {:else}
        <Input label="Credential name" required autocomplete="off" maxlength={128} bind:value={name} />
        <LoginFields {workspace} kind="ssh" bind:draft fixedUser={plan.username} keyOnly />
      {/if}
      {#if problem}<p class="lr-field__error" role="alert">{problem}</p>{/if}
      {@render kept()}
      <div class="lr-dialog__actions">
        {#if hostKeyError}<Button onclick={() => onHostKey(endpointId)}>Show host key</Button>{/if}
        {#if loginError}<Button onclick={() => onLogin(endpointId)}>Enter login</Button>{/if}
        <Button onclick={close}>Cancel</Button>
        <Button type="submit" variant="primary">{prod ? 'Continue' : 'Install key'}</Button>
      </div>
    </form>
  {:else if step === 'confirm' && plan}
    <form class="lr-dialog__form" onsubmit={confirm}>
      <p class="lr-dialog__body">
        This changes <span class="mono-small">~/.ssh/authorized_keys</span> of
        <span class="lr-dialog__value">{plan.username}</span> on a prod host.
      </p>
      <Input
        label="Type the host name to confirm"
        help="Type {hostName} exactly."
        mono
        autocomplete="off"
        spellcheck={false}
        bind:value={typed}
      />
      <div class="lr-dialog__actions">
        <Button onclick={() => (step = 'key')}>Back</Button>
        <Button type="submit" variant="danger" disabled={!confirmed}>Install key</Button>
      </div>
    </form>
  {:else if step === 'installing'}
    <p class="lr-dialog__body" role="status">Installing the key and trying it on a new connection. This can take a while…</p>
  {:else if step === 'result' && plan && done && used}
    <div class="lr-dialog__form">
      <p class="lr-dialog__body" role="status">
        {#if done.state === 'added'}
          The key was added for the user {plan.username}.
        {:else if done.state === 'present'}
          The key was already there for the user {plan.username}. Nothing was written.
        {:else}
          The key is already there for the user {plan.username}, with options such as from= or command=. Lumarack did not change
          it.
        {/if}
      </p>
      <p class="lr-dialog__body">Fingerprint <span class="mono-small value">{done.fingerprint}</span></p>
      <p class="lr-dialog__body" role="status">
        Test: <span class="lr-dialog__value">{done.test.result}</span>. {done.test.message}
      </p>
      {#if done.test.result !== 'accepted'}
        <p class="lr-dialog__notice">
          The host's login was not changed, so nobody is locked out. Check on the server that PubkeyAuthentication is on, that
          AuthorizedKeysFile includes .ssh/authorized_keys, and that others cannot write to the home directory.
        </p>
        <div class="lr-dialog__actions"><Button variant="primary" onclick={close}>Close</Button></div>
      {:else if used.id === plan.profile.id}
        <p class="lr-dialog__body">Lumarack already uses this key to log in to this host.</p>
        <div class="lr-dialog__actions"><Button variant="primary" onclick={close}>Close</Button></div>
      {:else}
        <p class="lr-dialog__body">
          You can use this key for this host from now on. The old login stays saved under Credential profiles and can be chosen
          again.
        </p>
        {#if problem}<p class="lr-field__error" role="alert">{problem}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={close} disabled={busy}>Keep the current login</Button>
          <Button variant="primary" onclick={switchLogin} disabled={busy}>Use this key for this host</Button>
        </div>
      {/if}
    </div>
  {/if}
</Dialog>

<style>
  .modes {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: none;
    min-width: 0;
  }
  .modes legend {
    padding: 0;
    margin-bottom: var(--space-2);
  }
  p {
    margin: 0;
  }
  .value {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }
</style>
