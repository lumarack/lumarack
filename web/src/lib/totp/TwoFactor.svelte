<!--
  Two-factor login on the account page (T1.8b): status, setting it up with a
  QR code and the key as text, recovery codes shown once, new codes and
  turning it off. The key, codes and password live only in this component
  while they are needed; the server checks everything.
-->
<script lang="ts">
  import { tick } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { disableTotp, enrolTotp, newRecoveryCodes, type Enrolment, type TotpStatus } from './api';
  import LeaveGuard from './LeaveGuard.svelte';
  import QrCode from './QrCode.svelte';
  import RecoveryCodes from './RecoveryCodes.svelte';

  interface Props {
    /** Null until read. */
    status: TotpStatus | null;
    /** Why the status could not be read. */
    loadError: string;
    username: string;
    /** Reads the status again. */
    reload: () => Promise<void>;
  }

  let { status, loadError, username, reload }: Props = $props();

  const api = getApi();
  type Step = 'idle' | 'password' | 'scan' | 'codes' | 'disable' | 'regenerate';
  let step = $state<Step>('idle');
  let password = $state('');
  let code = $state('');
  let enrolment = $state<Enrolment | null>(null);
  let codes = $state<string[]>([]);
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);
  let section = $state<HTMLElement>();
  /** A request that answers with recovery codes is in flight. */
  let producing = $state(false);

  const passwordLabel = $derived(status?.directoryPassword ? 'Your directory password' : 'Your Lumarack password');

  /** The key in groups of four, as authenticator apps show it. */
  const grouped = $derived(enrolment?.secret.replace(/(.{4})(?=.)/g, '$1 ') ?? '');

  function go(next: Step) {
    step = next;
    password = code = '';
    error = notice = '';
    if (next !== 'scan') enrolment = null;
    if (next !== 'codes') codes = [];
    // The button that was pressed is gone: keyboard users go to the form's first field.
    void tick().then(() => section?.querySelector('input')?.focus());
  }

  /** Shows a refusal; a state that changed elsewhere is read again. */
  async function refused(res: ApiError) {
    const message = errorText(res);
    if (res.code === 'enrolment_expired') {
      go('password');
    } else if (res.code === 'already_enabled' || res.code === 'not_enabled' || res.code === 'no_password') {
      go('idle');
      await reload();
    }
    error = message;
  }

  async function start(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const secret = password;
    password = '';
    const res = await enrolTotp(api, secret);
    busy = false;
    if (!res.ok) return refused(res);
    go('scan');
    enrolment = res.data;
  }

  async function confirm(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = producing = true;
    error = '';
    const sent = code.trim();
    code = '';
    const res = await api.confirmTotp(sent);
    busy = false;
    if (!res.ok) {
      // The answer was lost: the server may have turned it on all the same.
      if (res.status === 0 || (res.status >= 200 && res.status < 300)) {
        // The leave guard stays while reading: a sign-out here is explained.
        await reload();
        producing = false;
        if (status?.enabled) {
          go('idle');
          error = 'Two-factor login is on, but the recovery codes did not arrive. Make new recovery codes now.';
          return;
        }
      }
      producing = false;
      return refused(res);
    }
    go('codes');
    codes = res.data.recoveryCodes;
    producing = false;
    await reload();
  }

  async function change(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const [secret, factor] = [password, code.trim()];
    password = code = '';
    if (step === 'disable') {
      const res = await disableTotp(api, secret, factor);
      busy = false;
      if (!res.ok) return refused(res);
      go('idle');
      notice = 'Two-factor login is off.';
    } else {
      producing = true;
      const res = await newRecoveryCodes(api, secret, factor);
      busy = producing = false;
      if (!res.ok) return refused(res);
      go('codes');
      codes = res.data.recoveryCodes;
    }
    await reload();
  }
</script>

<section class="totp" bind:this={section} aria-labelledby="totp-title">
  {#if producing || step === 'codes'}
    <LeaveGuard message="The recovery codes are shown only once. Leave without saving them?" />
  {/if}
  <h2 id="totp-title" class="heading-2">Two-factor login</h2>
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  {#if step === 'codes'}
    <RecoveryCodes {codes} {username} onDone={() => go('idle')} />
  {:else if status === null}
    {#if loadError}
      <p class="lr-field__error" role="alert">{loadError}</p>
      <div class="row"><Button onclick={reload}>Try again</Button></div>
    {:else}
      <p class="body" role="status">Loading…</p>
    {/if}
  {:else}
    {#if !status.enabled && status.requiredBy.length > 0}
      <p class="body" role="alert">
        {status.requiredBy.map((w) => w.name).join(', ')}
        {status.requiredBy.length === 1 ? 'requires' : 'require'} two-factor login. Set it up to work there.
      </p>
    {/if}

    {#if step === 'scan' && enrolment}
      <p class="body">Scan this code with your authenticator app, or type the key into it. Then enter the code the app shows.</p>
      <QrCode text={enrolment.uri} label="QR code for your authenticator app" />
      <p class="body">Key: <span class="mono-small key">{grouped}</span></p>
      <p class="small">Time based, SHA1, 6 digits, 30 seconds. Turning this on signs out your other sessions.</p>
      <form class="lr-formrow" onsubmit={confirm} aria-label="Confirm two-factor login">
        <Input label="Code from the app" name="one-time-code" autocomplete="one-time-code" inputmode="numeric" maxlength={6} required bind:value={code} />
        <Button type="submit" variant="primary" disabled={busy}>Turn on two-factor login</Button>
        <Button disabled={busy} onclick={() => go('idle')}>Cancel</Button>
      </form>
    {:else if step === 'password'}
      <form class="lr-formrow" onsubmit={start} aria-label="Set up two-factor login">
        <Input label={passwordLabel} name="password" type="password" autocomplete="current-password" required bind:value={password} />
        <Button type="submit" variant="primary" disabled={busy}>Continue</Button>
        <Button disabled={busy} onclick={() => go('idle')}>Cancel</Button>
      </form>
    {:else if step === 'disable' || step === 'regenerate'}
      <p class="body">
        {step === 'disable'
          ? 'Your account is then protected by the password alone, and workspaces that require two-factor login refuse it.'
          : 'The codes you have now stop working.'}
      </p>
      <form class="lr-formrow" onsubmit={change} aria-label={step === 'disable' ? 'Turn off two-factor login' : 'Make new recovery codes'}>
        <Input label={passwordLabel} name="password" type="password" autocomplete="current-password" required bind:value={password} />
        <Input label="Code or recovery code" name="one-time-code" autocomplete="one-time-code" spellcheck="false" autocapitalize="off" maxlength={32} required bind:value={code} />
        <Button type="submit" variant={step === 'disable' ? 'danger' : 'primary'} disabled={busy}>
          {step === 'disable' ? 'Turn off two-factor login' : 'Make new codes'}
        </Button>
        <Button disabled={busy} onclick={() => go('idle')}>Cancel</Button>
      </form>
    {:else if status.enabled}
      <p class="body">
        On. Signing in with your password also asks for a code from your authenticator app. Recovery codes left: {status.recoveryCodesLeft}.
      </p>
      <div class="row">
        <Button onclick={() => go('regenerate')}>New recovery codes</Button>
        <Button onclick={() => go('disable')}>Turn off…</Button>
      </div>
    {:else if status.available}
      <p class="body">Off. Protect your password login with a code from an authenticator app.</p>
      <div class="row"><Button variant="primary" onclick={() => go('password')}>Set up two-factor login</Button></div>
    {:else}
      <p class="body">
        Two-factor login cannot be set up for this account. An account without a password has its second factor at the sign-in provider.
      </p>
    {/if}
  {/if}

  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
</section>

<style>
  .totp {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
  }

  h2,
  p {
    margin: 0;
  }

  .key {
    overflow-wrap: anywhere;
    user-select: all;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
</style>
