<!--
  Beside "Open directly" (0.19): copies the stored BMC login, for the card's
  own login page. The user name is what every member sees; the password takes
  the way of a reveal: an admin only, after a proof of who they are (T189), and
  audited. It goes from the answer to the clipboard and is never shown or kept.
  It is copied only for an address that Lumarack itself would send it to: its
  certificate is confirmed, and so is the address for this login (T211).
-->
<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { waitingAddresses } from '../credentials/addresses.svelte';
  import { listProfiles, revealSecret, type Confirm, type Proof } from '../credentials/api';
  import ConfirmIdentity, { type ProofError } from '../credentials/ConfirmIdentity.svelte';
  import { getTLSPin, type TLSPin, type Workspace } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    endpointId: string;
    visible?: boolean;
    /** Leaves the page for the sign-in provider. */
    go?: (url: string) => void;
  }
  let { workspace, hostId, hostName, endpointId, visible = true, go }: Props = $props();
  const api = getApi();

  /** The card and the login that goes to it, as last read. */
  let card = $state.raw<TLSPin | null>(null);
  let ask = $state<Confirm | null>(null);
  let proofError = $state<ProofError | null>(null);
  let busy = $state(false);
  let said = $state('');
  let error = $state('');
  /** Counts what makes an answer on its way stale: another host, a closed question, a hidden page. */
  let run = 0;
  let reads = 0;

  const where = (c: TLSPin) => (c.address.includes(':') ? `[${c.address}]:${c.port}` : `${c.address}:${c.port}`);
  const same = (a: TLSPin | null, b: TLSPin) => a?.bmcProfile?.id === b.bmcProfile?.id && !!a && where(a) === where(b);

  async function load() {
    const mine = ++reads;
    const res = await getTLSPin(api, workspace.id, hostId, endpointId);
    // Without an answer the page's own parts say why.
    if (mine === reads && res.ok) take(res.data);
  }

  /** Another login or address ends what was asked for the one before. */
  function take(c: TLSPin) {
    if (card && !same(card, c)) stop();
    card = c;
  }

  $effect(() => {
    void [workspace.id, hostId, endpointId];
    untrack(() => {
      stop();
      reads++;
      card = null;
    });
  });
  $effect(() => {
    void [workspace.id, hostId, endpointId];
    if (visible) untrack(() => void load());
    else untrack(stop);
  });

  function stop() {
    run++;
    ask = proofError = null;
    busy = false;
    said = error = '';
  }
  onDestroy(() => {
    run++;
    reads++;
  });

  async function put(text: string, done: string, otherwise: string) {
    const mine = run;
    try {
      await navigator.clipboard.writeText(text);
      if (mine === run) said = done;
    } catch {
      if (mine === run) error = `Copying failed. ${otherwise}`;
    }
  }

  const changed = 'The stored login or the address of this card has changed. Look at it and try again.';

  /** Reads the card again: what is shown may be older than the last change. */
  async function current(mine: number): Promise<TLSPin | null> {
    const res = await getTLSPin(api, workspace.id, hostId, endpointId);
    if (mine !== run) return null;
    if (res.ok && same(card, res.data)) return res.data;
    if (res.ok) take(res.data);
    else stop();
    error = res.ok ? changed : errorText(res);
    return null;
  }

  async function copyName() {
    if (busy) return;
    stop();
    const now = await current(run);
    const name = now?.bmcProfile?.username;
    if (name) await put(name, 'User name copied.', `The user name is ${name}.`);
  }

  async function copyPassword(proof: Proof = {}) {
    if (busy) return;
    const mine = ++run;
    busy = true;
    said = error = '';
    proofError = null;
    const refuse = (why: string) => {
      stop();
      error = why;
    };
    const now = await current(mine);
    const id = now?.bmcProfile?.id;
    if (!now || !id) return;
    if (now.state !== 'pinned') return refuse(`The certificate of ${where(now)} is not confirmed. An admin confirms it in the details of the host first.`);
    const [waiting, profiles] = await Promise.all([waitingAddresses(api, workspace.id, hostId), listProfiles(api, workspace.id)]);
    if (mine !== run) return;
    if (!waiting.ok) return refuse(errorText(waiting));
    if (!profiles.ok) return refuse(errorText(profiles));
    if (waiting.data.more || waiting.data.addresses.some((a) => a.endpointId === endpointId))
      return refuse(`Nobody has confirmed yet that the stored password may go to ${where(now)}. An admin confirms it in the details of the host first.`);
    if (profiles.data.find((p) => p.id === id)?.secretType !== 'password') return refuse('The stored BMC login is not a password.');
    const res = await revealSecret(api, workspace.id, id, proof);
    if (mine !== run) return;
    busy = false;
    if (res.ok) {
      ask = null;
      await put(res.data, 'Password copied, and written to the audit log. The clipboard is not cleared later.', 'Reveal the password in Credential profiles instead.');
    } else if (res.confirm) ask = res.confirm;
    else if (ask && res.code !== 'confirm_method') proofError = { message: errorText(res), code: res.code };
    else refuse(errorText(res));
  }
</script>

<svelte:window onfocus={() => visible && void load()} />

{#if card?.bmcProfile}
  {#if card.bmcProfile.username}
    <Button variant="ghost" aria-label="Copy the BMC user name of {hostName}" onclick={() => void copyName()}>Copy user name</Button>
  {/if}
  {#if workspace.role === 'admin'}
    <Button variant="ghost" aria-label="Copy the BMC password of {hostName}" disabled={busy} onclick={() => void copyPassword()}>Copy password</Button>
  {/if}
  {#if said}<span class="small muted" role="status">{said}</span>{/if}
  {#if error}<span class="lr-field__error" role="alert">{error}</span>{/if}
  {#if ask}
    <Dialog title="Copy the BMC password of {hostName}" onClose={stop} dirty={false}>
      <p class="lr-dialog__notice">
        The password is for {where(card)}. This is recorded in the audit log. The password goes to the clipboard, which is not cleared
        afterwards. One confirmation of who you are holds for 5 minutes in this session.
      </p>
      <ConfirmIdentity
        {ask}
        {busy}
        error={proofError}
        {go}
        action="Confirm and copy"
        comeBack="The page then comes back to Credential profiles, and Copy password works for 5 minutes."
        elsewhere="Copy it in this server's web app."
        onProof={(proof) => void copyPassword(proof)}
      />
      <div class="lr-dialog__actions"><Button onclick={stop}>Cancel</Button></div>
    </Dialog>
  {/if}
{/if}

<style>
  .muted {
    color: var(--ink-200);
  }
</style>
