<!--
  Edits a folder's settings or a host's overrides: each key is set here or
  inherited. Profile selects stay visible to non-admins, disabled with the
  reason (T45); their values are sent back unchanged. The server checks
  every value and still decides who may change a profile.
-->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { settingKeys, type OwnSettings, type ProfileName, type SettingKey, type Settings } from './api';
  import { adminKeys, bmcActionsHelp, bmcActionsReason, defaultFontSize, hostStatsHelp, maxFontSize, minFontSize, formOf, ownOf, profileKeys, profileReason, settingLabels, shellPromptHelp, sourceText, valueText, type Subject } from './detail';

  interface Props {
    title: string;
    subject: Subject;
    settings: Settings;
    isAdmin: boolean;
    /** Null while loading or after a failed load (profilesError says why). */
    profiles: ProfileName[] | null;
    profilesError: string;
    /** Hosts that can be a jump host: those the tree has loaded. */
    hosts: { id: string; name: string }[];
    hostName: (id: string) => string | undefined;
    busy: boolean;
    error: string;
    onSave: (own: OwnSettings) => void;
    onClose: () => void;
    /** Opens at the SSH keys, in view and focused. */
    atSsh?: boolean;
    /** Opens at the setting of BMC actions. */
    atActions?: boolean;
  }

  let { title, subject, settings, isAdmin, profiles, profilesError, hosts, hostName, busy, error, onSave, onClose, atSsh = false, atActions = false }: Props =
    $props();

  const uid = $props.id();
  const thing = $derived('host' in subject ? 'host' : 'folder');
  const fixed = $derived(isAdmin ? [] : adminKeys);
  let form = $state(untrack(() => formOf(settings.own, settingKeys)));
  let localError = $state('');

  const isFixed = (k: SettingKey) => fixed.includes(k);

  function profileOptions(k: SettingKey) {
    const kind = k === 'ssh_credential_profile' ? 'ssh' : 'bmc';
    const list = (profiles ?? []).filter((p) => p.kind === kind).map((p) => ({ id: p.id, name: p.name }));
    const cur = form[k].value;
    if (cur && !list.some((p) => p.id === cur)) {
      list.unshift({ id: cur, name: settings.resolved[k].value === cur ? (settings.resolved[k].name ?? 'Unknown profile') : 'Unknown profile' });
    }
    return list;
  }

  const jumpOptions = $derived.by(() => {
    const list = hosts.filter((h) => !('host' in subject) || h.id !== subject.host);
    const cur = form.jump_host.value;
    if (cur && !list.some((h) => h.id === cur)) list.unshift({ id: cur, name: hostName(cur) ?? `host ${cur}` });
    return list;
  });

  function inherited(k: SettingKey): string {
    const r = settings.resolved[k];
    const own = 'host' in subject ? r.source === 'host' : r.source === 'folder' && r.folderId === subject.folder;
    if (own) return `Set on this ${thing} now; clearing it inherits from the folders above.`;
    if (r.source === 'default') return `No folder above this ${thing} sets it.`;
    if (r.source === 'workspace') return `Inherited from the workspace settings: ${valueText(k, r, hostName)}.`;
    return `Inherited ${sourceText(r, subject).replace(/^From/, 'from')}: ${valueText(k, r, hostName)}.`;
  }

  const sshKeys: readonly SettingKey[] = ['ssh_credential_profile', 'jump_host', 'ssh_user', 'ssh_port'];
  let fields = $state<HTMLFormElement>();

  // Runs after the dialog's own focus on its first field.
  onMount(() => {
    if (!atSsh && !atActions) return;
    // A member who may not set the login starts at the next SSH key.
    const key = atActions ? 'bmc_actions' : sshKeys.find((k) => !isFixed(k))!;
    const set = fields?.querySelector<HTMLElement>(`[data-setting="${key}"] input`);
    set?.focus({ preventScroll: true });
    set?.closest('fieldset')?.scrollIntoView?.({ block: 'start' });
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const own = ownOf(form, settings.own, fixed);
    if (typeof own === 'string') {
      localError = own;
      return;
    }
    localError = '';
    onSave(own);
  }
</script>

<Dialog {title} {onClose}>
  <form bind:this={fields} class="lr-dialog__form" onsubmit={submit}>
    {#each settingKeys as k (k)}
      {@const id = `${uid}-${k}`}
      {@const helpId = `${uid}-${k}-help`}
      <fieldset class="lr-setting" data-setting={k}>
        <legend class="lr-field__label">{settingLabels[k]}</legend>
        <label class="lr-setting__toggle small">
          <input type="checkbox" bind:checked={form[k].set} disabled={isFixed(k)} aria-describedby={helpId} />
          Set on this {thing}
        </label>
        <label class="lr-visually-hidden" for={id}>{settingLabels[k]} value</label>
        {#if k === 'environment'}
          <select {id} class="lr-input" bind:value={form[k].value} disabled={!form[k].set} aria-describedby={helpId}>
            <option value="" disabled>Choose an environment</option>
            <option value="prod">prod</option>
            <option value="staging">staging</option>
            <option value="lab">lab</option>
          </select>
        {:else if profileKeys.includes(k)}
          <select
            {id}
            class="lr-input"
            bind:value={form[k].value}
            disabled={!form[k].set || isFixed(k)}
            aria-describedby={helpId}
          >
            <option value="" disabled>{profiles ? 'Choose a profile' : profilesError ? 'Profiles could not be read' : 'Loading profiles…'}</option>
            {#each profileOptions(k) as p (p.id)}
              <option value={p.id}>{p.name}</option>
            {/each}
          </select>
        {:else if k === 'host_stats' || k === 'shell_prompt' || k === 'bmc_actions'}
          <select {id} class="lr-input" bind:value={form[k].value} disabled={!form[k].set || isFixed(k)} aria-describedby={helpId}>
            <option value="" disabled>Choose on or off</option>
            <option value="true">On</option>
            <option value="false">Off</option>
          </select>
        {:else if k === 'jump_host'}
          <select {id} class="lr-input" bind:value={form[k].value} disabled={!form[k].set} aria-describedby={helpId}>
            <option value="" disabled>Choose a host</option>
            {#each jumpOptions as h (h.id)}
              <option value={h.id}>{h.name}</option>
            {/each}
          </select>
        {:else if k === 'default_tags'}
          <textarea
            {id}
            class="lr-input lr-input--mono"
            rows="3"
            bind:value={form[k].value}
            disabled={!form[k].set}
            aria-describedby={helpId}
          ></textarea>
        {:else}
          <input
            {id}
            class="lr-input lr-input--mono"
            inputmode={k === 'ssh_port' || k === 'terminal_font_size' ? 'numeric' : undefined}
            autocomplete="off"
            bind:value={form[k].value}
            disabled={!form[k].set}
            aria-describedby={helpId}
          />
        {/if}
        <p id={helpId} class="lr-field__help">
          {#if isFixed(k)}{k === 'bmc_actions' ? bmcActionsReason : profileReason}{:else}{inherited(k)}{/if}
          {#if k === 'default_tags'} One key:value tag per line.{/if}
          {#if k === 'jump_host'} Lists the hosts loaded in the tree.{/if}
          {#if k === 'host_stats'} {hostStatsHelp}{/if}
          {#if k === 'shell_prompt'} {shellPromptHelp}{/if}
          {#if k === 'bmc_actions'} {bmcActionsHelp}{/if}
          {#if k === 'terminal_font_size'} {minFontSize} to {maxFontSize}; terminals use {defaultFontSize} when nothing sets it.{/if}
        </p>
      </fieldset>
    {/each}
    {#if profilesError}<p class="lr-field__error">Credential profiles could not be read: {profilesError}</p>{/if}
    {#if localError || error}<p class="lr-field__error" role="alert">{localError || error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={busy}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Saving…' : 'Save settings'}</Button>
    </div>
  </form>
</Dialog>
