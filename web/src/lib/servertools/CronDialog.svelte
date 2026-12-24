<!--
  Adding or changing one cron job (R0.15): a simple form or the five fields,
  checked by the server while typing, then the old and new line side by side.
  Nothing is written before Save, and what was typed stays when the crontab
  changed on the host meanwhile.
-->
<script module lang="ts">
  export const checkAfterMs = 400;
</script>

<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { escapeControls } from '../runs/text';
  import { checkJob, editCrontab, failureText, type Confirm, type Crontab, type JobLine } from './api';
  import ConfirmStep from './ConfirmStep.svelte';
  import type { Outcome, ToolsContext } from './context';
  import { defaultForm, escapePercent, formOf, joinLine, specOf, splitLine, turnedOn, weekdays, type ScheduleForm } from './cron-form';
  import JobExplain from './JobExplain.svelte';

  interface Props {
    ctx: ToolsContext;
    tab: Crontab;
    /** The line being changed; null for a new job. */
    line: JobLine | null;
    prod: boolean;
    /** Reads the crontab again; null when that failed. */
    reload: () => Promise<Crontab | null>;
    onSaved: (tab: Crontab | null, message: string) => void;
    onClose: () => void;
  }

  let { ctx, tab, line, prod, reload, onSaved, onClose }: Props = $props();
  const uid = $props.id();

  const first = untrack(() => line);
  const start = first ? (first.kind === 'off' ? turnedOn(first.raw) : first.raw) : '';
  const parts = splitLine(start);
  const startForm = first ? formOf(parts.spec) : defaultForm();

  let current = $state.raw(untrack(() => tab));
  /** The line in the current crontab that Save replaces. */
  let target = $state.raw(first);
  let mode = $state<'simple' | 'expert'>(startForm ? 'simple' : 'expert');
  let form = $state<ScheduleForm>(startForm ?? defaultForm());
  let spec = $state(first ? parts.spec : specOf(defaultForm()));
  let command = $state(parts.command);
  const firstName = first?.name ?? '';
  let name = $state(firstName);
  /** The line as written by hand; null while it is made from the parts. */
  let whole = $state<string | null>(first ? start : null);
  let step = $state<'edit' | 'review'>('edit');
  let notice = $state('');
  let checked = $state.raw<{ line: string; job: JobLine | null; error: string } | null>(null);
  let result: Crontab | null = null;

  const text = $derived(whole ?? (spec && command.trim() ? joinLine(spec, command) : ''));
  const fields = $derived(spec.startsWith('@') ? ['', '', '', '', ''] : [...spec.split(/[ \t]+/), '', '', '', '', ''].slice(0, 5));
  const fits = $derived(!!formOf(spec));
  const live = $derived(checked && checked.line === text ? checked : null);
  const unchanged = $derived(!!target && target.kind !== 'off' && text === target.raw && name.trim() === (target.name ?? ''));
  const ready = $derived(!!live?.job && !live.job.problem && !unchanged);
  const dirty = $derived(name !== firstName || command !== parts.command || (line ? text !== start : spec !== specOf(defaultForm())));
  const percent = $derived(!!live?.job?.warnings.some((w) => w.code === 'percent'));

  let timer: ReturnType<typeof setTimeout> | undefined;
  let asked = 0;

  $effect(() => {
    const value = text;
    untrack(() => {
      clearTimeout(timer);
      const mine = ++asked;
      if (!value) return;
      timer = setTimeout(async () => {
        const res = await checkJob(ctx.api, ctx.target, value);
        // Only the answer to what stands there now counts.
        if (mine !== asked) return;
        checked = res.ok ? { line: value, job: res.data, error: '' } : { line: value, job: null, error: failureText(res) };
      }, checkAfterMs);
    });
  });

  onDestroy(() => {
    clearTimeout(timer);
    asked++;
  });

  function setForm(change: Partial<ScheduleForm>) {
    form = { ...form, ...change };
    spec = specOf(form);
    whole = null;
  }

  function setCommand(value: string) {
    command = value;
    whole = null;
  }

  function setField(i: number, value: string) {
    const next = [...fields];
    next[i] = value.replace(/\s/g, '');
    spec = next.map((f) => f || '*').join(' ');
    whole = null;
  }

  function setWhole(value: string) {
    whole = value;
    ({ spec, command } = splitLine(value));
  }

  function setMode(next: 'simple' | 'expert') {
    mode = next;
    const f = next === 'simple' ? formOf(spec) : null;
    if (f) form = f;
  }

  const toggleDay = (d: number) => setForm({ days: form.days.includes(d) ? form.days.filter((x) => x !== d) : [...form.days, d] });

  const clockValue = $derived(`${String(form.hour).padStart(2, '0')}:${String(form.minute).padStart(2, '0')}`);
  function setClock(value: string) {
    const [h, m] = value.split(':').map(Number);
    setForm({ hour: Number.isInteger(h) ? h : NaN, minute: Number.isInteger(m) ? m : NaN });
  }

  const explained = [
    ['Minute', '0 to 59', '*/15 is every 15 minutes'],
    ['Hour', '0 to 23', '8-17 is from 8 to 17'],
    ['Day of month', '1 to 31', '1,15 is the 1st and 15th'],
    ['Month', '1 to 12 or jan to dec', '*/3 is every third month'],
    ['Weekday', '0 to 7 or sun to sat (0 and 7 are Sunday)', 'mon-fri is Monday to Friday'],
  ];

  let pending = $state(false);

  async function save(confirm: Confirm) {
    const res = await editCrontab(
      ctx.api,
      ctx.target,
      { hash: current.hash, op: target ? 'replace' : 'add', index: target?.index ?? 0, old: target?.raw ?? '', new: text, name: name.trim() },
      confirm,
    );
    if (res.ok) result = res.data;
    return res;
  }

  async function done(outcome: Outcome) {
    if (outcome.kind !== 'changed') return onSaved(result, outcome.message);
    const fresh = await reload();
    step = 'edit';
    notice = `${outcome.message} What you typed is still here.`;
    if (!fresh) return;
    current = fresh;
    const old = target;
    if (!old) return;
    target = fresh.lines.find((l) => l.index === old.index && l.raw === old.raw) ?? fresh.lines.find((l) => l.raw === old.raw) ?? null;
    if (!target) notice += ' The line you were changing is gone: saving adds it as a new job.';
  }
</script>

<Dialog title={line ? 'Change cron job' : 'Add cron job'} {onClose} {dirty} locked={pending} wide>
  {#if step === 'edit'}
    <form
      class="lr-dialog__form"
      onsubmit={(e) => {
        e.preventDefault();
        if (ready) step = 'review';
      }}
    >
      {#if notice}<p class="lr-dialog__notice" role="alert">{notice}</p>{/if}
      {#if line?.kind === 'off'}<p class="small">This job is turned off. Saving turns it on.</p>{/if}
      <div class="st-bar" role="group" aria-label="How to write the schedule">
        <Button aria-pressed={mode === 'simple'} onclick={() => setMode('simple')}>Simple form</Button>
        <Button aria-pressed={mode === 'expert'} onclick={() => setMode('expert')}>Write it myself</Button>
      </div>
      {#if mode === 'simple'}
        <label class="lr-field" for="{uid}-every">
          <span class="lr-field__label">Run</span>
          <select id="{uid}-every" class="lr-input" value={form.every} onchange={(e) => setForm({ every: e.currentTarget.value as ScheduleForm['every'] })}>
            <option value="minutes">Every N minutes</option>
            <option value="hourly">Every hour, at a minute</option>
            <option value="daily">Every day, at a time</option>
            <option value="weekly">On weekdays, at a time</option>
            <option value="monthly">Every month, on a day at a time</option>
            <option value="reboot">When the server starts</option>
          </select>
        </label>
        {#if !fits}<p class="small st-muted">The form cannot say the schedule <span class="mono-small">{spec}</span>. Changing a value here replaces it.</p>{/if}
        {#if form.every === 'minutes'}
          <label class="lr-field"><span class="lr-field__label">Minutes between runs (1 to 59)</span>
            <input class="lr-input" type="number" min="1" max="59" value={form.step} oninput={(e) => setForm({ step: e.currentTarget.valueAsNumber })} />
          </label>
        {:else if form.every === 'hourly'}
          <label class="lr-field"><span class="lr-field__label">Minute of the hour (0 to 59)</span>
            <input class="lr-input" type="number" min="0" max="59" value={form.minute} oninput={(e) => setForm({ minute: e.currentTarget.valueAsNumber })} />
          </label>
        {:else if form.every !== 'reboot'}
          {#if form.every === 'weekly'}
            <fieldset class="st-days">
              <legend class="small">Weekdays</legend>
              {#each weekdays as name, d (d)}
                <label class="small"><input type="checkbox" checked={form.days.includes(d)} onchange={() => toggleDay(d)} /> {name}</label>
              {/each}
            </fieldset>
          {:else if form.every === 'monthly'}
            <label class="lr-field"><span class="lr-field__label">Day of the month (1 to 31)</span>
              <input class="lr-input" type="number" min="1" max="31" value={form.day} oninput={(e) => setForm({ day: e.currentTarget.valueAsNumber })} />
            </label>
          {/if}
          <label class="lr-field"><span class="lr-field__label">Time (server's clock)</span>
            <input class="lr-input" type="time" value={clockValue} oninput={(e) => setClock(e.currentTarget.value)} />
          </label>
        {/if}
      {:else}
        <p class="small st-muted">
          Five fields say when: * means every value, a comma lists values, a dash is a range and /N takes every Nth.
          {#if spec.startsWith('@')}The line uses the shortcut <span class="mono-small">{spec}</span> instead of the fields.{/if}
        </p>
        <div class="st-fields">
          {#each explained as [name, range, example], i (name)}
            <label class="lr-field">
              <span class="lr-field__label">{name}</span>
              <input class="lr-input lr-input--mono" autocomplete="off" spellcheck="false" value={fields[i]} oninput={(e) => setField(i, e.currentTarget.value)} />
              <span class="lr-field__help">{range}. {example}.</span>
            </label>
          {/each}
        </div>
      {/if}
      <Input
        label="Name (optional)"
        maxlength={80}
        autocomplete="off"
        help="Kept in the crontab as a comment above the job."
        bind:value={name}
      />
      <Input label="Command" mono autocomplete="off" spellcheck={false} bind:value={() => command, setCommand} />
      {#if mode === 'expert'}
        <Input label="Whole line" mono autocomplete="off" spellcheck={false} bind:value={() => whole ?? joinLine(spec, command), setWhole} />
      {/if}
      <div class="st-preview" aria-live="polite">
        {#if !text}
          <p class="small st-muted">{command.trim() ? 'Finish the schedule.' : 'Type the command.'}</p>
        {:else if !live}
          <p class="small st-muted">Checking…</p>
        {:else if live.job}
          <JobExplain job={{ ...live.job, spec: undefined, command: undefined }} />
          {#if percent}
            <Button onclick={() => setCommand(escapePercent(command))}>Escape %</Button>
          {/if}
        {:else}
          <p class="lr-field__error">{live.error}</p>
        {/if}
      </div>
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={!ready}>Review</Button>
      </div>
    </form>
  {:else}
    <ConfirmStep
      {ctx}
      object="crontab of {current.user}"
      command="The crontab is written with the crontab command as {current.user}, without sudo. The previous content is kept on the host as ~/.lumarack-crontab.previous."
      {prod}
      submit="Save"
      cancel="Back"
      run={save}
      onDone={(o) => void done(o)}
      bind:pending
      onCancel={() => (step = 'edit')}
    >
      <div class="st-compare">
        <div>
          <h3 class="label">Old line</h3>
          <p class="mono-small st-command">{#if target?.name}{`# Name: ${escapeControls(target.name)}\n`}{/if}{target ? escapeControls(target.raw) : 'None: a new line at the end.'}</p>
        </div>
        <div>
          <h3 class="label">New line</h3>
          <p class="mono-small st-command">{#if name.trim()}{`# Name: ${escapeControls(name.trim())}\n`}{/if}{escapeControls(text)}</p>
        </div>
      </div>
    </ConfirmStep>
  {/if}
</Dialog>
