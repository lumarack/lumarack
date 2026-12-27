<!--
  The Lumarack prompt (R0.12): its style with a preview, and where it applies
  without a folder or host saying so. Kept on this device. The preview draws
  the server's prompt with the terminal's own colours; it runs nothing.
-->
<script lang="ts">
  import { loadPromptPrefs, promptStyleNames, promptStyles, savePromptPrefs, type PromptPrefs, type PromptStyle } from '../terminal/prompt';

  /** local: whether this window has local terminals. */
  let { local }: { local: boolean } = $props();

  const uid = $props.id();
  let prefs = $state(loadPromptPrefs());
  let saved = $state('');

  function save(patch: Partial<PromptPrefs>) {
    prefs = { ...prefs, ...patch };
    savePromptPrefs(prefs);
    saved = 'Saved on this device. It applies to terminals opened from now on.';
  }
</script>

<section aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="heading-2">Shell prompt</h2>
  <div class="group">
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-style">Prompt style</label>
      <select
        id="{uid}-style"
        class="lr-input"
        value={prefs.style}
        aria-describedby="{uid}-style-help"
        onchange={(e) => save({ style: e.currentTarget.value as PromptStyle })}
      >
        {#each promptStyles as s (s)}<option value={s}>{promptStyleNames[s]}</option>{/each}
      </select>
      <p id="{uid}-style-help" class="lr-field__help">
        It shows the user, host, directory, git branch and a failed command’s exit code. Off shows none, even where a folder or
        host turns it on.
      </p>
    </div>

    <div
      class="preview mono-small"
      role="img"
      aria-label={prefs.style === 'off' ? 'Preview: the shell’s own prompt' : `Preview of the ${promptStyleNames[prefs.style]} prompt`}
    >
      {#if prefs.style === 'off'}
        <span>ann@web-01:~/site$</span>
      {:else if prefs.style === 'plain'}
        <span><span class="who-text">ann@web-01</span>:<span class="dir-text">~/site</span> (main) $</span>
      {:else}
        <span class="seg who">ann@web-01</span>
        {#if prefs.style === 'powerline'}<span class="arrow who-dir"></span>{/if}
        <span class="seg dir">~/site</span>
        {#if prefs.style === 'powerline'}<span class="arrow dir-git"></span>{/if}
        <span class="seg git">main</span>
        {#if prefs.style === 'powerline'}<span class="arrow git-end"></span>{/if}
        <span class="sign">$</span>
      {/if}
    </div>
  </div>

  {#if local}
    <label class="check body" for="{uid}-local">
      <input
        id="{uid}-local"
        type="checkbox"
        checked={prefs.local}
        disabled={prefs.style === 'off'}
        onchange={(e) => save({ local: e.currentTarget.checked })}
      />
      <span>Use it in local terminals</span>
    </label>
  {/if}
  <div class="group">
    <label class="check body" for="{uid}-ssh">
      <input
        id="{uid}-ssh"
        type="checkbox"
        checked={prefs.ssh}
        disabled={prefs.style === 'off'}
        aria-describedby="{uid}-ssh-help"
        onchange={(e) => save({ ssh: e.currentTarget.checked })}
      />
      <span>Use it on SSH hosts that have no setting of their own</span>
    </label>
    <p id="{uid}-ssh-help" class="lr-field__help">
      Never on prod hosts. A folder’s or host’s “Shell prompt” setting wins. It works with bash and zsh; a host’s own prompt
      setup may replace it.
    </p>
  </div>
  <div class="group">
    <label class="check body" for="{uid}-root">
      <input
        id="{uid}-root"
        type="checkbox"
        checked={prefs.root}
        disabled={prefs.style === 'off'}
        aria-describedby="{uid}-root-help"
        onchange={(e) => save({ root: e.currentTarget.checked })}
      />
      <span>Keep it, in red, after <code>sudo -i</code>, <code>sudo -s</code> and <code>sudo su -</code></span>
    </label>
    <p id="{uid}-root-help" class="lr-field__help">
      On SSH hosts that show the prompt, where you and root use bash. This changes the command that sudo runs: sudo’s log then
      shows a long line with the prompt’s setup in it, and a check before it. Nothing is written on the host by Lumarack, and
      where sudo’s rules do not allow the longer command, exactly what you typed runs. Every other use of sudo stays as it is.
    </p>
  </div>
  <p class="small muted" role="status">{saved}</p>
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

  .muted {
    color: var(--ink-200);
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .preview {
    display: flex;
    flex-wrap: wrap;
    align-items: stretch;
    padding: var(--space-3);
    background: var(--terminal-bg);
    color: var(--terminal-fg);
    border-radius: var(--radius-md);
  }

  .seg {
    padding: 0 var(--space-2);
  }

  .who {
    background: var(--terminal-green);
    color: var(--terminal-bg);
  }

  .dir {
    background: var(--terminal-blue);
    color: var(--terminal-bg);
  }

  .git {
    background: var(--terminal-yellow);
    color: var(--terminal-bg);
  }

  .sign {
    padding-left: var(--space-2);
  }

  .who-text {
    color: var(--terminal-green);
    font-weight: 700;
  }

  .dir-text {
    color: var(--terminal-blue);
  }

  /* The separator glyph, drawn: the page's fonts need not hold it. */
  .arrow {
    width: var(--space-2);
    position: relative;
  }

  .arrow::before {
    content: '';
    position: absolute;
    inset: 0;
    clip-path: polygon(0 0, 100% 50%, 0 100%);
  }

  .who-dir {
    background: var(--terminal-blue);
  }

  .who-dir::before {
    background: var(--terminal-green);
  }

  .dir-git {
    background: var(--terminal-yellow);
  }

  .dir-git::before {
    background: var(--terminal-blue);
  }

  .git-end::before {
    background: var(--terminal-yellow);
  }
</style>
