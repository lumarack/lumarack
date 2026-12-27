<!--
  The top bar (the sections, the user's menu, and Log out or Lock) and the
  start routing: setup when required, login without a
  session, the password change when the session requires one (after a reset,
  T1.6) and nothing else until it succeeds, otherwise the workspace
  (children) with the sealed-vault banner.
  A 401 on any call that needs a session, or reaching the session's
  expiresAt, returns to login.
  In the desktop app (T8.D1, GET /api/desktop answers) there is no login:
  desktop setup replaces web setup, the desktop process adds the local
  user's session to every call, a 401 just starts over, and Lock (seal the
  vault) replaces Log out and the password change.
-->
<script lang="ts">
  import { goto } from '$app/navigation';
  import { grantPath, keepGrant, waitingGrant } from '../team/grant';
  import { teamId } from '../team/team';
  import { pages } from '../pages';
  import Highlighter from '@lucide/svelte/icons/highlighter';
  import Info from '@lucide/svelte/icons/info';
  import Moon from '@lucide/svelte/icons/moon';
  import Sun from '@lucide/svelte/icons/sun';
  import RectangleEllipsis from '@lucide/svelte/icons/rectangle-ellipsis';
  import LogOut from '@lucide/svelte/icons/log-out';
  import Lock from '@lucide/svelte/icons/lock';
  import { onDestroy, type Snippet } from 'svelte';
  import { Api, errorText, setApi, type DesktopStatus, type Session, type VaultState } from '../api';
  import lockupDark from '../../../../assets/logo/lumarack-lockup-dark.svg';
  import lockupLight from '../../../../assets/logo/lumarack-lockup-light.svg';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import type { MenuItem } from '../components/Menu.svelte';
  import MenuButton from '../components/MenuButton.svelte';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import CircleUser from '@lucide/svelte/icons/circle-user';
  import { unseenCount } from '../discovery/api';
  import { listServers } from '../team/api';
  import { setTeamName } from '../team/name.svelte';
  import { setChannelUser } from '../terminal/windows';
  import { sessionChannel } from './session-channel';
  import { applyStoredTheme, applyTerminalTheme, applyTheme, currentScheme, setShell, themeSwitchLabel, toggleTheme } from '../shell';
  import { canEdit, listWorkspaces } from '../workspace/api';
  import LoginForm from './LoginForm.svelte';
  import PasswordForm from './PasswordForm.svelte';
  import AboutDialog from './AboutDialog.svelte';
  import DesktopSetupForm from './DesktopSetupForm.svelte';
  import SetupForm from './SetupForm.svelte';
  import UpdateNotice from './UpdateNotice.svelte';
  import VaultBanner from './VaultBanner.svelte';
  import NewPassphraseOffer from './NewPassphraseOffer.svelte';
  import { page } from '$app/state';
  import { forgetHandoff } from '../macros/handoff';
  import { forgetJobs } from '../terminal/file-jobs.svelte';
  import HighlightDialog from '../terminal/HighlightDialog.svelte';
  import { HighlightRules, setHighlightRules } from '../terminal/highlight-rules.svelte';
  import { setUserSettings, UserSettings } from '../settings/store.svelte';

  let { children }: { children: Snippet } = $props();

  /**
   * A pop-out window (T9.2b) never navigates: following a link or opening
   * the password form would end its terminals. Log out stays.
   */
  const popout = typeof location !== 'undefined' && location.pathname === '/popout';

  /** Open terminal and files panes, shown in the top bar on other pages. */
  let openTerminals = $state(0);
  /** Changes on desktop Lock, so that the screens, and their terminals, are destroyed. */
  let epoch = $state(0);

  type View = 'loading' | 'failed' | 'setup' | 'desktop-setup' | 'login' | 'password' | 'workspace';

  let view = $state<View>('loading');
  const path = $derived(page.url?.pathname || '/');
  let session = $state<Session | null>(null);
  let vault = $state<VaultState | null>(null);
  /** The recovery key that just unsealed, until a new passphrase is set or declined (R0.15). */
  let recoveryKey = $state('');
  let error = $state('');
  /** Confirms a finished action, such as a password change. */
  let notice = $state('');
  let loggingOut = $state(false);
  /** Set in the desktop app only (T8.D1). */
  let desktop = $state<DesktopStatus | null>(null);
  /** Whether the user may run discovery in some workspace; viewers get no link (T5.3c). */
  let canDiscover = $state(false);
  /** New and changed devices in scheduled runs nobody opened yet, in the user's edit workspaces (T9.8b). */
  let unseen = $state(0);
  /** Whether the user is admin of some workspace: the Members link (T9.3c), not on desktop. */
  let canManageMembers = $state(false);
  /** Whether the user is in some workspace: there is then a report for them (R0.14). */
  let hasWorkspace = $state(false);
  let aboutOpen = $state(false);

  /** setTimeout's largest delay; a longer session is checked again then. */
  const maxTimerMs = 2 ** 31 - 1;
  /** Checked a little after expiresAt, so the server has ended the session. */
  const expiryGraceMs = 1000;
  let expiryTimer: ReturnType<typeof setTimeout> | undefined;
  /**
   * Changes on every sign-in and sign-out, so a reply that arrives after
   * either one (a slow session check or vault status) is dropped.
   */
  let generation = 0;
  /**
   * Changes only on sign-out, so a password change that finishes after a
   * sign-out (Log out, a 401) is not taken as a new sign-in.
   */
  let signOuts = 0;

  /** message, if any, is shown above the login form. */
  function signedOut(message = '') {
    highlightRules.forget();
    userSettings.forget();
    highlightOpen = false;
    aboutOpen = false;
    recoveryKey = '';
    forgetHandoff();
    forgetJobs();
    setChannelUser('');
    openTerminals = 0;
    if (desktop) {
      // No login on desktop: the next call gets a new local session.
      generation++;
      signOuts++;
      clearTimeout(expiryTimer);
      session = null;
      vault = null;
      void start();
      return;
    }
    generation++;
    signOuts++;
    clearTimeout(expiryTimer);
    session = null;
    vault = null;
    canDiscover = false;
    unseen = 0;
    badgeIds = [];
    clearInterval(badgeTimer);
    canManageMembers = false;
    hasWorkspace = false;
    notice = '';
    // A team window has no login of its own: the main window signs in.
    error = teamId ? message || 'You are signed out of this server. Sign in again from the main window.' : message;
    view = teamId ? 'failed' : 'login';
  }

  /** What a sign-out nobody here asked for has to say: codes shown once may be lost. */
  const lostCodes = () =>
    held === null ? '' : 'You were signed out before the recovery codes were saved. Sign in and make new ones on your account page.';

  const api = setApi(new Api((message) => signedOut(message ?? lostCodes())));
  /** The user's terminal highlighting rules (T9.6), read when a terminal or the dialog first needs them. */
  const highlightRules = setHighlightRules(new HighlightRules(api));
  let highlightOpen = $state(false);
  /** The user's own settings (R0.10), read once and shared by every screen. */
  const userSettings = setUserSettings(new UserSettings(api));
  /** The team server's name, shown for as long as the window lives. */
  let teamName = $state('');
  async function nameTeam() {
    const res = await listServers(api);
    const server = res.ok ? res.data.find((s) => s.id === teamId) : undefined;
    teamName = server?.name ?? '';
    setTeamName(teamName);
  }
  if (teamId) void nameTeam();
  setShell({
    holdLeave: (message) => {
      held = message;
      return () => (held = null);
    },
    logout: () => void (desktop ? lock() : logout()),
    instanceAdmin: () => session?.user.instanceAdmin ?? false,
    userId: () => session?.user.id ?? null,
    username: () => session?.user.username ?? null,
    membershipChanged: () => void refreshDiscover(),
    terminalsOpen: (n) => (openTerminals = n),
    desktop: () => desktop !== null,
    webview: () => desktop !== null || teamId !== '',
  });
  applyStoredTheme();
  keepGrant();
  /** The light or dark on screen now, for the theme button. */
  let scheme = $state(currentScheme());
  // The user's own choice wins over what this device last showed.
  $effect(() => {
    const { theme, terminalTheme } = userSettings.values;
    if (theme) applyTheme(theme);
    if (terminalTheme) applyTerminalTheme(terminalTheme);
    scheme = currentScheme();
  });

  const toScheme = $derived(scheme === 'dark' ? 'light' : 'dark');
  function switchTheme() {
    const theme = toggleTheme();
    scheme = currentScheme();
    // Before the sign-in the choice is this device's only.
    if (session && !session.passwordChangeRequired) void userSettings.update({ theme });
  }
  // The system may change its theme, and Settings the page's.
  const systemDark = window.matchMedia?.('(prefers-color-scheme: dark)');
  const onScheme = () => (scheme = currentScheme());
  systemDark?.addEventListener?.('change', onScheme);
  const themeWatch = new MutationObserver(onScheme);
  themeWatch.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  /**
   * A session that must change its password gets only the password form:
   * the server refuses everything else for it, so not even the vault status
   * is asked.
   */
  function signedIn(s: Session, recoveryCodesLeft?: number) {
    // Another user's session: nothing of the one before stays.
    if (session && session.user.id !== s.user.id) {
      highlightRules.forget();
      userSettings.forget();
      highlightOpen = false;
      aboutOpen = false;
      recoveryKey = '';
      forgetHandoff();
      forgetJobs();
      openTerminals = 0;
    }
    generation++;
    session = s;
    setChannelUser(s.user.id);
    error = '';
    notice = '';
    vault = null;
    scheduleExpiry(s.expiresAt);
    if (s.passwordChangeRequired) {
      recoveryKey = '';
      view = 'password';
      return;
    }
    view = 'workspace';
    // Back from signing in, single sign-on included, to the app's approval.
    if (location.pathname === '/' && waitingGrant()) void goto(grantPath);
    if (recoveryCodesLeft !== undefined) {
      notice = `You signed in with a recovery code. ${recoveryCodesLeft} left; make new ones on your account page.`;
    }
    void refreshVault();
    void refreshDiscover();
    void userSettings.load();
  }

  /** Why leaving would lose something shown once, or null. */
  let held: string | null = null;
  const mayLeave = () => held === null || window.confirm(held);

  async function refreshDiscover() {
    const gen = generation;
    const res = await listWorkspaces(api);
    if (gen !== generation || !session) return;
    canDiscover = res.ok && res.data.some((w) => canEdit(w.role));
    canManageMembers = res.ok && res.data.some((w) => w.role === 'admin');
    hasWorkspace = res.ok && res.data.length > 0;
    if (res.ok) void refreshUnseen(res.data.filter((w) => canEdit(w.role)).map((w) => w.id));
  }

  /** Workspaces whose badge counts are read, at most. */
  const maxBadgeWorkspaces = 16;
  /** How often the badge is read again. */
  const badgeMs = 5 * 60_000;
  let badgeIds: string[] = [];
  let badgeTimer: ReturnType<typeof setInterval> | undefined;

  async function refreshUnseen(ids: string[] = badgeIds) {
    const gen = generation;
    badgeIds = ids.slice(0, maxBadgeWorkspaces);
    clearInterval(badgeTimer);
    if (badgeIds.length === 0) {
      unseen = 0;
      return;
    }
    badgeTimer = setInterval(() => {
      if (!document.hidden) void refreshUnseen();
    }, badgeMs);
    const counts = await Promise.all(badgeIds.map((id) => unseenCount(api, id)));
    if (gen !== generation || !session) return;
    unseen = counts.reduce((n, r) => n + (r.ok ? r.data : 0), 0);
  }

  const onSeen = () => void refreshUnseen();
  window.addEventListener('lumarack:discovery-seen', onSeen);

  /**
   * Called as a change request starts. A success after a sign-out meanwhile
   * ends the new session again (the server already set its cookie) instead
   * of signing in; a 409 after one changes nothing.
   */
  function beginPasswordChange() {
    const at = signOuts;
    return {
      changed(s: Session) {
        if (at !== signOuts) {
          void api.logout();
          return;
        }
        signedIn(s);
        notice = 'Your password was changed. Your other sessions were signed out.';
      },
      ended(message: string) {
        if (at === signOuts) signedOut(message);
      },
    };
  }

  function openPasswordForm() {
    if (!mayLeave()) return;
    error = '';
    notice = '';
    view = 'password';
  }

  function closePasswordForm() {
    view = 'workspace';
  }

  /**
   * At expiresAt, asks the server again; anything but a session signs out.
   * An expiresAt that is not in the future (a client clock ahead of the
   * server's) sets no timer, so the check can never repeat in a loop or keep
   * an idle session alive; the next 401 still returns to login.
   */
  function scheduleExpiry(expiresAt: string) {
    clearTimeout(expiryTimer);
    const left = Date.parse(expiresAt) - Date.now();
    if (!(left > 0)) return;
    const delay = Math.min(left + expiryGraceMs, maxTimerMs);
    expiryTimer = setTimeout(async () => {
      const gen = generation;
      const res = await api.session();
      if (gen !== generation) return;
      if (!res.ok) signedOut();
      else if (view === 'password' && !res.data.passwordChangeRequired && res.data.user.id === session?.user.id) {
        // Keep an open password form (and what was typed) as it is.
        session = res.data;
        scheduleExpiry(res.data.expiresAt);
      } else signedIn(res.data);
    }, delay);
  }

  async function refreshVault() {
    const gen = generation;
    const res = await api.vaultStatus();
    if (gen !== generation || !session) return;
    if (res.ok) {
      vault = res.data.state;
      // Sealed again: the offer to set a new passphrase is over.
      if (vault === 'sealed') recoveryKey = '';
    } else if (res.kind !== 'unauthorized') error = `The vault status could not be read. ${errorText(res)}`;
  }

  async function start() {
    view = 'loading';
    error = '';
    const d = await api.desktopStatus();
    if (d.ok) {
      desktop = d.data;
      if (d.data.setupRequired) {
        view = 'desktop-setup';
        return;
      }
      const res = await api.session();
      if (res.ok) signedIn(res.data);
      else {
        error = errorText(res);
        view = 'failed';
      }
      return;
    }
    // The server answers 404: this is the web app.
    if (d.status !== 404) {
      error = errorText(d);
      view = 'failed';
      return;
    }
    desktop = null;
    const setup = await api.setupStatus();
    if (!setup.ok) {
      error = errorText(setup);
      view = 'failed';
      return;
    }
    if (setup.data.setupRequired) {
      view = 'setup';
      return;
    }
    const res = await api.session();
    // Back from the provider in link mode: the confirmation lives on /account.
    if (res.ok && location.pathname === '/' && new URL(location.href).searchParams.get('oidc') === 'link') {
      location.replace('/account?oidc=link');
      return;
    }
    if (res.ok) signedIn(res.data);
    else if (res.kind === 'unauthorized') signedOut();
    else {
      error = errorText(res);
      view = 'failed';
    }
  }

  /** Desktop: seals the vault; the banner then asks for the passphrase. */
  async function lock() {
    if (loggingOut) return;
    loggingOut = true;
    error = '';
    // Said first: the Lock closes the other windows.
    others.say('lock');
    const res = await api.desktopLock();
    loggingOut = false;
    if (!res.ok) error = `The vault could not be locked. ${errorText(res)}`;
    else {
      // Lock ends the terminals; their scrollback goes too.
      recoveryKey = '';
      forgetHandoff();
      forgetJobs();
      epoch++;
    }
    void refreshVault();
  }

  async function logout() {
    if (loggingOut || !mayLeave()) return;
    loggingOut = true;
    error = '';
    const res = await api.logout();
    loggingOut = false;
    if (res.ok) {
      others.say('signed-out');
      signedOut();
    } else error = `You are still signed in. ${errorText(res)}`;
  }

  /**
   * Another tab may have signed out and in again, as the same or another
   * user; the cookie then answers without a 401. Coming back to this tab
   * asks who the session belongs to.
   */
  async function recheckUser() {
    if (document.visibilityState !== 'visible' || !session) return;
    if (desktop) {
      // The app may have started a new session meanwhile: take its token.
      if (vault === 'unsealed') void api.session();
      return;
    }
    const gen = generation;
    const res = await api.session();
    if (gen !== generation || !session) return;
    if (res.ok && res.data.user.id !== session.user.id) signedIn(res.data);
    else if (!res.ok && teamId && res.code === 'team_signed_out') signedOut();
  }
  document.addEventListener('visibilitychange', recheckUser);
  window.addEventListener('focus', recheckUser);

  let lockHeard: ReturnType<typeof setTimeout> | undefined;
  /** How often the vault state is read after another window's Lock. */
  const lockReads = 10;
  /** The other window says Lock before the vault is sealed, so read until it is. */
  function awaitLock(left: number) {
    clearTimeout(lockHeard);
    const gen = generation;
    lockHeard = setTimeout(async () => {
      await refreshVault();
      if (gen === generation && vault !== 'sealed' && left > 1) awaitLock(left - 1);
    }, 1000);
  }
  const others = sessionChannel((m) => {
    if (!session) return;
    if (m === 'signed-out') {
      if (!desktop) signedOut(lostCodes());
      return;
    }
    if (!desktop) return;
    // Another window pressed Lock: this one's scrollback goes too.
    recoveryKey = '';
    forgetHandoff();
    forgetJobs();
    openTerminals = 0;
    epoch++;
    awaitLock(lockReads);
  });

  onDestroy(() => {
    recoveryKey = '';
    document.removeEventListener('visibilitychange', recheckUser);
    window.removeEventListener('focus', recheckUser);
    clearTimeout(lockHeard);
    others.close();
    clearTimeout(expiryTimer);
    clearInterval(badgeTimer);
    window.removeEventListener('lumarack:discovery-seen', onSeen);
    systemDark?.removeEventListener?.('change', onScheme);
    themeWatch.disconnect();
  });

  /** The signed-in user's menu: everything about them, and administration. */
  function accountItems(): MenuItem[] {
    const s = session;
    if (!s) return [];
    const out: MenuItem[] = [];
    // A server's own account settings are changed in its web app.
    if (!desktop && !teamId) {
      out.push({ id: 'account', label: pages.account.label, icon: pages.account.icon, href: pages.account.href });
      out.push({ id: 'password', label: 'Change password', icon: RectangleEllipsis, run: openPasswordForm });
    }
    out.push({ id: 'settings', label: pages.settings.label, icon: pages.settings.icon, href: link('/settings'), separator: out.length > 0 });
    out.push({ id: 'highlighting', label: 'Highlighting', icon: Highlighter, run: () => (highlightOpen = true) });
    const own = out.length;
    // For everyone, like Recordings: the page shows each role what it may see.
    const settingsPage = pages.workspaceSettings;
    out.push({ id: 'workspace-settings', label: settingsPage.label, icon: settingsPage.icon, href: link(settingsPage.href) });
    if (canManageMembers && !desktop) out.push({ id: 'members', label: pages.members.label, icon: pages.members.icon, href: link('/members') });
    if (hasWorkspace) out.push({ id: 'reports', label: pages.reports.label, icon: pages.reports.icon, href: link('/reports') });
    // A team window reads the server's log one workspace at a time.
    if (canManageMembers || (s.user.instanceAdmin && !teamId)) {
      out.push({ id: 'audit', label: pages.audit.label, icon: pages.audit.icon, href: link('/audit') });
    }
    // A server's administration is its own web app's (R0.12).
    if (s.user.instanceAdmin && !teamId) {
      out.push({ id: 'admin', label: pages.admin.label, icon: pages.admin.icon, href: link('/admin') });
    }
    if (out.length > own) out[own] = { ...out[own], separator: true };
    out.push({ id: 'about', label: 'About', icon: Info, run: () => (aboutOpen = true), separator: true });
    return marked(out);
  }

  /** A page's address with the open workspace (?w=, an ID only). */
  function link(href: string): string {
    const w = new URL(location.href).searchParams.get('w');
    return w ? `${href}?${new URLSearchParams({ w })}` : href;
  }

  const marked = (items: MenuItem[]) => items.map((i) => (i.href?.split('?')[0] === path ? { ...i, current: true } : i));

  type Page = (typeof pages)[keyof typeof pages];

  /** The pages used every day stand in the bar; a page opened from a menu joins them while it is on screen (R0.18). */
  const sections = $derived.by(() => {
    const out: Page[] = [pages.hosts, ...(hasWorkspace ? [pages.overview] : []), ...(canDiscover ? [pages.runs] : [])];
    // New devices call for a look.
    if (unseen > 0 && canDiscover) out.push(pages.discovery);
    const here = Object.values(pages).find((p) => p.href === path);
    return here && !out.includes(here) ? [...out, here] : out;
  });

  /** The other pages of a workspace, in groups: what runs by itself, what is set up, what is looked up. */
  function moreItems(): MenuItem[] {
    const item = (id: string, p: Page, separator = false): MenuItem => ({ id, label: p.label, icon: p.icon, href: link(p.href), separator });
    return marked([
      ...(canDiscover ? [item('schedules', pages.schedules), item('runbooks', pages.runbooks)] : []),
      ...(canManageMembers ? [item('alerts', pages.alerts)] : []),
      item('credentials', pages.credentials, canDiscover),
      ...(canDiscover ? [item('discovery', pages.discovery)] : []),
      item('recordings', pages.recordings, true),
    ]);
  }

  /** Keeps the open workspace (?w=, an ID only) when following a top-bar link. */
  function keepWorkspace(event: Event) {
    const a = event.currentTarget as HTMLAnchorElement;
    const w = new URL(location.href).searchParams.get('w');
    const to = new URL(a.getAttribute('href') ?? '/', location.origin);
    if (w) to.searchParams.set('w', w);
    else to.searchParams.delete('w');
    a.href = `${to.pathname}${to.search}`;
  }

  void start();
</script>

<div class="shell">
  <header class="topbar">
    <!-- Both lockups load; CSS shows the one for the theme on screen (chosen or system). -->
    <img class="lockup lockup--light" src={lockupLight} alt="Lumarack" />
    <img class="lockup lockup--dark" src={lockupDark} alt="Lumarack" />
    {#if session && view === 'workspace' && !popout}
      <nav class="sections" aria-label="Sections">
        {#each sections as { href, label, icon: Icon } (href)}
          <a class="lr-btn lr-btn--ghost lr-navlink" {href} aria-current={href === path ? 'page' : undefined} title={label} onclick={keepWorkspace} onfocus={keepWorkspace} onpointerenter={keepWorkspace}
            >
            <Icon size={16} aria-hidden="true" /><span class="word">{label}</span>{#if href === '/' && openTerminals > 0 && path !== '/'}{' '}<Badge
                status="ok"
                label="{openTerminals} terminal{openTerminals === 1 ? '' : 's'} open"
              />{/if}{#if href === '/discovery' && unseen > 0}{' '}<Badge status="warn" label="{Math.min(unseen, 999)}{unseen > 999 ? '+' : ''} new" />{/if}</a
          >
        {/each}
        <MenuButton label="More" variant="ghost" items={moreItems}>{#snippet icon()}<Ellipsis />{/snippet}</MenuButton>
      </nav>
    {/if}
    <div class="account">
      <Button variant="ghost" aria-label={themeSwitchLabel(toScheme)} title={themeSwitchLabel(toScheme)} onclick={switchTheme}
        >{#snippet icon()}{#if toScheme === 'light'}<Sun />{:else}<Moon />{/if}{/snippet}</Button
      >
      {#if session}
        {#if teamId}
          <span class="team-server" title="Everything in this window is on the server {teamName}">Server: {teamName || 'team server'}</span>
        {/if}
        {#if view === 'workspace' && !popout}
          <MenuButton label={session.user.username} variant="ghost" alignRight items={accountItems}>{#snippet icon()}<CircleUser />{/snippet}</MenuButton>
        {:else}
          <span class="small">{session.user.username}</span>
        {/if}
        {#if desktop}
          <Button variant="ghost" title="Lock" disabled={loggingOut || vault !== 'unsealed'} onclick={lock}>{#snippet icon()}<Lock />{/snippet}<span class="word">Lock</span></Button>
        {:else}
          <Button variant="ghost" title={teamId ? 'Sign out of server' : 'Log out'} disabled={loggingOut} onclick={logout}>{#snippet icon()}<LogOut />{/snippet}<span class="word">{teamId ? 'Sign out of server' : 'Log out'}</span></Button>
        {/if}
      {/if}
    </div>
  </header>

  {#if (view === 'workspace' || view === 'password') && error}
    <p class="lr-field__error notice" role="alert">{error}</p>
  {:else if view === 'workspace' && notice}
    <p class="body notice" role="status">{notice}</p>
  {/if}

  {#if view === 'loading'}
    <p class="body center" role="status">Loading…</p>
  {:else if view === 'failed'}
    <div class="center">
      <p class="lr-field__error" role="alert">{error}</p>
      <Button onclick={start}>Try again</Button>
    </div>
  {:else if view === 'setup'}
    <main class="center"><SetupForm onSetup={signedIn} onGone={start} /></main>
  {:else if view === 'desktop-setup' && desktop}
    <main class="center"><DesktopSetupForm keychainAvailable={desktop.keychainAvailable} onDone={start} /></main>
  {:else if view === 'login'}
    <main class="center">
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <LoginForm onLogin={signedIn} />
    </main>
  {:else if view === 'password' && session}
    <main class="center">
      <PasswordForm
        username={session.user.username}
        forced={session.passwordChangeRequired}
        begin={beginPasswordChange}
        onCancel={closePasswordForm}
      />
    </main>
  {/if}
  <!--
    The screens stay mounted, hidden, under a password change the user chose,
    so that terminals survive it. A forced change, a sign-out, another user
    and desktop Lock destroy them.
  -->
  {#if session && (view === 'workspace' || (view === 'password' && !session.passwordChangeRequired))}
    {#key `${session.user.id}:${epoch}`}
      <div class="screens" hidden={view !== 'workspace'}>
        {#if vault === 'sealed'}
          <VaultBanner admin={session.user.instanceAdmin} onChange={refreshVault} onRecovered={(key) => (recoveryKey = key)} />
        {/if}
        {#if recoveryKey}
          <NewPassphraseOffer
            {recoveryKey}
            onDone={(changed) => {
              recoveryKey = '';
              if (changed) notice = 'The vault passphrase was changed.';
            }}
            onExpired={() => {
              recoveryKey = '';
              notice = 'To set a new vault passphrase, open Administration, Vault, and choose "I lost the passphrase".';
            }}
          />
        {/if}
        {#if desktop && session.user.instanceAdmin && view === 'workspace'}
          <UpdateNotice />
        {/if}
        {@render children()}
      </div>
    {/key}
  {/if}
</div>

{#if highlightOpen && session}
  <HighlightDialog store={highlightRules} onClose={() => (highlightOpen = false)} />
{/if}

{#if aboutOpen && session}
  <AboutDialog onClose={() => (aboutOpen = false)} />
{/if}

<style>
  .shell {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
    padding: var(--space-2) var(--space-4);
    border-bottom: 1px solid var(--border-100);
    background: var(--bg-100);
  }

  /* The lockup scales with the type scale rather than a fixed pixel size. */
  .lockup {
    display: block;
    height: 1.5rem;
    width: auto;
  }

  .lockup--dark,
  :global([data-theme='dark']) .lockup--light,
  :global([data-theme='midnight']) .lockup--light,
  :global([data-theme='contrast']) .lockup--light {
    display: none;
  }

  :global([data-theme='dark']) .lockup--dark,
  :global([data-theme='midnight']) .lockup--dark,
  :global([data-theme='contrast']) .lockup--dark {
    display: block;
  }

  @media (prefers-color-scheme: dark) {
    :global(:root:not([data-theme])) .lockup--light {
      display: none;
    }

    :global(:root:not([data-theme])) .lockup--dark {
      display: block;
    }
  }

  /* The links wrap onto a second line in a narrow window; none is cut off. */
  .sections {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }

  .sections a {
    text-decoration: none;
  }

  .account {
    max-width: 40%;
    display: flex;
    align-items: center;
    gap: var(--space-2);
    color: var(--ink-200);
  }

  /* Which server, on every page of a team window. */
  .team-server {
    padding: var(--space-1) var(--space-3);
    border: 1px solid var(--accent);
    border-radius: var(--radius-md);
    background: var(--bg-200);
    color: var(--ink-100);
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    /* The name stays whole at the smallest window: the sections wrap instead. */
    flex: none;
    max-width: 16rem;
  }

  .account:has(.team-server) {
    max-width: 55%;
  }

  /* Room for every link on one line on a common laptop. */
  @media (max-width: 90rem) {
    .sections {
      gap: 0;
    }

    .sections :global(.lr-navlink) {
      padding-inline: var(--space-2);
      gap: var(--space-1);
    }

    .account > :global(.lr-btn:last-child .word) {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
    }
  }

  /* A phone's width: the links get a line of their own. */
  @media (max-width: 40rem) {
    .topbar {
      flex-wrap: wrap;
    }

    .sections {
      flex: 1 0 100%;
      order: 1;
    }
  }

  /* A narrow window, or a large scale: icons, with the word of the page on screen. */
  @media (max-width: 52rem) {
    .topbar {
      gap: var(--space-2);
      padding: var(--space-1) var(--space-2);
    }

    .sections a:not([aria-current]) .word,
    .account .word {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
    }

    .account {
      gap: 0;
    }
  }

  .screens {
    display: contents;
  }

  .screens[hidden] {
    display: none;
  }

  .notice {
    margin: 0;
    padding: var(--space-2) var(--space-4);
    background: var(--bg-100);
  }

  .center {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-3);
    padding: var(--space-6) var(--space-4);
    overflow: auto;
  }

  .center p {
    margin: 0;
  }

  .center :global(.auth-card) {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    width: 100%;
    max-width: 26rem;
    padding: var(--space-6);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .center :global(.auth-card h1),
  .center :global(.auth-card p) {
    margin: 0;
  }
</style>
