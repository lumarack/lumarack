// One host's server tools as a screen sees them (R0.15, R0.16): what the host
// has, what the user may do, and whether sudo is on. The password itself is
// only ever in the field it is typed into and in one request.
import type { Api, ApiResult, LockedKey } from '../api';
import type { Environment } from '../types';
import { getHost, listWorkspaces, resolvedSettings } from '../workspace/api';
import { failureText, getOverview, leaveSudo, setToolsPolicy, turnOffSudo, turnOnSudo, type Overview, type SudoBlocked, type ToolsMode, type ToolsTarget } from './api';
import type { LogPick, RootWay, ToolsContext } from './context';

/** Where the tools are open: a pane, or a host page. */
export interface ToolsPlace {
  workspace: string;
  hostId: string;
  hostName: string;
  environment: Environment | null;
  endpointId: string;
}

export interface Failure {
  message: string;
  code: string;
  /** The key whose passphrase is asked for (key_locked). */
  key?: LockedKey;
}

const minutes = (seconds: number) => {
  const n = Math.max(1, Math.ceil(seconds / 60));
  return `${n} minute${n === 1 ? '' : 's'}`;
};

/** Why sudo cannot be turned on, in words. */
export function sudoReason(blocked: SudoBlocked, waitSeconds: number): string {
  switch (blocked) {
    case 'not_installed':
      return 'Needs root, and this host has no sudo.';
    case 'not_allowed':
      return 'Needs root. A workspace admin has not allowed sudo on this host.';
    case 'forbidden':
      return 'Needs root. You may not use sudo on this host.';
    case 'wait':
      return `Needs root. After wrong sudo passwords, wait ${minutes(waitSeconds)} so that the host does not lock the account.`;
  }
  return '';
}

export class ToolsConnection {
  overview = $state.raw<Overview | null>(null);
  failure = $state.raw<Failure | null>(null);
  /** The user is an admin of the workspace; read only when the tools are off. */
  admin = $state(false);
  /** When the server forgets the sudo password, on this computer's clock; 0 while it is off. */
  sudoUntil = $state(0);
  /** Raised by every answer that may have changed what root can reach. */
  rootChanges = $state(0);

  /** Counts passwords that ended by their time. */
  expired = $state(0);

  readonly #api: Api;
  readonly #place: ToolsPlace;
  readonly #sudo: boolean;
  readonly target: ToolsTarget;
  #asking = 0;
  #left = 0;
  #stale = false;
  /** The server may hold a password: one was sent, or an answer said so. Only a clear answer takes it back. */
  #mayBeOn = false;
  #timer: ReturnType<typeof setTimeout> | undefined;

  /** sudo: this screen offers it, and forgets it when it goes away. */
  constructor(api: Api, place: ToolsPlace, sudo: boolean) {
    this.#api = api;
    this.#place = place;
    this.#sudo = sudo;
    this.target = { workspace: place.workspace, hostId: place.hostId, endpointId: place.endpointId };
  }

  /** Connects; what was shown before goes. */
  async connect() {
    this.failure = null;
    this.overview = null;
    await this.reload();
  }

  /** Reads the overview again and leaves what is on screen until the answer is here. */
  async reload() {
    const mine = ++this.#asking;
    const left = this.#left;
    const res = await getOverview(this.#api, this.target);
    if (mine !== this.#asking) return;
    // An answer from before the page was left does not know that sudo is off.
    if (left !== this.#left) {
      this.#stale = true;
      if (res.ok) res.data.sudo.seconds = 0;
    }
    if (res.ok) {
      this.failure = null;
      this.overview = res.data;
      this.#until(this.#sudo ? res.data.sudo.seconds : 0);
      this.rootChanges++;
      return;
    }
    const code = (res.kind === 'error' && res.code) || '';
    if (code === 'tools_off') {
      const list = await listWorkspaces(this.#api);
      this.admin = list.ok && list.data.find((w) => w.id === this.target.workspace)?.role === 'admin';
      if (mine !== this.#asking) return;
    }
    this.overview = null;
    // Whether sudo is on is not known now, so #mayBeOn stays.
    this.#show(0);
    this.failure = { message: failureText(res), code, ...(res.kind === 'error' && res.key ? { key: res.key } : {}) };
  }

  /** Turns the tools on for the workspace, for an admin. */
  async allow(mode: ToolsMode) {
    const res = await setToolsPolicy(this.#api, this.target.workspace, mode);
    if (res.ok) await this.connect();
    else this.failure = { message: failureText(res), code: 'tools_off' };
  }

  /** The environment and name as the server has them now; unknown counts as prod. */
  prod = async (): Promise<boolean> => {
    const { workspace, hostId } = this.target;
    try {
      const [settings, host] = await Promise.all([resolvedSettings(this.#api, workspace, { host: hostId }), getHost(this.#api, workspace, hostId)]);
      if (host.ok) this.#place.hostName = host.data.host.name;
      if (!settings.ok) return true;
      this.#place.environment = (settings.data.environment.value as Environment | null) ?? null;
      return this.#place.environment === 'prod';
    } catch {
      return true;
    }
  };

  #show(seconds: number) {
    clearTimeout(this.#timer);
    this.sudoUntil = seconds > 0 ? Date.now() + seconds * 1000 : 0;
    // The server forgets it by itself then, on whatever page the user is.
    if (seconds > 0)
      this.#timer = setTimeout(() => {
        this.#until(0);
        this.expired++;
        void this.reload();
      }, seconds * 1000);
  }

  /** What a clear answer of the server says. */
  #until(seconds: number) {
    this.#mayBeOn = seconds > 0;
    this.#show(seconds);
  }

  turnOnSudo = async (password: string): Promise<ApiResult<{ seconds: number }>> => {
    const left = this.#left;
    this.#mayBeOn = this.#sudo;
    const res = await turnOnSudo(this.#api, this.target, password);
    const gone = { ok: false, kind: 'error', status: 409, message: 'You left the page, so the sudo password was forgotten.' } as const;
    if (left !== this.#left) {
      // The page was left while the host was asked: whatever came of it ends.
      leaveSudo(this.#api, this.target);
      this.#until(0);
      this.#stale = true;
      return gone;
    }
    if (res.ok) {
      this.#until(res.data.seconds);
      this.rootChanges++;
    }
    // Docker, the journal and the files a login may read change with it.
    await this.reload();
    // Left during that: leave has ended sudo, and no change may follow.
    return left === this.#left ? res : gone;
  };

  /** Forgets the password; whether the server said so. */
  async turnOffSudo(): Promise<boolean> {
    const res = await turnOffSudo(this.#api, this.target);
    if (res.ok) this.#until(0);
    await this.reload();
    return res.ok;
  }

  /**
   * The user left the page: the password is forgotten without waiting for the
   * answer, and what the page shows is read again when they come back.
   */
  leave() {
    this.#left++;
    if (!this.#mayBeOn) return;
    leaveSudo(this.#api, this.target);
    this.#until(0);
    this.#stale = true;
  }

  /** Reads again what sudo changed, after leave. */
  back() {
    if (!this.#stale) return;
    this.#stale = false;
    void this.reload();
  }

  root = $derived.by((): RootWay => {
    const o = this.overview;
    if (!o || o.root !== 'none' || this.sudoUntil > 0) return { state: 'ready', reason: '' };
    if (o.sudo.blocked && o.sudo.blocked !== 'not_needed') return { state: 'blocked', reason: sudoReason(o.sudo.blocked, o.sudo.waitSeconds) };
    return this.#sudo ? { state: 'ask', reason: '' } : { state: 'blocked', reason: 'Needs root. Open the host page to turn on sudo.' };
  });

  viewOnly = $derived.by((): string => {
    const o = this.overview;
    if (!o || o.mayChange) return '';
    return o.policy === 'view' ? 'Server tools only show in this workspace: set to view only by a workspace admin.' : 'You may look but not change things on this host.';
  });

  context(more: { askSudo?: () => void; openLog?: (pick: LogPick) => void; onScreen?: boolean } = {}): ToolsContext | null {
    if (!this.overview) return null;
    return {
      api: this.#api,
      target: this.target,
      hostName: this.#place.hostName,
      environment: this.#place.environment,
      overview: this.overview,
      prod: this.prod,
      root: this.root,
      viewOnly: this.viewOnly,
      turnOnSudo: this.turnOnSudo,
      reload: () => this.reload(),
      onScreen: true,
      ...more,
    };
  }
}
