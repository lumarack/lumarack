// What the sections of the server tools share, in the pane beside a terminal
// and on the host's page.
import type { Api, ApiResult } from '../api';
import type { Environment } from '../types';
import type { JournalSource, Overview, ToolsTarget } from './api';

/** How what needs root can be done now. */
export interface RootWay {
  /** ask: the user types the sudo password in the confirmation. */
  state: 'ready' | 'ask' | 'blocked';
  /** Why it cannot be done, in words. */
  reason: string;
}

/** A log to open: a source of the journal, a service, a file or a container. */
export type LogPick =
  | { kind: 'journal'; source: JournalSource }
  | { kind: 'unit'; unit: string }
  | { kind: 'file'; path: string }
  | { kind: 'container'; id: string; name: string };

export interface ToolsContext {
  api: Api;
  target: ToolsTarget;
  hostName: string;
  /** As last read, to show; whether a change counts as one on prod is prod's to say. */
  environment: Environment | null;
  overview: Overview;
  /** Whether the host is prod now; unknown counts as prod. */
  prod: () => Promise<boolean>;
  root: RootWay;
  /** Why nothing may be changed, in words, or ''. */
  viewOnly: string;
  /** Tries the password once; the caller drops it. */
  turnOnSudo: (password: string) => Promise<ApiResult<{ seconds: number }>>;
  /** Asks again what the host has and what the user may do. */
  reload: () => Promise<void>;
  /** False while another page or view covers this one: what was typed into a confirmation goes. */
  onScreen: boolean;
  /** Opens the dialog that asks for the sudo password; absent where sudo is not offered. */
  askSudo?: () => void;
  /** Opens a log in the Logs section; without it a section shows its log itself. */
  openLog?: (pick: LogPick) => void;
}

/** Why a change cannot be made, in words, or '' when it can. */
export const whyNot = (ctx: ToolsContext, needsRoot: boolean): string =>
  ctx.viewOnly || (needsRoot && ctx.root.state === 'blocked' ? ctx.root.reason : '');

/** How a confirmed change ended. */
export interface Outcome {
  kind: 'ok' | 'unknown' | 'changed';
  message: string;
}
