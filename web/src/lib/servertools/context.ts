// What the four sections of a server tools pane share.
import type { Api } from '../api';
import type { Overview, ToolsTarget } from './api';

export interface ToolsContext {
  api: Api;
  target: ToolsTarget;
  hostName: string;
  overview: Overview;
  /** Whether the host is prod now; unknown counts as prod. */
  prod: () => Promise<boolean>;
}

/** How a confirmed change ended. */
export interface Outcome {
  kind: 'ok' | 'unknown' | 'changed';
  message: string;
}
