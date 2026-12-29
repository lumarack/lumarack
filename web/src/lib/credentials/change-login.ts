// Lets a pane whose login was refused offer to enter the right one. The
// workspace screen provides it; a window without that screen does not.
import { getContext, setContext } from 'svelte';
import type { Kind } from './api';

export interface ChangeLogin {
  /** Whether the user may change logins in the workspace; the server still decides. */
  can: (workspace: string) => boolean;
  open: (at: { workspace: string; hostId: string; hostName: string; endpointId: string; kind: Kind; refused: boolean }) => void;
}

const key = Symbol('change-login');
/** The context entry on its own, for a test. */
export const changeLoginContext = (c: ChangeLogin): Map<symbol, ChangeLogin> => new Map([[key, c]]);
export const setChangeLogin = (c: ChangeLogin): ChangeLogin => setContext(key, c);
export const getChangeLogin = (): ChangeLogin | undefined => getContext(key);
