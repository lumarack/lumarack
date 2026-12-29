// Words and rules for Redfish power actions in the UI (T5.2c, T50). The UI
// only reflects permissions: buttons appear for the types the server listed,
// and the server re-checks power and the BMC's allowed values on every call.
import { formatWait, type ApiError } from '../api';
import type { Environment, PowerState } from '../types';
import type { ResetType } from './api';

export const resetLabel: Record<ResetType, string> = {
  On: 'Power on',
  GracefulShutdown: 'Shut down',
  ForceOff: 'Force off',
  GracefulRestart: 'Restart',
};

/** What each action does, said in the confirmation. */
export const resetEffect: Record<ResetType, string> = {
  On: 'Power on switches the server on.',
  GracefulShutdown: 'Shut down asks the operating system to shut down cleanly. The server then stays off.',
  ForceOff: 'Force off cuts power immediately, like holding the power button. Unsaved work on the server is lost.',
  GracefulRestart: 'Restart asks the operating system to restart cleanly. The server is unavailable until it is back.',
};

/** The note after a sent action: "Restart sent". */
export const resetSent: Record<ResetType, string> = {
  On: 'Power on sent',
  GracefulShutdown: 'Shut down sent',
  ForceOff: 'Force off sent',
  GracefulRestart: 'Restart sent',
};

/**
 * Whether the host's name must be typed to confirm (T5.2 Decision 4):
 * ForceOff everywhere, since it loses data anywhere, and the three
 * off and restart actions on prod.
 */
export function needsTypedName(type: ResetType, environment: Environment | null): boolean {
  if (type === 'ForceOff') return true;
  return environment === 'prod' && type !== 'On';
}

/**
 * The Power menu's actions: Force off comes last, and Power on is left out
 * while the BMC reports the server as on.
 */
export function powerMenu(offered: readonly ResetType[], power: PowerState): ResetType[] {
  const order: readonly ResetType[] = ['On', 'GracefulRestart', 'GracefulShutdown', 'ForceOff'];
  return order.filter((t) => offered.includes(t) && !(t === 'On' && power === 'on'));
}

/** Whether the cached power state already is what the action leads to. */
export function alreadyThere(type: ResetType, power: PowerState): boolean {
  if (type === 'On') return power === 'on';
  if (type === 'GracefulShutdown' || type === 'ForceOff') return power === 'off';
  return false;
}

const codeText: Record<string, string> = {
  actions_off: 'Power actions are off for this host. A workspace admin can turn them on.',
  busy: 'Another power action is running on this BMC. Wait for it to finish.',
  rate_limited: 'Too many power actions. Wait a few seconds and try again.',
  not_allowed: 'The BMC no longer offers this action for this system.',
  auth_failed: "The BMC refused the stored credential. An admin must fix the host's BMC profile.",
  refused: 'The BMC refused the reset.',
  unreachable: 'The BMC could not be reached.',
  pin_unconfirmed: "The BMC's certificate is not confirmed. Confirm it in the endpoint's certificate section first.",
  no_profile: 'This host has no BMC credential profile. An admin must assign one.',
  sealed: 'The vault is sealed. An admin must unseal it first.',
  closing: 'The server is shutting down. Try again once it is back.',
};

/**
 * Our own text for a refused power action. Never the server's or the
 * BMC's words: only constant texts chosen by the code or the status.
 */
export function powerErrorText(err: ApiError): string {
  // Own keys only: a code like "constructor" must not reach Object's members.
  const known = err.code !== undefined && Object.hasOwn(codeText, err.code) ? codeText[err.code] : undefined;
  if (err.kind === 'throttled') {
    const text = codeText.rate_limited;
    return err.retryAfter !== null ? `${text} You can try again in ${formatWait(err.retryAfter)}.` : text;
  }
  if (known) return known;
  switch (err.status) {
    case 0:
      return 'The server cannot be reached. Check that it is running and try again.';
    case 400:
      return 'The server did not accept this action for this system.';
    case 401:
      return 'Your session has ended. Log in again.';
    case 403:
      return 'You do not have permission to run power actions in this workspace.';
    case 404:
      return 'This endpoint no longer exists. Reload the host.';
  }
  return 'The power action failed. Try again later.';
}
