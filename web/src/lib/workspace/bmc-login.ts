// What the reasons of a failed automatic BMC login mean (R0.19, A6). The
// server sends a constant code; the words are ours, as on the panel's page.
import type { BmcLogin } from './api';

const reasons: Record<string, string> = {
  bad_credentials: 'The BMC refused the stored user name or password.',
  session_limit: 'The BMC has no free session. Close other sessions on it, or wait until they end.',
  unsupported_secret: "The stored user name or password has characters that this BMC's login cannot take.",
  timeout: 'The BMC took too long to answer.',
  bmc_error: 'The BMC answered in a way Lumarack does not know. Perhaps it asks for a new password first.',
  credential: 'The stored BMC login could not be read.',
  new_address: 'The stored password was not used at this address before. An admin must confirm the address first.',
  wrong_secret_type: 'The stored BMC login is not a password.',
  driver_mismatch: 'This is another kind of BMC than the one set for this address, so nothing was sent to it.',
  detect_failed: 'Lumarack could not find out what kind of BMC this is, so nothing was sent to it.',
  bmc_dropped: 'The BMC ended the session.',
  dropped_after_login: 'The login worked, but the BMC ended the session shortly after it.',
  login_loop: 'The login worked, but the panel kept going back to its login page.',
  no_login: 'No BMC login is stored for this host.',
};

/** Why the last automatic login failed, or null when there is nothing to say. */
export function loginProblem(s: BmcLogin): string | null {
  if (!s.known || s.reason === '') return null;
  return Object.hasOwn(reasons, s.reason) ? reasons[s.reason] : 'The login failed.';
}
