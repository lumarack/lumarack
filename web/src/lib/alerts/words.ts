// The server's constant words in plain words (R0.17). An unknown word is said
// as unknown, never taken for fine.
import type { ChannelKind, Kind } from './api';

export const kindNames: Record<Kind, string> = {
  reachable: 'Host does not answer',
  unchecked: 'Host could not be checked',
  disk: 'Disk nearly full',
  memory: 'Memory nearly full',
  cpu: 'Processor busy for long',
  services: 'Service failed',
  cron: 'Cron job failed',
  security: 'Security updates waiting',
  restart: 'Restart needed',
  hardware: 'Hardware problem',
  certificate: 'Certificate ends soon',
};

export const kindAbout: Record<Kind, string> = {
  reachable: 'Whether the host answers over SSH. Not known when Lumarack cannot try, for example without a saved login.',
  unchecked: 'Whether Lumarack could look at the host at all: a refused login, a changed host key, no answer in time.',
  disk: 'How full each disk is. Not known when the host does not name its disks.',
  memory: 'Memory in use at the time of the check. Not known when the host does not give it.',
  cpu: 'How busy the processor was between two checks. Not known right after the host started.',
  services: 'Services that systemd reports as failed. Not known on hosts without systemd.',
  cron: 'Cron jobs that failed in the last 24 hours, looked at every 6 hours. Not known when the host or login does not show it.',
  security: 'Security updates not installed, looked at every 6 hours. Not known when the system does not say it, or its package list is older than a week.',
  restart: 'Whether a restart is needed to finish updates. Not known when the system does not say it.',
  hardware: 'What the BMC last reported. Not known without a fresh answer from the BMC.',
  certificate: 'The certificate on port 443, looked at every 6 hours. Not known when the host serves none there.',
};

export const levelLabels: Partial<Record<Kind, string>> = {
  disk: 'Full from (%)',
  memory: 'Used from (%)',
  cpu: 'Busy from (%)',
  certificate: 'Days before it ends',
};

export const kindName = (k: string): string => (Object.hasOwn(kindNames, k) ? kindNames[k as Kind] : `Another alert (${k})`);

const reasons: Record<string, string> = {
  host_key_changed: 'the host key changed. Check it on the host page before anything else.',
  host_key_unconfirmed: 'nobody has confirmed the host key yet. Open the host and confirm it.',
  new_address: 'the saved login was not confirmed for this address yet. Confirm it on the host page.',
  login_refused: 'the host refused the login. It is not tried again until the login changes, or an admin chooses “Try again”.',
  login_stopped: 'this saved login was refused on several hosts, so it is not used any more until it changes, or an admin chooses “Try again”.',
  no_login: 'the host has no saved login.',
  key_locked: 'the SSH key is locked: its passphrase was not entered since the start, or belongs to a session on the server. No login was tried.',
  second_password: 'the host wants a password after the SSH key. Open a terminal on it and enter the password once. On a server, checks use it only while that session lasts.',
  jump_chain: 'the chain of jump hosts cannot be used.',
  jump_unreachable: 'the jump host does not answer.',
  denied_address: 'this address is not allowed.',
  unreachable: 'the host does not answer.',
  handshake: 'the SSH connection could not be set up.',
  sealed: 'the vault is sealed.',
  not_allowed: 'the person the checks run for may not connect to this host.',
  timeout: 'the host took too long to answer.',
  not_understood: 'Lumarack did not understand the host’s answer.',
  refused: 'the host refused to run the check.',
  error: 'something went wrong. The server log says more.',
  nothing_to_check: 'there is nothing to check: no SSH connection and no BMC.',
};

export const reasonWords = (code: string): string => (Object.hasOwn(reasons, code) ? reasons[code] : `for a reason this version does not know (${code}).`);

export const retryable = (code: string) => code === 'login_refused' || code === 'login_stopped';

export const pauseWords: Record<string, string> = {
  sealed: 'The checks are paused: the vault is sealed.',
  stopped: 'The checks are paused: Lumarack was closed or locked, so nothing was checked.',
  owner: 'The checks are paused: the admin they ran for may not do that any more. Another workspace admin must take them over.',
};
export const pauseText = (code: string) => (Object.hasOwn(pauseWords, code) ? pauseWords[code] : `The checks are paused (${code}).`);

export const endWords: Record<string, string> = {
  '': '',
  solved: 'Solved',
  turned_off: 'The alert was turned off',
  not_checked: 'The host is not checked any more',
};
export const endText = (code: string) => (Object.hasOwn(endWords, code) ? endWords[code] : code);

export const channelNames: Record<ChannelKind, string> = { email: 'Email', slack: 'Slack', teams: 'Teams', webhook: 'Webhook (JSON)' };

const codes: Record<string, string> = {
  unreachable: 'The server could not be reached.',
  sealed: 'The vault is sealed.',
  secret_unreadable: 'The saved password or address cannot be read. Enter it again.',
  certificate: 'The server’s certificate was not accepted. An own certificate authority can be given under “More”.',
  no_tls: 'The server offers no encrypted connection.',
  login_refused: 'The server refused the user name or password.',
  refused: 'The server refused the message.',
  redirect: 'The address leads somewhere else. Lumarack does not follow that.',
  bad_answer: 'The server’s answer was not understood.',
  timeout: 'The server took too long to answer.',
  internal_address: 'This is an address inside your own network. If that is right, tick that the server is internal.',
  denied_address: 'This address is not allowed: it is Lumarack itself, or one that no message goes to.',
  needs_secret: 'The server or its settings changed. Enter the password or the address again.',
  internal: 'Something went wrong. The server log says more.',
};

export const sendWords = (code: string): string => (Object.hasOwn(codes, code) ? codes[code] : `The message failed (${code}).`);
