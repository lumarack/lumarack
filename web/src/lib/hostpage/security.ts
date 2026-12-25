// The words of the security check (R0.17, T210). The server says only which
// question has which answer; what it means and what to do is written here.
import type { SecurityReport, SecurityResult } from '../servertools/api';

export interface Question {
  title: string;
  /** Why it matters, in plain words. */
  means: string;
  /** What to do about it. Nothing here is done by Lumarack. */
  fix: string;
}

export const questions: Record<string, Question> = {
  ssh_root_login: {
    title: 'root cannot log in over SSH with a password',
    means: 'root exists on every server, so attackers try its password first. One right guess gives them everything.',
    fix: 'Make sure that another login with sudo works. Then set "PermitRootLogin no" in /etc/ssh/sshd_config and reload the SSH service.',
  },
  ssh_password_login: {
    title: 'SSH accepts only keys, not passwords',
    means: 'Passwords can be guessed or reused from another leak. A key cannot be guessed.',
    fix: 'Set up a key for every login first. Then set "PasswordAuthentication no" and "KbdInteractiveAuthentication no" in the SSH configuration and reload the service.',
  },
  ssh_empty_password: {
    title: 'SSH refuses empty passwords',
    means: 'An account without a password would be open to everybody who reaches the server.',
    fix: 'Set "PermitEmptyPasswords no" in the SSH configuration and reload the service.',
  },
  security_updates: {
    title: 'No security updates are waiting',
    means: 'The holes that these updates close are public. Attackers look for servers that still have them.',
    fix: 'Open Updates on this page and install the security updates.',
  },
  automatic_updates: {
    title: 'Security updates install by themselves',
    means: 'Without this, a hole stays open until somebody thinks of it. If you install updates on fixed days, that is fine too.',
    fix: 'Debian and Ubuntu: install and turn on unattended-upgrades. Red Hat family and Fedora: turn on the timer of dnf-automatic. Or keep a fixed day for updates.',
  },
  restart: {
    title: 'No restart is waiting',
    means: 'An updated kernel or library protects the server only after a restart. Until then the old one still runs.',
    fix: 'Restart the server at a good time.',
  },
  old_system: {
    title: 'The system still gets free security updates',
    means: 'After the end of support, new holes stay open for good. Paid extended support is not visible to this check.',
    fix: 'Plan the move to a newer release of the system.',
  },
  firewall: {
    title: 'A firewall is active on the server',
    means: 'Without one, every service that starts to listen can be reached at once. A firewall in front of the server is not visible to this check.',
    fix: 'Turn on ufw or firewalld. Allow SSH first, or you lock yourself out.',
  },
  open_ports: {
    title: 'No risky service answers the network',
    means: 'Databases and old services such as Telnet should not be open to the whole network: many have no login or no encryption.',
    fix: 'Let the service listen on 127.0.0.1 only, or allow it in the firewall only for the servers that need it.',
  },
  account_without_password: {
    title: 'Every account has a password or is locked',
    means: 'Somebody at the console, or with any other login, can become this user without a password.',
    fix: 'Lock the account with "sudo passwd -l NAME" or give it a password.',
  },
  second_root: {
    title: 'Only root has the rights of root',
    means: 'Another account with user number 0 is root under another name. That is often left behind by an intruder or an old script.',
    fix: 'Find out who made the account. If nobody needs it, remove it.',
  },
  sudo_without_password: {
    title: 'sudo asks for a password',
    means: 'Whoever takes over one of these accounts is root at once. Cloud images set this up on purpose, for logins with a key only.',
    fix: 'Take NOPASSWD out of the rule with "sudo visudo", or allow it only for single commands. Make sure that the account has a password first.',
  },
  writable_files: {
    title: 'Important files cannot be changed by everybody',
    means: 'Any user of the server could change what root runs or trusts.',
    fix: 'Take the right to write away from others: "sudo chmod o-w FILE".',
  },
  docker_socket: {
    title: 'Docker cannot be used to become root',
    means: 'Whoever may use Docker can read and change every file of the server, like root. The accounts named here can do that.',
    fix: 'Take accounts that do not need it out of the docker group. Never open the socket to everybody.',
  },
  time_sync: {
    title: 'The clock is kept right',
    means: 'With a wrong clock, logs cannot be compared, and certificates and one-time codes fail.',
    fix: 'Turn on time synchronisation: "sudo timedatectl set-ntp true", or install chrony.',
  },
  memory_protection: {
    title: 'Programs get random places in memory',
    means: 'This makes many attacks on programs fail. It is on by default, so somebody turned it off.',
    fix: 'Remove the setting kernel.randomize_va_space from /etc/sysctl.conf and /etc/sysctl.d, then restart.',
  },
};

export const stateWords = { ok: 'Passed', problem: 'Problem', unknown: 'Could not be checked' } as const;

const reasons: Record<string, string> = {
  root: 'Only root can read this. Turn on sudo and check again.',
  missing: 'This server did not say it.',
  unsupported: 'This check does not know this system.',
  match: 'The SSH configuration has Match blocks, which can say otherwise for some users or addresses. Look at them yourself.',
  open_default: 'There are firewall rules, but no rule that refuses everything else.',
  old_list: 'The list of updates is older than a week. Look for new updates first.',
};

/** What was found, in words. */
export function found(r: SecurityResult): string {
  if (r.state === 'unknown') return reasons[r.why] ?? 'The answer could not be read.';
  if (r.id === 'security_updates' && r.state === 'problem') return r.detail === '1' ? '1 security update is waiting.' : `${r.detail} security updates are waiting.`;
  if (r.id === 'old_system' && r.detail) {
    const [name, end] = r.detail.split(/, (?=\d{4}-\d\d-\d\d$)/);
    return end ? `${name}: support ${r.state === 'problem' ? 'ended' : 'ends'} on ${end}.` : name;
  }
  if (r.id === 'open_ports' && r.state === 'ok') return r.detail ? `Open to the network: ${r.detail}` : 'Nothing is open to the network.';
  if (r.id === 'docker_socket' && r.detail === 'everybody') return 'Everybody on the server may use Docker.';
  return r.detail;
}

/** One cell: quoted, and never a formula in a spreadsheet. A host chooses parts of the text. */
const cell = (s: string) => `"${(/^[\s]*[=+\-@]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"`;

export const titleOf = (r: SecurityResult) => questions[r.id]?.title ?? r.id;

export function csv(host: string, rep: SecurityReport): string {
  const rows = [['Host', 'Checked at', 'Check', 'Result', 'Found', 'What it means', 'How to fix it']];
  for (const r of rep.results) {
    const q = questions[r.id];
    rows.push([host, rep.at, titleOf(r), stateWords[r.state], found(r), q?.means ?? '', r.state === 'problem' ? (q?.fix ?? '') : '']);
  }
  return rows.map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n';
}
