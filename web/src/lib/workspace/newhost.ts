// The New host dialog's logic (U1): reading a pasted target, checking the
// form before it is sent, building the one request that creates the host
// with its endpoints, tags and own settings, and saying what each setting
// would inherit. Nothing here resolves a name or opens a connection: a
// pasted target is only text split into fields.
import type { EndpointKind, HostSetup, OwnSettings, RemoteSettings, ResolvedSetting, ResolvedSettings, SettingKey } from './api';
import { draftError, loginInput, provenPath, type LoginDraft } from '../credentials/login';
import { defaultFontSize, fontSizeHelp, fontSizeOf, linesOf, sourceText, valueText } from './detail';

export const defaultPorts: Record<EndpointKind, number> = { ssh: 22, bmc: 443, https: 443, vnc: 5900, rdp: 3389 };

/** A target typed or pasted into an address field. */
export interface Target {
  user: string | null;
  address: string;
  port: number | null;
}

const userPattern = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/;
const namePattern = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
const v6Pattern = /^[0-9A-Fa-f:.]{2,45}$/;

function portOf(text: string): number | null {
  if (!/^\d{1,5}$/.test(text)) return null;
  const n = Number(text);
  return n >= 1 && n <= 65535 ? n : null;
}

/**
 * Reads `user@host:port`, `host:port`, `[v6]:port` or
 * `ssh://user@host:port/`. It answers null for a plain address (nothing to
 * split) and for anything else, such as other schemes, paths or a
 * `user:password@` part, which is never taken apart.
 */
export function parseTarget(text: string): Target | null {
  let t = text.trim();
  let uri = false;
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(t);
  if (scheme) {
    if (scheme[1].toLowerCase() !== 'ssh') return null;
    uri = true;
    t = t.slice(scheme[0].length).replace(/\/$/, '');
  }
  if (t === '' || /[\s/?#]/.test(t)) return null;
  let user: string | null = null;
  const at = t.lastIndexOf('@');
  if (at >= 0) {
    user = t.slice(0, at);
    t = t.slice(at + 1);
    // A ':' would be a password: refused, never split off.
    if (!userPattern.test(user)) return null;
  }
  let address = t;
  let port: number | null = null;
  if (t.startsWith('[')) {
    const end = t.indexOf(']');
    if (end < 0) return null;
    address = t.slice(1, end);
    const rest = t.slice(end + 1);
    if (rest !== '') {
      if (!rest.startsWith(':')) return null;
      port = portOf(rest.slice(1));
      if (port === null) return null;
    }
    if (!v6Pattern.test(address)) return null;
  } else if ((t.match(/:/g) ?? []).length === 1) {
    const colon = t.indexOf(':');
    address = t.slice(0, colon);
    port = portOf(t.slice(colon + 1));
    if (port === null) return null;
  } else if (t.includes(':')) {
    // A bare IPv6 address has no port.
    if (!v6Pattern.test(t)) return null;
  }
  if (address === '' || (!address.includes(':') && !namePattern.test(address))) return null;
  if (!uri && user === null && port === null) return null;
  // Only something that is clearly a target is split: a password such as
  // "Adm1n@prod2024" must not end up in the user, address and name fields.
  const ipLike = address.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(address);
  if (!uri && port === null && !ipLike && !address.includes('.')) return null;
  return { user, address, port };
}

/** One endpoint row of the form. Port '' is the kind's default. */
export interface EndpointRow {
  key: number;
  kind: EndpointKind;
  address: string;
  port: string;
  driver: string;
  /** VNC and RDP only (R0.11). */
  via?: 'network' | 'ssh';
  username?: string;
  domain?: string;
  share?: RemoteSettings['share'];
  /** VNC only: '' (typed when connecting), 'new' for login, or a stored profile's ID. */
  credential?: string;
  /** An admin's consent, as the consentKey it was given for: a changed target or path is asked again (T138). */
  consent?: string;
  login?: LoginDraft;
}

/** The server and path a consent is for. */
export const consentKey = (e: EndpointRow, f: Pick<HostForm, 'jumpHost' | 'folderId'>) =>
  JSON.stringify([e.address.trim(), e.port.trim(), e.via ?? 'network', f.jumpHost, f.folderId]);

/** What a VNC or RDP row sends beyond the other kinds; nothing for them. */
export function remoteFields(e: EndpointRow, f: Pick<HostForm, 'jumpHost' | 'folderId'>): RemoteSettings {
  if (e.kind !== 'vnc' && e.kind !== 'rdp') return {};
  const via = e.via ?? 'network';
  if (e.kind === 'vnc') {
    return {
      via,
      ...(e.credential && e.credential !== newLogin ? { credential: e.credential } : {}),
      ...(e.credential && e.consent === consentKey(e, f) && !provenPath({ via, address: e.address }) ? { credentialUnverified: true } : {}),
    };
  }
  return {
    via,
    ...(e.username?.trim() ? { username: e.username.trim() } : {}),
    ...(e.domain?.trim() ? { domain: e.domain.trim() } : {}),
    share: { drives: !!e.share?.drives, printers: !!e.share?.printers, clipboard: !!e.share?.clipboard },
  };
}

/** The choice that opens the fields of a new login; no profile has this ID. */
export const newLogin = 'new';

/** The dialog's fields. Empty settings inherit. */
export interface HostForm {
  /** The logins typed here, sent while sshProfile or bmcProfile is newLogin. */
  sshLogin?: LoginDraft;
  bmcLogin?: LoginDraft;
  /** Assign them to the folder instead of the host. */
  sshForFolder?: boolean;
  bmcForFolder?: boolean;
  name: string;
  folderId: string | null;
  endpoints: EndpointRow[];
  environment: string;
  sshProfile: string;
  bmcProfile: string;
  sshUser: string;
  sshPort: string;
  jumpHost: string;
  fontSize: string;
  /** host_stats (T9.1): '' inherits, 'on' or 'off' sets it. */
  hostStats: '' | 'on' | 'off';
  tags: string;
  /** An ID of host-icons.ts, or '' for the detected or default icon. */
  icon?: string;
}

/** The rows that are sent, in order: a row left empty is not an endpoint (SSH and BMC are optional). */
export function filledRows(rows: EndpointRow[]): EndpointRow[] {
  return rows.filter((e) => e.address.trim() !== '' || e.port.trim() !== '');
}

/** Messages per field: 'name', 'endpoints.<key>.address' and so on, 'settings', 'tags', 'form'. */
export type FormErrors = Record<string, string>;

export const addressHelp = 'An IP address or DNS name, without a scheme, user or path.';

/** A quick check of an address; the server checks it fully. */
function addressError(address: string): string {
  const a = address.trim();
  if (a === '') return 'Enter an address, or clear the port to leave this endpoint out.';
  if (/[\s/@?#[\]]/.test(a) || /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(a)) return addressHelp;
  return '';
}

/**
 * The request for the form, or the messages that stop it. Profile keys
 * are sent only when the user may change them (T45: the server refuses a
 * non-admin's profile, it never drops one), and only set fields are sent,
 * so inherited values are never copied into the host.
 */
export function buildSetup(f: HostForm, canAssignProfiles: boolean): { setup: HostSetup } | { errors: FormErrors } {
  const errors: FormErrors = {};
  const name = f.name.trim();
  if (name === '') errors.name = 'Give the host a name.';
  else if (name.length > 128) errors.name = 'Names are at most 128 characters.';
  const endpoints = filledRows(f.endpoints).map((e) => {
    const addrErr = addressError(e.address);
    if (addrErr) errors[`endpoints.${e.key}.address`] = addrErr;
    let port = 0;
    if (e.port.trim() !== '') {
      const p = portOf(e.port.trim());
      if (p === null) errors[`endpoints.${e.key}.port`] = 'The port must be a whole number from 1 to 65535.';
      else port = p;
    }
    return { kind: e.kind, address: e.address.trim(), port, driver: e.kind === 'bmc' ? e.driver : '', ...remoteFields(e, f) };
  });
  if (!endpoints.some((e) => e.kind === 'ssh')) {
    for (const e of filledRows(f.endpoints)) {
      if ((e.kind === 'vnc' || e.kind === 'rdp') && e.via === 'ssh')
        errors[`endpoints.${e.key}.address`] = 'Through SSH needs an SSH endpoint on this host: fill in its address, or connect another way.';
    }
  }
  const settings: OwnSettings = {};
  const logins: NonNullable<HostSetup['logins']> = [];
  const typed = (kind: 'ssh' | 'bmc', d: LoginDraft | undefined, forFolder?: boolean) => {
    const e = d ? draftError(kind, d) : 'Enter the login.';
    if (e) errors[`login.${kind}`] = e;
    else logins.push(loginInput(kind, d!, !!forFolder && f.folderId !== null));
  };
  if (canAssignProfiles) {
    if (f.sshProfile === newLogin) typed('ssh', f.sshLogin, f.sshForFolder);
    if (f.bmcProfile === newLogin && f.endpoints.some((e) => e.kind === 'bmc')) typed('bmc', f.bmcLogin, f.bmcForFolder);
    filledRows(f.endpoints).forEach((e, i) => {
      if (e.kind !== 'vnc' || e.credential !== newLogin) return;
      const why = e.login ? draftError('vnc', e.login) : 'Enter the password.';
      if (why) errors[`endpoints.${e.key}.login`] = why;
      else logins.push({ ...loginInput('vnc', e.login!), endpoint: i });
    });
  }
  if (f.environment) settings.environment = f.environment;
  if (canAssignProfiles && f.sshProfile && f.sshProfile !== newLogin) settings.ssh_credential_profile = f.sshProfile;
  if (canAssignProfiles && f.bmcProfile && f.bmcProfile !== newLogin) settings.bmc_credential_profile = f.bmcProfile;
  if (f.jumpHost) settings.jump_host = f.jumpHost;
  const user = f.sshUser.trim();
  // A login typed here brings its own user name.
  if (user && !(canAssignProfiles && f.sshProfile === newLogin)) {
    if (userPattern.test(user)) settings.ssh_user = user;
    else errors.ssh_user = 'Letters, digits, ".", "_" and "-", not starting with "-".';
  }
  if (f.sshPort.trim()) {
    const p = portOf(f.sshPort.trim());
    if (p === null) errors.ssh_port = 'The SSH port must be a whole number from 1 to 65535.';
    else settings.ssh_port = p;
  }
  if (f.fontSize.trim()) {
    const n = fontSizeOf(f.fontSize);
    if (n === null) errors.terminal_font_size = fontSizeHelp;
    else settings.terminal_font_size = n;
  }
  if (f.hostStats === 'on' || f.hostStats === 'off') settings.host_stats = f.hostStats === 'on';
  const tags = linesOf(f.tags);
  const badTag = tags.find((t) => !/^[A-Za-z0-9._-]{1,64}:\S/.test(t));
  if (badTag !== undefined) errors.tags = 'Each tag is key:value, one per line.';
  if (Object.keys(errors).length > 0) return { errors };
  return { setup: { name, folderId: f.folderId, endpoints, tags, settings, ...(f.icon ? { icon: f.icon } : {}), ...(logins.length ? { logins } : {}) } };
}

/**
 * Where a refusal from the server belongs. The server names the part:
 * "Endpoint 2: …" (the second row sent, see filledRows), "Settings: …" or
 * "Tags: …".
 */
export function errorPlace(message: string, rows: EndpointRow[]): { field: string; message: string } {
  const ep = /^Endpoint (\d+): (.*)$/s.exec(message);
  if (ep) {
    const row = rows[Number(ep[1]) - 1];
    if (row) return { field: `endpoints.${row.key}.address`, message: ep[2] };
  }
  if (message.startsWith('Settings: ')) return { field: 'settings', message: message.slice('Settings: '.length) };
  if (message.startsWith('Login: ')) return { field: 'login', message: message.slice('Login: '.length) };
  if (message.startsWith('Tags: ')) return { field: 'tags', message: message.slice('Tags: '.length) };
  if (/host with that name/.test(message)) return { field: 'name', message };
  return { field: 'form', message };
}

/** What a setting resolves to when the host does not set it: from its folder, or a built-in default. */
export function inheritedText(
  key: SettingKey,
  folder: ResolvedSettings | null,
  hostName: (id: string) => string | undefined,
): string {
  const r: ResolvedSetting | null = folder?.[key] ?? null;
  if (r && r.value !== null && r.value !== undefined) {
    // A new host lives in the folder, so "this folder" reads as its path.
    return `${valueText(key, r, hostName)}, ${sourceText(r, { host: '' }).replace(/^From/, 'from')}`;
  }
  if (key === 'ssh_port') return '22, the default';
  if (key === 'terminal_font_size') return `${defaultFontSize}, the default`;
  if (key === 'host_stats' || key === 'bmc_actions') return 'off, the default';
  if (key === 'shell_prompt') return 'not set: your own default applies';
  return 'Not set by any folder';
}

/** One Telnet target row of the form (T9.7), for workspace admins while the policy is on. Port '' is 23. */
export interface TelnetRow {
  key: number;
  address: string;
  port: string;
}

/**
 * The Telnet targets to create after the host, or the messages that stop
 * the form ('telnet.<key>.address' and '.port'). Empty rows are left out.
 */
export function buildTelnet(rows: TelnetRow[]): { targets: { address: string; port: number | null }[] } | { errors: FormErrors } {
  const errors: FormErrors = {};
  const targets = rows
    .filter((r) => r.address.trim() !== '' || r.port.trim() !== '')
    .map((r) => {
      const addrErr = addressError(r.address);
      if (addrErr) errors[`telnet.${r.key}.address`] = addrErr;
      let port: number | null = null;
      if (r.port.trim() !== '') {
        port = portOf(r.port.trim());
        if (port === null) errors[`telnet.${r.key}.port`] = 'The port must be a whole number from 1 to 65535.';
      }
      return { address: r.address.trim(), port };
    });
  return Object.keys(errors).length > 0 ? { errors } : { targets };
}
