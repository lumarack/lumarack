// Trusting the SSH host keys of another program's file (R0.19, T223). The
// server reads the file and says which hosts it has a key for; an admin
// confirms the ones shown. Names, addresses and fingerprints are rendered as
// text only.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';

export const maxKeyFile = 2 << 20;
/** MobaXterm.ini holds much more than host keys, also saved logins. */
const maxIni = 64 << 20;

export const keyStates = ['new', 'same', 'differs', 'unclear', 'revoked'] as const;
export type KnownState = (typeof keyStates)[number];

export interface KnownHost {
  hostId: string;
  hostName: string;
  endpointId: string;
  address: string;
  port: number;
  /** The jump host in front of it, or ''. */
  via: string;
  state: KnownState;
  type: string;
  fingerprint: string;
  otherFingerprint: string;
}

export interface KnownPlan {
  format: string;
  keys: number;
  skipped: number;
  /** SSH addresses in the workspace that the file says nothing about. */
  unmatched: number;
  hosts: KnownHost[];
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;
const strings = ['hostId', 'hostName', 'endpointId', 'address', 'via', 'type', 'fingerprint', 'otherFingerprint'] as const;

function isPlan(v: unknown): v is KnownPlan {
  return (
    isObj(v) &&
    typeof v.format === 'string' &&
    [v.keys, v.skipped, v.unmatched].every((n) => typeof n === 'number') &&
    Array.isArray(v.hosts) &&
    v.hosts.every(
      (h) =>
        isObj(h) && strings.every((k) => typeof h[k] === 'string') && typeof h.port === 'number' && (keyStates as readonly unknown[]).includes(h.state),
    )
  );
}

function base64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(out);
}

/**
 * The file's bytes in base64, or null when it is too large. Of MobaXterm.ini
 * only the section with the host keys leaves the browser: the file also holds
 * saved logins.
 */
export async function readKeyFile(file: File): Promise<string | null> {
  if (file.size > maxIni) return null;
  const buffer = await file.arrayBuffer();
  let bytes: Uint8Array = new Uint8Array(buffer);
  // One character per byte, so that nothing in the file is changed.
  const text = new TextDecoder('latin1').decode(bytes);
  const at = /^[ \t]*\[SSH_Hostkeys\][ \t]*\r?$/im.exec(text);
  if (at) {
    const rest = text.slice(at.index + at[0].length).replace(/^\n/, '');
    const end = rest.search(/^[ \t]*\[/m);
    bytes = new TextEncoder().encode(at[0].trim() + '\n' + (end < 0 ? rest : rest.slice(0, end)).replace(/[^\x20-\x7e\r\n]/g, '?'));
  }
  return bytes.length > maxKeyFile ? null : base64(bytes);
}

const path = (ws: string) => `/api/workspaces/${enc(ws)}/host-keys/import`;

export function planHostKeys(api: Api, ws: string, file: string): Promise<ApiResult<KnownPlan>> {
  return api.send('POST', `${path(ws)}/preview`, { file }, isPlan);
}

/** Confirms the chosen keys: the server takes only those that are still new and still as shown. */
export function confirmHostKeys(api: Api, ws: string, file: string, hosts: KnownHost[]): Promise<ApiResult<{ confirmed: number }>> {
  const chosen = hosts.map((h) => ({ endpointId: h.endpointId, fingerprint: h.fingerprint }));
  return api.send('POST', path(ws), { file, chosen }, (d): d is { confirmed: number } => isObj(d) && typeof d.confirmed === 'number');
}
