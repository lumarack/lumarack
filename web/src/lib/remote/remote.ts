// The client side of VNC and RDP endpoints (R0.11): the socket's path, the
// desktop's Remote Desktop client and the web's .rdp download. Nothing here
// holds a password.
import type { Api, ApiResult } from '../api';
import { enc, type Endpoint, type EndpointKind } from '../workspace/api';

export const isRemoteKind = (k: EndpointKind): k is 'vnc' | 'rdp' => k === 'vnc' || k === 'rdp';
/** A BMC or HTTPS endpoint, whose panel opens in a browser. */
export const isPanelKind = (k: EndpointKind) => k === 'bmc' || k === 'https';

const endpointPath = (ws: string, host: string, ep: string) =>
  `/api/workspaces/${enc(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}`;

export const vncPath = (ws: string, host: string, ep: string) => `${endpointPath(ws, host, ep)}/vnc`;
/** The socket of a Remote Desktop inside Lumarack (R0.20A). */
export const rdpScreenPath = (ws: string, host: string, ep: string) => `${endpointPath(ws, host, ep)}/rdp`;
export const rdpFilePath = (ws: string, host: string, ep: string, confirmProd: boolean) =>
  `${endpointPath(ws, host, ep)}/rdp-file${confirmProd ? '?confirm=prod' : ''}`;

/** What an RDP session shares of this computer, in words; '' for nothing. */
export function sharedText(share: Endpoint['share']): string {
  const names = [share?.drives && 'drives', share?.printers && 'printers', share?.clipboard && 'clipboard'];
  return names.filter(Boolean).join(', ');
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isClient = (v: unknown): v is string => typeof v === 'string' && v.length <= 64;

/** Desktop only: the name of this computer's Remote Desktop client, '' when it has none. */
export async function rdpClient(api: Api): Promise<ApiResult<string>> {
  const ok = (d: unknown): d is { client: string } => isObj(d) && isClient(d.client);
  const res = await api.send('GET', '/api/desktop/rdp-client', undefined, ok);
  return res.ok ? { ...res, data: res.data.client } : res;
}

/**
 * Desktop only: starts the client. It says a client was started, not that a
 * session succeeded. The endpoint's values as the user saw them go along: the
 * server answers "changed" when it differs from them now.
 */
export function rdpLaunch(api: Api, ws: string, host: string, ep: Endpoint, confirmProd: boolean) {
  const ok = (d: unknown): d is { client: string; tunnelled: boolean } =>
    isObj(d) && isClient(d.client) && typeof d.tunnelled === 'boolean';
  const shown = {
    address: ep.address,
    port: ep.port,
    username: ep.username ?? '',
    domain: ep.domain ?? '',
    share: { drives: !!ep.share?.drives, printers: !!ep.share?.printers, clipboard: !!ep.share?.clipboard },
    via: ep.via ?? 'network',
  };
  return api.send('POST', `${endpointPath(ws, host, ep.id)}/rdp-launch`, { ...(confirmProd ? { confirm: 'prod' } : {}), shown }, ok);
}

/** A server's certificate as people compare it; the name is the server's own word. */
export interface RdpCert {
  fingerprint: string;
  name: string;
  notAfter: string;
  confirmedAt?: string;
}
export interface RdpCheck {
  path: 'direct' | 'jump' | 'ssh';
  state: 'new' | 'changed' | 'confirmed';
  /** The server asks for the login before its screen; without it the login passes through Lumarack's memory. */
  nla: boolean;
  seen: RdpCert;
  confirmed: RdpCert | null;
}

const isCert = (v: unknown): v is RdpCert =>
  isObj(v) &&
  typeof v.fingerprint === 'string' &&
  /^[0-9A-F]{64}$/.test(v.fingerprint) &&
  typeof v.name === 'string' &&
  v.name.length <= 256 &&
  typeof v.notAfter === 'string' &&
  (v.confirmedAt === undefined || typeof v.confirmedAt === 'string');

const isCheck = (v: unknown): v is RdpCheck =>
  isObj(v) &&
  (v.path === 'direct' || v.path === 'jump' || v.path === 'ssh') &&
  (v.state === 'new' || v.state === 'changed' || v.state === 'confirmed') &&
  typeof v.nla === 'boolean' &&
  isCert(v.seen) &&
  (v.state === 'new' ? v.confirmed === null : isCert(v.confirmed));

/** Reads the certificate the server shows, before any login (T227). */
export const rdpCheck = (api: Api, ws: string, host: string, ep: string, confirmProd: boolean) =>
  api.send('POST', `${endpointPath(ws, host, ep)}/rdp-check`, confirmProd ? { confirm: 'prod' } : {}, isCheck);
/** Confirms the certificate that was shown; admins only. */
export const confirmRdpCert = (api: Api, ws: string, host: string, ep: string, fingerprint: string) =>
  api.send('POST', `${endpointPath(ws, host, ep)}/rdp-cert`, { fingerprint });
export const forgetRdpCert = (api: Api, ws: string, host: string, ep: string) =>
  api.send('DELETE', `${endpointPath(ws, host, ep)}/rdp-cert`);

/** An .rdp file is a few lines; anything larger is not one. */
const maxRdpFile = 64 << 10;

/** A plain file name made of a host's name, as the server makes it. */
export function rdpFileName(host: string): string {
  const name = host.replace(/[^A-Za-z0-9._ -]+/g, '_').replace(/^[ .]+|[ .]+$/g, '');
  return `${name === '' || name.length > 80 ? 'remote-desktop' : name}.rdp`;
}

/** The web: reads the .rdp file, so that a refusal is shown, then saves it. */
export async function downloadRdpFile(api: Api, ws: string, host: string, ep: string, hostName: string, confirmProd: boolean) {
  const res = await api.getText(rdpFilePath(ws, host, ep, confirmProd), maxRdpFile);
  if (!res.ok) return res;
  const url = URL.createObjectURL(new Blob([res.data], { type: 'application/x-rdp' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = rdpFileName(hostName);
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
  return res;
}
