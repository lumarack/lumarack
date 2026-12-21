// The serial console's client side (T10.5b2): the fixed line settings, the
// typed and re-checked answers of the serial routes, and the query of the
// terminal socket. Port IDs are opaque and valid only until the next list
// call; the port's label is what the user (and the saved prefs) know it by.
// Every server string is shown as text only.
import type { Environment } from '../types';
import { socketQueryKeys, type Api, type ApiResult } from '../api';
import { enc } from '../workspace/api';

export const bauds = [300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600] as const;
export const dataBitsList = [7, 8] as const;
export const parities = ['none', 'even', 'odd'] as const;
export const stopBitsList = [1, 2] as const;
export const flows = ['none', 'rtscts', 'xonxoff'] as const;

export interface SerialSettings {
  baud: (typeof bauds)[number];
  data_bits: (typeof dataBitsList)[number];
  parity: (typeof parities)[number];
  stop_bits: (typeof stopBitsList)[number];
  flow: (typeof flows)[number];
}

export const defaultSettings: SerialSettings = { baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };

export const flowLabels: Record<SerialSettings['flow'], string> = { none: 'None', rtscts: 'RTS/CTS (hardware)', xonxoff: 'XON/XOFF (software)' };
export const parityLabels: Record<SerialSettings['parity'], string> = { none: 'None', even: 'Even', odd: 'Odd' };

/** What the server bounds: ports listed, saved entries and string lengths. */
export const maxPorts = 256;
export const maxSavedPorts = 64;
export const maxLabel = 128;
export const maxDetail = 256;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const oneOf = <T extends string | number>(list: readonly T[], v: unknown): v is T => (list as readonly unknown[]).includes(v);

/** The line settings of v, or null unless every field is one of the fixed values. */
export function settingsOf(v: unknown): SerialSettings | null {
  if (!isObj(v)) return null;
  const { baud, data_bits, parity, stop_bits, flow } = v;
  if (!oneOf(bauds, baud) || !oneOf(dataBitsList, data_bits) || !oneOf(parities, parity) || !oneOf(stopBitsList, stop_bits) || !oneOf(flows, flow)) return null;
  return { baud, data_bits, parity, stop_bits, flow };
}

/** "115200 8N1", with the flow control named when there is one. */
export function settingsText(s: SerialSettings): string {
  const base = `${s.baud} ${s.data_bits}${s.parity === 'none' ? 'N' : s.parity === 'even' ? 'E' : 'O'}${s.stop_bits}`;
  return s.flow === 'none' ? base : `${base}, ${flow(s.flow)}`;
}
const flow = (f: SerialSettings['flow']) => (f === 'rtscts' ? 'RTS/CTS' : f === 'xonxoff' ? 'XON/XOFF' : 'no flow control');

/** A serial port as the server lists it. */
export interface SerialPort {
  /** Opaque; valid only until the next list. */
  id: string;
  label: string;
  /** What the port is (a description or cable link), if the server knows. */
  detail: string;
}

/** The ports of an answer; entries that break a bound are dropped. Null when it is not a list. */
export function portsOf(d: unknown): SerialPort[] | null {
  if (!Array.isArray(d)) return null;
  const out: SerialPort[] = [];
  const seen = new Set<string>();
  for (const v of d.slice(0, maxPorts)) {
    if (!isObj(v) || typeof v.id !== 'string' || typeof v.label !== 'string') continue;
    if (v.id === '' || v.id.length > 256 || v.label === '' || v.label.length > maxLabel || seen.has(v.label)) continue;
    if (v.detail !== undefined && typeof v.detail !== 'string') continue;
    seen.add(v.label);
    out.push({ id: v.id, label: v.label, detail: (v.detail ?? '').slice(0, maxDetail) });
  }
  return out;
}

/** What is remembered for one port, keyed by its label. */
export interface SavedPort {
  settings: SerialSettings;
  /** The tied host's ID, or ''. */
  host: string;
  /** The port's detail when saved, to notice a cable that now leads elsewhere. */
  target: string;
}

/** Saved ports by label (a Map: labels are the server's text). Malformed entries are dropped. */
export type SavedPorts = Map<string, SavedPort>;

/** The prefs of an answer, or null when it is not the expected object. */
export function prefsOf(d: unknown): SavedPorts | null {
  if (!isObj(d) || !isObj(d.ports)) return null;
  const out: SavedPorts = new Map();
  for (const [label, v] of Object.entries(d.ports).slice(0, maxSavedPorts)) {
    if (label === '' || label.length > maxLabel || !isObj(v)) continue;
    const settings = settingsOf(v.settings);
    if (!settings || typeof v.host !== 'string' || v.host.length > 64) continue;
    if (v.target !== undefined && (typeof v.target !== 'string' || v.target.length > maxDetail)) continue;
    out.set(label, { settings, host: v.host, target: typeof v.target === 'string' ? v.target : '' });
  }
  return out;
}

/** 'none': no host tied; 'same': the link is as saved; 'changed': the port's detail differs from what was saved. */
export type TieState = 'none' | 'same' | 'changed';

export function tieState(saved: SavedPort | undefined, port: SerialPort): TieState {
  if (!saved || saved.host === '') return 'none';
  return saved.target === port.detail ? 'same' : 'changed';
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/serial`;

export type PortsResult = { ok: true; ports: SerialPort[] } | { ok: false; unsupported: boolean; message: string };

export const unsupportedText = 'Serial ports are not supported on this platform yet.';

/** Lists the ports; macOS answers 501 "unsupported", which is its own state. */
export async function listPorts(api: Api, ws: string): Promise<PortsResult> {
  const res = await api.send('GET', `${base(ws)}/ports`, undefined, (d): d is SerialPort[] => portsOf(d) !== null);
  if (!res.ok) {
    const unsupported = res.code === 'unsupported' || res.status === 501;
    return { ok: false, unsupported, message: unsupported ? unsupportedText : res.message };
  }
  return { ok: true, ports: portsOf(res.data)! };
}

/** The saved ports; an empty map when nothing was saved. */
export async function getSerialPrefs(api: Api, ws: string): Promise<ApiResult<SavedPorts>> {
  const res = await api.send('GET', `${base(ws)}/prefs`, undefined, (d): d is Obj => prefsOf(d) !== null);
  return res.ok ? { ...res, data: prefsOf(res.data)! } : res;
}

/** Replaces the whole object. */
export function putSerialPrefs(api: Api, ws: string, ports: SavedPorts) {
  return api.send<undefined>('PUT', `${base(ws)}/prefs`, { ports: Object.fromEntries(ports) });
}

/** The WebSocket path of a port's terminal; connect only. The ID is only good until the next list. */
export const serialTerminalPath = (ws: string, portId: string) => `${base(ws)}/${enc(portId)}/terminal`;

/** The query keys the server takes besides cols and rows; anything else is a 400. */
export const serialQueryKeys = socketQueryKeys;

/** The socket's extra query: the line settings, the tied host, and confirm=prod once the host name was typed. */
export function serialQuery(s: SerialSettings, host = '', confirmProd = false): Record<string, string> {
  const q: Record<string, string> = {
    baud: String(s.baud),
    data_bits: String(s.data_bits),
    parity: s.parity,
    stop_bits: String(s.stop_bits),
    flow: s.flow,
  };
  if (host) {
    q.host = host;
    if (confirmProd) q.confirm = 'prod';
  }
  return q;
}

/** What a serial pane keeps: enough to show it and to open it again. */
export interface SerialPane {
  portId: string;
  label: string;
  settings: SerialSettings;
  /** The pane is tied to a host (its hostId). */
  hostTied: boolean;
  /** The host name was typed for this open (only for a prod host). */
  confirmProd: boolean;
  /** The port's detail when the pane opened, to notice a cable that now leads elsewhere at Reconnect. */
  target: string;
}

/** A host a port can be tied to. */
export interface PickHost {
  id: string;
  name: string;
  environment: Environment | null;
}

/** What the picker hands over: the port and settings as chosen, and the prod confirmation as typed. */
export interface SerialChoice {
  port: SerialPort;
  settings: SerialSettings;
  host: PickHost | null;
  /** The tied prod host's name was typed exactly. */
  confirmProd: boolean;
}
