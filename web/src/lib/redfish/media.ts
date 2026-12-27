// Virtual media in the UI (T9.9c): typed calls to the T9.9b routes, and the
// words for them.
//
// Slots are read live from the BMC as the user with power, and each read is
// audited (vmedia.read), so the UI reads them only when asked and once after
// each action; it never polls. The server never sends a token or an image URL
// holding one: a Lumarack image shows as its library name, anything else as
// its URL's host only. Every string that came from a BMC is cleaned again
// here and rendered as text only (T21). A malformed slot or image is dropped.
import { formatWait, type Api, type ApiError, type ApiResult } from '../api';
import { enc } from '../workspace/api';
import { clean, maxName } from './api';

/** One virtual media slot as the BMC shows it. */
export interface MediaSlot {
  id: string;
  /** Only the types Lumarack can mount: CD, DVD, USBStick. */
  mediaTypes: MediaType[];
  inserted: boolean;
  /** The library image's name when Lumarack serves what is mounted. */
  image: string;
  /** The URL's host when something else is mounted. */
  host: string;
}

export type MediaType = 'CD' | 'DVD' | 'USBStick';
const mediaTypes: readonly MediaType[] = ['CD', 'DVD', 'USBStick'];

/** One image of the built-in library. */
export interface LibraryImage {
  name: string;
  size: number;
  modifiedAt: Date | null;
  /** Lower-case hex; empty while it is being computed or when it failed. */
  sha256: string;
  hashFailed: boolean;
}

/** The built-in image library as the insert dialog shows it. */
export interface MediaLibrary {
  /** False when built-in serving is off (always on the desktop app). */
  enabled: boolean;
  /** How the BMC fetches library images: http calls for the warning. */
  scheme: 'https' | 'http';
  images: LibraryImage[];
}

/** The library's file name pattern (T9.9 Decision 2). */
export const imageName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(iso|img)$/;
/** The server's bounds (T9.9b). */
const maxSlots = 8;
const maxImages = 1000;
const maxHost = 253;
export const maxURL = 2048;

/** Token lifetimes the insert dialog offers, in minutes; the server allows 1 min to 24 h. */
export const lifetimes: readonly { minutes: number; label: string }[] = [
  { minutes: 60, label: '1 hour' },
  { minutes: 240, label: '4 hours' },
  { minutes: 480, label: '8 hours' },
  { minutes: 1440, label: '24 hours' },
];
export const defaultLifetime = 240;

/** The brief's own words for plain HTTP (T9.9 Decision 4). */
export const httpWarning = 'Over HTTP, anyone on the management network can replace the image this server boots.';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';

function slotOf(v: unknown): MediaSlot | null {
  if (!isObj(v) || !isStr(v.id) || typeof v.inserted !== 'boolean' || !Array.isArray(v.media_types)) return null;
  const id = clean(v.id, maxName);
  if (id === '') return null;
  const types = (v.media_types as unknown[]).slice(0, 16);
  const image = isStr(v.image) && imageName.test(v.image) ? v.image : '';
  // The server checked the host like an endpoint address; clean it again anyway.
  const host = isStr(v.host) ? clean(v.host, maxHost) : '';
  return { id, mediaTypes: mediaTypes.filter((t) => types.includes(t)), inserted: v.inserted, image, host };
}

function imageOf(v: unknown): LibraryImage | null {
  if (!isObj(v) || !isStr(v.name) || !imageName.test(v.name)) return null;
  if (typeof v.size !== 'number' || !Number.isSafeInteger(v.size) || v.size < 0) return null;
  const at = isStr(v.modified_at) ? new Date(v.modified_at) : null;
  return {
    name: v.name,
    size: v.size,
    modifiedAt: at && !Number.isNaN(at.getTime()) ? at : null,
    sha256: isStr(v.sha256) && /^[0-9a-f]{64}$/.test(v.sha256) ? v.sha256 : '',
    hashFailed: v.hash_failed === true,
  };
}

/** The library answer, or null when malformed. An unknown scheme reads as http, so the warning shows. */
export function libraryOf(v: unknown): MediaLibrary | null {
  if (!isObj(v) || typeof v.enabled !== 'boolean' || !Array.isArray(v.images)) return null;
  const images: LibraryImage[] = [];
  for (const x of (v.images as unknown[]).slice(0, maxImages)) {
    const im = imageOf(x);
    if (im) images.push(im);
  }
  return { enabled: v.enabled, scheme: v.scheme === 'https' ? 'https' : 'http', images: v.enabled ? images : [] };
}

/** The slots answer, or null when malformed. */
export function slotsOf(v: unknown): MediaSlot[] | null {
  if (!isObj(v) || !Array.isArray(v.slots)) return null;
  const out: MediaSlot[] = [];
  // A BMC may list a member twice: keep the first, so IDs stay unique.
  const seen = new Set<string>();
  for (const x of (v.slots as unknown[]).slice(0, maxSlots)) {
    const s = slotOf(x);
    if (s && !seen.has(s.id)) {
      seen.add(s.id);
      out.push(s);
    }
  }
  return out;
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}`;
const mediaPath = (ws: string, host: string, ep: string) =>
  `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/redfish/virtual-media`;

/** The built-in image library (view). */
export async function getLibrary(api: Api, ws: string): Promise<ApiResult<MediaLibrary>> {
  const res = await api.send('GET', `${base(ws)}/virtual-media/images`, undefined, (d): d is unknown => libraryOf(d) !== null);
  return res.ok ? { ...res, data: libraryOf(res.data)! } : res;
}

/** A System's slots, read live from the BMC as the user (power; audited). */
export async function getSlots(api: Api, ws: string, host: string, ep: string, system: string): Promise<ApiResult<MediaSlot[]>> {
  const path = `${mediaPath(ws, host, ep)}?${new URLSearchParams({ system })}`;
  const res = await api.send('GET', path, undefined, (d): d is unknown => slotsOf(d) !== null);
  return res.ok ? { ...res, data: slotsOf(res.data)! } : res;
}

/** What to mount: a library image with its lifetime, or an operator URL. */
export type MediaSource = { image: string; ttlMinutes: number } | { url: string };

export function insertMedia(api: Api, ws: string, host: string, ep: string, system: string, slot: string, src: MediaSource) {
  const body = 'image' in src ? { system, slot, image: src.image, ttl_minutes: src.ttlMinutes } : { system, slot, url: src.url };
  return api.send('POST', `${mediaPath(ws, host, ep)}/insert`, body);
}

export function ejectMedia(api: Api, ws: string, host: string, ep: string, system: string, slot: string) {
  return api.send('POST', `${mediaPath(ws, host, ep)}/eject`, { system, slot });
}

/** Sets the System's next boot, once, to the virtual CD; it does not restart the server. */
export function bootMedia(api: Api, ws: string, host: string, ep: string, system: string, confirm: string) {
  return api.send('POST', `${mediaPath(ws, host, ep)}/boot`, { system, confirm });
}

/**
 * Checks an operator URL as far as the client can, for a helpful message;
 * the server checks it again (T9.9b). Returns the problem, or '' and the
 * scheme.
 */
export function checkURL(raw: string): { error: string; scheme: 'http' | 'https' | '' } {
  const s = raw.trim();
  if (s === '') return { error: 'Enter the image URL.', scheme: '' };
  if (s.length > maxURL) return { error: 'The URL is longer than 2 KiB.', scheme: '' };
  // Printable ASCII only, as the server requires.
  if (!/^[\x21-\x7e]+$/.test(s)) return { error: 'The URL may hold only printable ASCII characters, without spaces.', scheme: '' };
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return { error: 'This is not a URL.', scheme: '' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { error: 'The URL must start with http:// or https://.', scheme: '' };
  if (u.username !== '' || u.password !== '' || /^[a-z]+:\/\/[^/?#]*@/i.test(s))
    return { error: 'The URL must not hold a user name or password.', scheme: '' };
  if (s.includes('#')) return { error: 'The URL must not hold a fragment (#).', scheme: '' };
  if (u.hostname === '') return { error: 'The URL needs a host.', scheme: '' };
  return { error: '', scheme: u.protocol === 'https:' ? 'https' : 'http' };
}

/** Whether a slot can take the image: a disk image (.img) needs USBStick, anything else CD or DVD. */
export function slotTakes(slot: MediaSlot, name: string): boolean {
  if (/\.img$/i.test(name)) return slot.mediaTypes.includes('USBStick');
  return slot.mediaTypes.includes('CD') || slot.mediaTypes.includes('DVD');
}

/** The image name an operator URL's path ends in, for the slot check; '' when none. */
export function urlFileName(raw: string): string {
  try {
    const path = new URL(raw.trim()).pathname;
    return path.slice(path.lastIndexOf('/') + 1);
  } catch {
    return '';
  }
}

/** "4.2 GB" */
export function sizeText(bytes: number): string {
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB'];
  let n = bytes;
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return i === 0 ? `${n} bytes` : `${n.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[i]}`;
}

/** What is mounted in a slot, in words; never a URL. */
export function mountedText(s: MediaSlot): string {
  if (!s.inserted) return 'Empty';
  if (s.image) return s.image;
  if (s.host) return `An image from ${s.host}`;
  return 'An image Lumarack cannot name';
}

const codeText: Record<string, string> = {
  actions_off: 'Virtual media is off for this host. A workspace admin can turn it on.',
  busy: 'Another action is running on this BMC. Wait for it to finish.',
  rate_limited: 'Too many virtual media actions. Wait a few seconds and try again.',
  confirm: 'The host is in prod: type its name exactly to confirm.',
  sealed: 'The vault is sealed. An admin must unseal it first.',
  closing: 'The server is shutting down. Try again once it is back.',
  no_library: 'Built-in image serving is off on this server. Mount by URL instead.',
  no_image: 'The image is no longer in the library. Choose another.',
  address: "This BMC's address cannot be served an image. Mount by URL instead.",
  too_many: 'Too many images are mounted. Eject one first.',
  not_offered: 'The BMC does not offer this slot, media type or action.',
  inserted: 'The slot already holds media. Eject it first.',
  pin_unconfirmed: "The BMC's certificate is not confirmed. Confirm it in the endpoint's certificate section first.",
  no_profile: 'This host has no usable BMC credential profile. An admin must assign one.',
  auth_failed: "The BMC refused the stored credential. An admin must fix the host's BMC profile.",
  refused: 'The BMC refused the virtual media action.',
  unreachable: 'The BMC could not be reached or answered badly.',
};

/**
 * Our own text for a refused virtual media call. Never the server's or the
 * BMC's words: only constant texts chosen by the code or the status.
 */
export function mediaErrorText(err: ApiError): string {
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
      return 'The server did not accept this. Check the slot, the image or URL, and the lifetime.';
    case 401:
      return 'Your session has ended. Log in again.';
    case 403:
      return 'You do not have permission to use virtual media in this workspace.';
    case 404:
      return 'This endpoint no longer exists. Reload the host.';
  }
  return 'The virtual media action failed. Try again later.';
}
