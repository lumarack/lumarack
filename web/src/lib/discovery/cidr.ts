// Client-side checks of a discovery CIDR that mirror the server's (T5.3
// Decision 3): one canonical CIDR, at most 1,024 addresses, inside one
// allowed range. They only explain a refusal early; the server decides.

/** Addresses a scan covers at most. */
export const maxAddresses = 1024;

export interface Cidr {
  v6: boolean;
  /** The first address as a number: 32 bits for IPv4, 128 for IPv6. */
  addr: bigint;
  bits: number;
}

function parseV4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    // Like Go's netip: decimal only, no leading zeros.
    if (!/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(p);
  }
  return n;
}

function parseV6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (h: string): bigint[] | null => {
    if (h === '') return [];
    const out: bigint[] = [];
    const items = h.split(':');
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      if (i === items.length - 1 && it.includes('.')) {
        const v4 = parseV4(it);
        if (v4 === null) return null;
        out.push(v4 >> 16n, v4 & 0xffffn);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(it)) out.push(BigInt(`0x${it}`));
      else return null;
    }
    return out;
  };
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  if (!head || !tail) return null;
  const fill = 8 - head.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const all = [...head, ...Array<bigint>(halves.length === 2 ? fill : 0).fill(0n), ...tail];
  return all.reduce((n, g) => (n << 16n) | g, 0n);
}

const width = (v6: boolean) => (v6 ? 128 : 32);
const hostMask = (c: { v6: boolean; bits: number }) => (1n << BigInt(width(c.v6) - c.bits)) - 1n;

export type Parsed = { ok: true; cidr: Cidr } | { ok: false; reason: string };

const shape = 'Enter one CIDR such as 10.0.0.0/24.';

/** Parses one canonical CIDR: no names, lists, zones, mapped IPv4 or host bits. */
export function parseCidr(input: string): Parsed {
  const m = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(input.trim());
  if (!m) return { ok: false, reason: shape };
  const v6 = m[1].includes(':');
  const addr = v6 ? parseV6(m[1]) : parseV4(m[1]);
  const bits = Number(m[2]);
  if (addr === null || bits > width(v6)) return { ok: false, reason: shape };
  // Go's netip refuses ::ffff:a.b.c.d prefixes here (Is4In6).
  if (v6 && addr >> 32n === 0xffffn) return { ok: false, reason: 'Enter an IPv4 range in IPv4 form.' };
  const cidr = { v6, addr, bits };
  const masked = addr & ~hostMask(cidr);
  if (masked !== addr) {
    return { ok: false, reason: `That address has host bits set. Did you mean ${format({ ...cidr, addr: masked })}?` };
  }
  return { ok: true, cidr };
}

/** A CIDR in the form the server prints. */
export function format(c: Cidr): string {
  if (!c.v6) {
    const o = [24n, 16n, 8n, 0n].map((s) => String((c.addr >> s) & 0xffn));
    return `${o.join('.')}/${c.bits}`;
  }
  const g = Array.from({ length: 8 }, (_, i) => Number((c.addr >> BigInt(112 - 16 * i)) & 0xffffn));
  // The longest run of two or more zero groups becomes ::, as RFC 5952 says.
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) [best, bestLen] = [i, j - i];
    i = j === i ? i + 1 : j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(':');
  const text = best < 0 ? hex(g) : `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
  return `${text}/${c.bits}`;
}

/** Addresses a scan of c dials: IPv4 /30 and shorter skip their network and broadcast addresses. */
export function addressCount(c: Cidr): bigint {
  const n = hostMask(c) + 1n;
  return !c.v6 && c.bits <= 30 ? n - 2n : n;
}

/** Whether inner lies entirely inside outer. */
export function contains(outer: Cidr, inner: Cidr): boolean {
  return outer.v6 === inner.v6 && outer.bits <= inner.bits && (inner.addr & ~hostMask(outer)) === outer.addr;
}

export type ScanCheck = { ok: true; cidr: string; count: number } | { ok: false; reason: string };

/** Checks a scan input against the size bound and the allowed ranges. */
export function checkScan(input: string, allowed: readonly string[]): ScanCheck {
  const p = parseCidr(input);
  if (!p.ok) return p;
  const count = addressCount(p.cidr);
  if (count > BigInt(maxAddresses)) {
    return { ok: false, reason: 'A scan covers at most 1,024 addresses: an IPv4 /22 or an IPv6 /118 or longer.' };
  }
  const ranges = allowed.map(parseCidr).flatMap((r) => (r.ok ? [r.cidr] : []));
  if (!ranges.some((r) => contains(r, p.cidr))) {
    return { ok: false, reason: 'The range is not inside one range allowed for discovery.' };
  }
  if (count < 1n) return { ok: false, reason: 'The range holds no address that may be scanned.' };
  return { ok: true, cidr: format(p.cidr), count: Number(count) };
}

/** Checks a range an admin allows: IPv4 /8 to /32 or IPv6 /32 to /128. */
export function checkRange(input: string): { ok: true; cidr: string } | { ok: false; reason: string } {
  const p = parseCidr(input);
  if (!p.ok) return p;
  if (p.cidr.bits < (p.cidr.v6 ? 32 : 8)) return { ok: false, reason: 'A range is at most an IPv4 /8 or an IPv6 /32.' };
  return { ok: true, cidr: format(p.cidr) };
}
