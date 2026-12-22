// A small QR code encoder (ISO/IEC 18004) for the authenticator setup code
// (T1.8b): byte mode, error correction level M, versions 1 to 15, which is
// far more than an otpauth URI needs. The secret it encodes stays in this
// page: nothing is sent, stored or logged, and no library is added.

/** A square of modules; true is dark. */
export type Matrix = boolean[][];

/** Per version 1..15 at level M: EC codewords per block, and data codewords of each block. */
const blocksM: { ecc: number; data: number[] }[] = [
  { ecc: 10, data: [16] },
  { ecc: 16, data: [28] },
  { ecc: 26, data: [44] },
  { ecc: 18, data: [32, 32] },
  { ecc: 24, data: [43, 43] },
  { ecc: 16, data: [27, 27, 27, 27] },
  { ecc: 18, data: [31, 31, 31, 31] },
  { ecc: 22, data: [38, 38, 39, 39] },
  { ecc: 22, data: [36, 36, 36, 37, 37] },
  { ecc: 26, data: [43, 43, 43, 43, 44] },
  { ecc: 30, data: [50, 51, 51, 51, 51] },
  { ecc: 22, data: [36, 36, 36, 36, 36, 36, 37, 37] },
  { ecc: 22, data: [37, 37, 37, 37, 37, 37, 37, 37, 38] },
  { ecc: 24, data: [40, 40, 40, 40, 41, 41, 41, 41, 41] },
  { ecc: 24, data: [41, 41, 41, 41, 41, 42, 42, 42, 42, 42] },
];

/** Alignment pattern centre coordinates per version 1..15. */
const alignment: number[][] = [
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
];

export const maxVersion = blocksM.length;

// GF(256) with the QR polynomial x^8+x^4+x^3+x^2+1 (0x11d).
const exp = new Uint8Array(512);
const log = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  exp[i] = exp[i + 255] = x;
  log[x] = i;
  x <<= 1;
  if (x & 0x100) x ^= 0x11d;
}
const mul = (a: number, b: number) => (a === 0 || b === 0 ? 0 : exp[log[a] + log[b]]);

/** The Reed-Solomon error correction codewords of data. */
export function reedSolomon(data: readonly number[], count: number): number[] {
  // Generator: the product of (x - a^i), highest power first.
  let gen = [1];
  for (let i = 0; i < count; i++) {
    const next = new Array<number>(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= mul(gen[j], exp[i]);
    }
    gen = next;
  }
  const rest = new Array<number>(count).fill(0);
  for (const byte of data) {
    const factor = byte ^ rest.shift()!;
    rest.push(0);
    for (let j = 0; j < count; j++) rest[j] ^= mul(gen[j + 1], factor);
  }
  return rest;
}

/** BCH remainder used by the format and version information. */
function bch(value: number, generator: number, bits: number): number {
  let rest = value;
  for (let i = 0; i < bits; i++) rest = (rest << 1) ^ ((rest >> (bits - 1)) * generator);
  return (value << bits) | rest;
}

/** The 15 format bits of level M with a mask. */
export const formatBits = (mask: number) => bch(mask, 0x537, 10) ^ 0x5412;
/** The 18 version bits, for version 7 and up. */
export const versionBits = (version: number) => bch(version, 0x1f25, 12);

const masks: ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** The smallest version that holds length bytes, or null. */
function versionFor(length: number): number | null {
  for (let v = 1; v <= maxVersion; v++) {
    const capacity = blocksM[v - 1].data.reduce((a, b) => a + b, 0);
    // Mode (4 bits) and count (8 bits, 16 from version 10).
    if (4 + (v < 10 ? 8 : 16) + 8 * length <= capacity * 8) return v;
  }
  return null;
}

/** The interleaved data and error correction codewords. */
export function codewords(bytes: Uint8Array, version: number): number[] {
  const { ecc, data } = blocksM[version - 1];
  const capacity = data.reduce((a, b) => a + b, 0);
  const bits: number[] = [];
  const push = (value: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((value >> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, version < 10 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, capacity * 8 - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);
  const out: number[] = [];
  for (let i = 0; i < bits.length; i += 8) out.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  for (let pad = 0xec; out.length < capacity; pad ^= 0xec ^ 0x11) out.push(pad);

  let at = 0;
  const blocks = data.map((n) => out.slice(at, (at += n)));
  const checks = blocks.map((b) => reedSolomon(b, ecc));
  const all: number[] = [];
  for (let i = 0; i < Math.max(...data); i++) for (const b of blocks) if (i < b.length) all.push(b[i]);
  for (let i = 0; i < ecc; i++) for (const c of checks) all.push(c[i]);
  return all;
}

interface Grid {
  size: number;
  dark: Matrix;
  /** Function patterns and reserved areas, which carry no data and are not masked. */
  fixed: Matrix;
}

function square(size: number): Matrix {
  return Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
}

/** The function patterns of a version, with the format area reserved. */
export function patterns(version: number): Grid {
  const size = version * 4 + 17;
  const g: Grid = { size, dark: square(size), fixed: square(size) };
  const set = (x: number, y: number, dark: boolean) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    g.dark[y][x] = dark;
    g.fixed[y][x] = true;
  };
  // Timing.
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  // Finders with their separators.
  for (const [cx, cy] of [
    [3, 3],
    [size - 4, 3],
    [3, size - 4],
  ]) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const d = Math.max(Math.abs(dx), Math.abs(dy));
        set(cx + dx, cy + dy, d !== 2 && d !== 4);
      }
    }
  }
  // Alignment patterns, except over the finders.
  const at = alignment[version - 1];
  const last = at.length - 1;
  at.forEach((cy, j) =>
    at.forEach((cx, i) => {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }),
  );
  // Format areas, filled per mask later, and the dark module.
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      set(8, i, false);
      set(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    set(size - 1 - i, 8, false);
    set(8, size - 1 - i, false);
  }
  set(8, size - 8, true);
  if (version >= 7) {
    const bits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, dark);
      set(b, a, dark);
    }
  }
  return g;
}

/** The data modules of a grid in placement order. */
export function dataPositions(g: Grid): [number, number][] {
  const out: [number, number][] = [];
  let upward = true;
  for (let right = g.size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // the vertical timing column
    for (let i = 0; i < g.size; i++) {
      const y = upward ? g.size - 1 - i : i;
      for (const x of [right, right - 1]) if (!g.fixed[y][x]) out.push([x, y]);
    }
    upward = !upward;
  }
  return out;
}

function drawFormat(dark: Matrix, mask: number) {
  const size = dark.length;
  const bits = formatBits(mask);
  const bit = (i: number) => ((bits >> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) dark[i][8] = bit(i);
  dark[7][8] = bit(6);
  dark[8][8] = bit(7);
  dark[8][7] = bit(8);
  for (let i = 9; i < 15; i++) dark[8][14 - i] = bit(i);
  for (let i = 0; i < 8; i++) dark[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i++) dark[size - 15 + i][8] = bit(i);
}

/** The standard's four penalty rules; the mask with the least is used. */
function penalty(m: Matrix): number {
  const size = m.length;
  let score = 0;
  let darkCount = 0;
  const finder = [true, false, true, true, true, false, true];
  for (const at of [(i: number, j: number) => m[i][j], (i: number, j: number) => m[j][i]]) {
    for (let i = 0; i < size; i++) {
      let run = 1;
      for (let j = 1; j < size; j++) {
        if (at(i, j) === at(i, j - 1)) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score++;
        } else run = 1;
      }
      const light = (from: number) => [0, 1, 2, 3].every((k) => from + k < 0 || from + k >= size || !at(i, from + k));
      for (let j = 0; j + 7 <= size; j++) {
        if (finder.every((v, k) => at(i, j + k) === v) && (light(j - 4) || light(j + 7))) score += 40;
      }
    }
  }
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (m[y][x]) darkCount++;
      if (x + 1 < size && y + 1 < size && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) score += 3;
    }
  }
  return score + 10 * Math.floor(Math.abs((darkCount * 100) / (size * size) - 50) / 5);
}

/** The QR code of text (as UTF-8 bytes), or null when it is too long. */
export function encodeQR(text: string): Matrix | null {
  const bytes = new TextEncoder().encode(text);
  const version = versionFor(bytes.length);
  if (version === null) return null;
  const g = patterns(version);
  const words = codewords(bytes, version);
  dataPositions(g).forEach(([x, y], i) => {
    // Modules past the last codeword are the remainder bits, light.
    g.dark[y][x] = i < words.length * 8 && ((words[i >> 3] >> (7 - (i & 7))) & 1) === 1;
  });
  let best: Matrix | null = null;
  let bestScore = Infinity;
  masks.forEach((masked, mask) => {
    const m = g.dark.map((row, y) => row.map((v, x) => (!g.fixed[y][x] && masked(x, y) ? !v : v)));
    drawFormat(m, mask);
    const score = penalty(m);
    if (score < bestScore) [best, bestScore] = [m, score];
  });
  return best;
}
