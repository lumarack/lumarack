import { describe, expect, it } from 'vitest';
import { codewords, dataPositions, encodeQR, formatBits, maxVersion, patterns, reedSolomon, versionBits, type Matrix } from './qr';

const hex = (s: string) => s.split(' ').map((h) => parseInt(h, 16));
const bin = (n: number, width: number) => n.toString(2).padStart(width, '0');

describe('published vectors', () => {
  it('computes the error correction of the ISO/IEC 18004 example (1-M, "01234567")', () => {
    const data = hex('10 20 0c 56 61 80 ec 11 ec 11 ec 11 ec 11 ec 11');
    expect(reedSolomon(data, 10)).toEqual(hex('a5 24 d4 c1 ed 36 c7 87 2c 55'));
  });

  it('gives the standard format strings of level M', () => {
    const want = [
      '101010000010010',
      '101000100100101',
      '101111001111100',
      '101101101001011',
      '100010111111001',
      '100000011001110',
      '100111110010111',
      '100101010100000',
    ];
    expect(want.map((_, mask) => bin(formatBits(mask), 15))).toEqual(want);
  });

  it('gives the standard version strings', () => {
    expect(bin(versionBits(7), 18)).toBe('000111110010010100');
    expect(bin(versionBits(10), 18)).toBe('001010010011010011');
    expect(bin(versionBits(15), 18)).toBe('001111100100101000');
  });

  it('leaves the standard number of data modules in each version', () => {
    // ISO/IEC 18004 table 1: codewords times 8 plus the remainder bits.
    const words = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466, 532, 581, 655];
    const remainder = [0, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 3, 3];
    for (let v = 1; v <= maxVersion; v++) {
      expect(dataPositions(patterns(v)).length, `version ${v}`).toBe(words[v - 1] * 8 + remainder[v - 1]);
      expect(codewords(new Uint8Array(1), v).length, `codewords of version ${v}`).toBe(words[v - 1]);
    }
  });
});

// A reader for the encoder's own output: it takes the mask from the format
// bits, unmasks, deinterleaves and reads the byte segment, checking every
// block against its error correction.
function decode(m: Matrix): string {
  const version = (m.length - 17) / 4;
  const g = patterns(version);
  let format = 0;
  const at: [number, number][] = [
    ...[0, 1, 2, 3, 4, 5].map((i): [number, number] => [8, i]),
    [8, 7],
    [8, 8],
    [7, 8],
    ...[9, 10, 11, 12, 13, 14].map((i): [number, number] => [14 - i, 8]),
  ];
  at.forEach(([x, y], i) => (format |= Number(m[y][x]) << i));
  const mask = [0, 1, 2, 3, 4, 5, 6, 7].find((k) => formatBits(k) === format)!;
  expect(mask).toBeDefined();
  const masked = [
    (x: number, y: number) => (x + y) % 2 === 0,
    (_: number, y: number) => y % 2 === 0,
    (x: number) => x % 3 === 0,
    (x: number, y: number) => (x + y) % 3 === 0,
    (x: number, y: number) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x: number, y: number) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x: number, y: number) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
    (x: number, y: number) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ][mask];
  const bits = dataPositions(g).map(([x, y]) => Number(m[y][x] !== masked(x, y)));
  const words: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) words.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));

  const table: [number, number[]][] = [
    [10, [16]],
    [16, [28]],
    [26, [44]],
    [18, [32, 32]],
    [24, [43, 43]],
    [16, [27, 27, 27, 27]],
    [18, [31, 31, 31, 31]],
    [22, [38, 38, 39, 39]],
    [22, [36, 36, 36, 37, 37]],
    [26, [43, 43, 43, 43, 44]],
  ];
  const [ecc, sizes] = table[version - 1];
  const blocks = sizes.map(() => [] as number[]);
  const checks = sizes.map(() => [] as number[]);
  let next = 0;
  for (let i = 0; i < Math.max(...sizes); i++) sizes.forEach((n, b) => i < n && blocks[b].push(words[next++]));
  for (let i = 0; i < ecc; i++) checks.forEach((c) => c.push(words[next++]));
  blocks.forEach((b, i) => expect(reedSolomon(b, ecc)).toEqual(checks[i]));

  const stream = blocks.flat().map((w) => bin(w, 8)).join('');
  expect(stream.slice(0, 4)).toBe('0100');
  const countBits = version < 10 ? 8 : 16;
  const length = parseInt(stream.slice(4, 4 + countBits), 2);
  const bytes = Array.from({ length }, (_, i) => parseInt(stream.slice(4 + countBits + i * 8, 12 + countBits + i * 8), 2));
  return new TextDecoder().decode(new Uint8Array(bytes));
}

describe('encoding', () => {
  const uri = (user: string) =>
    `otpauth://totp/Lumarack:${user}?algorithm=SHA1&digits=6&issuer=Lumarack&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`;

  it.each(['a', 'root-admin', 'x'.repeat(64), 'h'])('reads back an otpauth URI of %s', (user) => {
    const m = encodeQR(uri(user))!;
    expect(decode(m)).toBe(uri(user));
  });

  it('reads back texts across the versions', () => {
    for (let n = 1; n <= 200; n += 7) {
      const text = 'é'.repeat(n % 5) + 'q'.repeat(n);
      expect(decode(encodeQR(text)!)).toBe(text);
    }
  });

  it('draws the three finder patterns and the dark module', () => {
    const m = encodeQR('lumarack')!;
    const size = m.length;
    for (const [x, y] of [
      [0, 0],
      [size - 7, 0],
      [0, size - 7],
    ]) {
      const rows = [0, 1, 2, 3, 4, 5, 6].map((dy) => [0, 1, 2, 3, 4, 5, 6].map((dx) => (m[y + dy][x + dx] ? '#' : '.')).join(''));
      expect(rows).toEqual(['#######', '#.....#', '#.###.#', '#.###.#', '#.###.#', '#.....#', '#######']);
    }
    expect(m[size - 8][8]).toBe(true);
  });

  it('refuses a text too long for the largest version', () => {
    expect(encodeQR('a'.repeat(500))).toBeNull();
  });
});
