import { describe, expect, it } from 'vitest';
import { checkRange, checkScan, format, parseCidr } from './cidr';

describe('CIDR checks', () => {
  it.each([
    ['10.0.0.0/24', '10.0.0.0/24'],
    ['  192.168.1.128/25 ', '192.168.1.128/25'],
    ['2001:db8::/118', '2001:db8::/118'],
    ['2001:0db8:0:0:0:0:0:0/32', '2001:db8::/32'],
    ['fd00::1:0/112', 'fd00::1:0/112'],
    ['::/128', '::/128'],
    ['64:ff9b::a00:0/120', '64:ff9b::a00:0/120'],
  ])('reads %s as %s', (input, want) => {
    const p = parseCidr(input);
    expect(p.ok && format(p.cidr)).toBe(want);
  });

  it.each([
    'example.com/24',
    '10.0.0.0',
    '10.0.0.0/33',
    '10.0.0.0/024',
    '010.0.0.0/24',
    '10.0.0.0/24,10.0.1.0/24',
    '10.0.0.0-10.0.0.9/24',
    'fe80::%eth0/64',
    '1::2::3/64',
    '1:2:3:4:5:6:7:8:9/64',
    '::ffff:10.0.0.0/120',
  ])('refuses %s', (input) => {
    expect(parseCidr(input).ok).toBe(false);
  });

  it('refuses host bits and names the masked CIDR', () => {
    expect(parseCidr('10.0.0.5/24')).toEqual({ ok: false, reason: expect.stringContaining('Did you mean 10.0.0.0/24?') });
  });

  it('counts addresses like the scanner and bounds the size', () => {
    const allowed = ['10.0.0.0/8', '2001:db8::/32'];
    expect(checkScan('10.1.2.0/24', allowed)).toEqual({ ok: true, cidr: '10.1.2.0/24', count: 254 });
    expect(checkScan('10.1.0.0/22', allowed)).toMatchObject({ ok: true, count: 1022 });
    expect(checkScan('10.1.2.3/32', allowed)).toMatchObject({ ok: true, count: 1 });
    expect(checkScan('10.1.2.0/31', allowed)).toMatchObject({ ok: true, count: 2 });
    expect(checkScan('2001:db8::/118', allowed)).toMatchObject({ ok: true, count: 1024 });
    expect(checkScan('10.0.0.0/21', allowed).ok).toBe(false);
    expect(checkScan('2001:db8::/117', allowed).ok).toBe(false);
  });

  it('wants the whole CIDR inside one allowed range', () => {
    expect(checkScan('10.0.0.0/24', ['10.0.0.0/25', '10.0.0.128/25']).ok).toBe(false);
    expect(checkScan('10.0.0.0/24', ['10.0.0.0/24']).ok).toBe(true);
    expect(checkScan('10.0.0.0/24', ['2001:db8::/32']).ok).toBe(false);
    expect(checkScan('10.0.0.0/24', []).ok).toBe(false);
  });

  it('bounds a range to allow', () => {
    expect(checkRange('10.0.0.0/8')).toEqual({ ok: true, cidr: '10.0.0.0/8' });
    expect(checkRange('0.0.0.0/0').ok).toBe(false);
    expect(checkRange('2001::/16').ok).toBe(false);
    expect(checkRange('2001:db8::/32').ok).toBe(true);
  });
});
