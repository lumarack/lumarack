import { describe, expect, it } from 'vitest';
import { byHostName } from './sort';

describe('byHostName', () => {
  it('puts names first, then addresses by number, IPv4 before IPv6', () => {
    const want = ['10.0.0.300', 'Alpha', 'beta', 'web-10', 'web-2', '9.9.9.9', '10.0.0.2', '10.0.0.10', '192.0.2.1', '::1', '2001:db8::2', '2001:DB8::10'];
    expect(want.toReversed().sort(byHostName)).toEqual(want);
  });
});
