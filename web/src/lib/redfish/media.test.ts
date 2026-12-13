// Virtual media parsing, checks and words (T9.9c).
import { describe, expect, it } from 'vitest';
import { checkURL, libraryOf, mediaErrorText, mountedText, sizeText, slotsOf, slotTakes, urlFileName, type MediaSlot } from './media';

const token = 'A'.repeat(43);

describe('slotsOf', () => {
  it('keeps known media types, cleans BMC text and drops malformed slots', () => {
    const got = slotsOf({
      slots: [
        { id: 'CD‮1', media_types: ['CD', 'DVD', 'Floppy'], inserted: true, image: 'debian-12.iso', token_id: 't1' },
        { id: 'RemovableDisk', media_types: ['USBStick'], inserted: false },
        { id: 5, media_types: [], inserted: false },
        { id: 'x', inserted: false },
        { id: '​', media_types: ['CD'], inserted: false },
      ],
    });
    expect(got).toEqual([
      { id: 'CD1', mediaTypes: ['CD', 'DVD'], inserted: true, image: 'debian-12.iso', host: '' },
      { id: 'RemovableDisk', mediaTypes: ['USBStick'], inserted: false, image: '', host: '' },
    ]);
  });

  it('never keeps a URL or token, even if a server sent one', () => {
    const got = slotsOf({
      slots: [
        { id: 'CD', media_types: ['CD'], inserted: true, image: `https://10.0.0.1:8443/vm/${token}/debian-12.iso`, url: 'https://x/vm/t' },
      ],
    })!;
    expect(got[0].image).toBe('');
    expect(JSON.stringify(got)).not.toContain(token);
    expect(JSON.stringify(got)).not.toContain('/vm/');
  });

  it('drops a slot whose ID repeats', () => {
    const got = slotsOf({
      slots: [
        { id: 'CD', media_types: ['CD'], inserted: false },
        { id: 'CD', media_types: ['CD'], inserted: true, image: 'a.iso' },
      ],
    })!;
    expect(got).toHaveLength(1);
    expect(got[0].inserted).toBe(false);
  });

  it('reads at most 8 slots and refuses a malformed answer', () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ id: `S${i}`, media_types: ['CD'], inserted: false }));
    expect(slotsOf({ slots: many })).toHaveLength(8);
    expect(slotsOf({})).toBeNull();
    expect(slotsOf([])).toBeNull();
  });
});

describe('libraryOf', () => {
  const img = (over: Record<string, unknown> = {}) => ({ name: 'debian-12.iso', size: 650_000_000, modified_at: '2026-12-01T10:00:00Z', sha256: 'a'.repeat(64), ...over });

  it('keeps well-formed images and drops the rest', () => {
    const got = libraryOf({
      enabled: true,
      scheme: 'https',
      images: [img(), img({ name: '../etc/passwd' }), img({ name: 'x.iso', size: -1 }), img({ name: 'y.img', sha256: 'XYZ' })],
    })!;
    expect(got.scheme).toBe('https');
    expect(got.images.map((i) => i.name)).toEqual(['debian-12.iso', 'y.img']);
    expect(got.images[1].sha256).toBe('');
  });

  it('reads an unknown scheme as http, so the warning shows', () => {
    expect(libraryOf({ enabled: true, scheme: 'ftp', images: [] })!.scheme).toBe('http');
  });

  it('lists nothing when serving is off', () => {
    expect(libraryOf({ enabled: false, scheme: '', images: [img()] })!.images).toEqual([]);
    expect(libraryOf({ enabled: true })).toBeNull();
  });
});

describe('checkURL', () => {
  it.each([
    ['https://mirror.example.com/debian-12.iso', '', 'https'],
    ['http://10.0.0.9/images/rescue.iso?sig=abc', '', 'http'],
    ['', 'Enter the image URL.', ''],
    ['ftp://mirror.example.com/x.iso', 'The URL must start with http:// or https://.', ''],
    ['https://user:pw@mirror.example.com/x.iso', 'The URL must not hold a user name or password.', ''],
    ['https://user@mirror.example.com/x.iso', 'The URL must not hold a user name or password.', ''],
    ['https://mirror.example.com/x.iso#frag', 'The URL must not hold a fragment (#).', ''],
    ['https://mirror.example.com/a b.iso', 'The URL may hold only printable ASCII characters, without spaces.', ''],
    ['not a url', 'The URL may hold only printable ASCII characters, without spaces.', ''],
    ['nourl', 'This is not a URL.', ''],
    [`https://example.com/${'a'.repeat(2048)}`, 'The URL is longer than 2 KiB.', ''],
  ])('%s', (url, error, scheme) => {
    expect(checkURL(url)).toEqual({ error, scheme });
  });
});

describe('slots and words', () => {
  const slot = (types: MediaSlot['mediaTypes'], over: Partial<MediaSlot> = {}): MediaSlot => ({ id: 'CD', mediaTypes: types, inserted: false, image: '', host: '', ...over });

  it('fits ISOs to CD or DVD and disk images to USB', () => {
    expect(slotTakes(slot(['CD']), 'a.iso')).toBe(true);
    expect(slotTakes(slot(['USBStick']), 'a.iso')).toBe(false);
    expect(slotTakes(slot(['USBStick']), 'a.IMG')).toBe(true);
    expect(slotTakes(slot(['DVD']), 'a.img')).toBe(false);
    expect(urlFileName('https://h/x/y/rescue.img?sig=1')).toBe('rescue.img');
  });

  it('says what is mounted without a URL', () => {
    expect(mountedText(slot(['CD']))).toBe('Empty');
    expect(mountedText(slot(['CD'], { inserted: true, image: 'a.iso' }))).toBe('a.iso');
    expect(mountedText(slot(['CD'], { inserted: true, host: 'mirror.example.com' }))).toBe('An image from mirror.example.com');
    expect(mountedText(slot(['CD'], { inserted: true }))).toBe('An image Lumarack cannot name');
    expect(sizeText(650_000_000)).toMatch(/^650 MB$/);
    expect(sizeText(12)).toBe('12 bytes');
  });

  it('uses only its own words for errors', () => {
    const msg = '<b>BMC said</b>';
    expect(mediaErrorText({ kind: 'error', status: 409, message: msg, code: 'inserted' })).toBe('The slot already holds media. Eject it first.');
    expect(mediaErrorText({ kind: 'error', status: 409, message: msg, code: 'constructor' })).toBe('The virtual media action failed. Try again later.');
    expect(mediaErrorText({ kind: 'error', status: 403, message: msg })).toMatch(/permission/);
    expect(mediaErrorText({ kind: 'throttled', status: 429, message: msg, retryAfter: 5 })).toMatch(/^Too many virtual media actions/);
  });
});
