import { describe, expect, it } from 'vitest';
import { byteLength, destructiveLines, escapeControls, firstLines, highlight, lineCount } from './text';

describe('escapeControls', () => {
  it('writes ANSI, bidi, zero-width and other controls as escapes', () => {
    expect(escapeControls('\x1b[31mred\x1b[0m')).toBe('\\x1b[31mred\\x1b[0m');
    expect(escapeControls('a‮b​c⁦d')).toBe('a\\u{202e}b\\u{200b}c\\u{2066}d');
    expect(escapeControls('\0\x07\x7f\x9b')).toBe('\\x00\\x07\\x7f\\x9b');
    expect(escapeControls('a b')).toBe('a\\u{2028}b');
  });

  it('keeps newlines and tabs, reads CRLF as a newline and escapes a lone CR', () => {
    expect(escapeControls('a\tb\r\nc\n')).toBe('a\tb\nc\n');
    expect(escapeControls('secret\rhidden')).toBe('secret\\rhidden');
  });

  it('leaves markup and ordinary text alone: it is shown as text, never parsed', () => {
    const html = '<img src=x onerror=alert(1)> & ünïcode 日本';
    expect(escapeControls(html)).toBe(html);
  });
});

describe('firstLines', () => {
  it('answers the first lines, escaped and cut', () => {
    expect(firstLines('one\ntwo\x1b\nthree\nfour\n')).toEqual(['one', 'two\\x1b', 'three']);
    expect(firstLines('x'.repeat(500))[0]).toHaveLength(161);
    expect(firstLines('')).toEqual([]);
  });
});

describe('destructive patterns', () => {
  it.each([
    ['rm -rf /tmp/x', true],
    ['rm -fr x', true],
    ['rm --recursive x', true],
    ['sudo -n reboot', true],
    ['mkfs.ext4 /dev/sdb1', true],
    ['dd if=/dev/zero of=x', true],
    ['echo x > /dev/sda', true],
    ['DROP TABLE users;', true],
    [':(){ :|:& };:', true],
    ['git add .', false],
    ['uptime', false],
    ['rm file', false],
    ['add device', false],
  ])('%s matches: %s', (cmd, hit) => {
    expect(destructiveLines(cmd).length > 0).toBe(hit);
  });

  it('highlights only the matching part, not the dd pattern’s leading character', () => {
    expect(highlight('ls; dd if=x')).toEqual([
      { text: 'ls; ', hit: false },
      { text: 'dd ', hit: true },
      { text: 'if=x', hit: false },
    ]);
    expect(destructiveLines('uptime\nsudo -n shutdown -h now').map((l) => l.line)).toEqual([2]);
  });
});

describe('size', () => {
  it('counts UTF-8 bytes and lines as the server does', () => {
    expect(byteLength('é')).toBe(2);
    expect(lineCount('')).toBe(0);
    expect(lineCount('a\nb')).toBe(2);
  });
});
