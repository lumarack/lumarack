import { describe, expect, it } from 'vitest';
import { macroOf, prefsOf } from './api';
import { bodyProblem, diffLines, expand, looksSecret, paramProblem, paramsFor, placeholders, shortcutOf, shortcutProblem, valueProblem } from './macro';

const key = (code: string, k: string, more: Partial<KeyboardEventInit> = {}) =>
  new KeyboardEvent('keydown', { code, key: k, ctrlKey: true, altKey: true, ...more });

describe('macro rules', () => {
  it('finds placeholders once, in order, and leaves templates as text', () => {
    expect(placeholders('systemctl {{action}} {{service}} && journalctl -u {{service}}')).toEqual(['action', 'service']);
    expect(placeholders(`docker ps --format '{{.Names}} {{ json . }} {{Upper}}'`)).toEqual([]);
    expect(placeholders(`{{${'a'.repeat(33)}}}`)).toBeNull();
  });

  it('expands literally, in one pass, without quoting', () => {
    const body = 'echo {{a}} {{b}}';
    expect(expand(body, { a: '$(id); {{b}}', b: "'x'" })).toBe(`echo $(id); {{b}} 'x'`);
    expect(expand('{{a}}{{a}}', { a: 'z' })).toBe('zz');
  });

  it('refuses newline and control values', () => {
    expect(valueProblem('nginx')).toBe('');
    expect(valueProblem('nginx\nreboot')).toMatch(/one line/);
    expect(valueProblem('a\rb')).toMatch(/one line/);
    expect(valueProblem('a\x1bb')).toMatch(/control/);
    expect(valueProblem('a‮b')).toMatch(/control/);
    expect(valueProblem('x'.repeat(257))).toMatch(/256/);
  });

  it('checks bodies as the server does', () => {
    expect(bodyProblem('uptime')).toBe('');
    expect(bodyProblem('ls\n')).not.toBe('');
    expect(bodyProblem(Array(21).fill('ls').join('\n'))).toMatch(/20 lines/);
    expect(bodyProblem('a'.repeat(4097))).toMatch(/4096/);
    expect(bodyProblem('ls\tx')).toMatch(/tab/);
    expect(bodyProblem('ls\x1b[201~')).toMatch(/control/);
    expect(bodyProblem('r​m -rf /')).toMatch(/invisible/);
    const nine = Array.from({ length: 9 }, (_, i) => `{{p${i}}}`).join(' ');
    expect(bodyProblem(nine)).toMatch(/8 parameters/);
  });

  it('checks parameters and keeps them in the body order', () => {
    expect(paramProblem({ name: 'a', default: 'z', choices: ['x'], description: '' })).toMatch(/one of the choices/);
    expect(paramProblem({ name: 'a', default: '', choices: ['x', 'x'], description: '' })).toMatch(/twice/);
    const known = [{ name: 'b', default: 'kept', choices: [], description: '' }];
    expect(paramsFor('{{a}} {{b}}', known).map((p) => [p.name, p.default])).toEqual([
      ['a', ''],
      ['b', 'kept'],
    ]);
  });

  it('warns about bodies that look like they hold secrets', () => {
    for (const s of ['mysql -uroot -pS3cret', 'curl https://u:pw@host/x', 'export PASSWORD=hunter2', 'sshpass -p x ssh h', 'x --password hunter2'])
      expect(looksSecret(s), s).toBe(true);
    for (const s of ['find / -print', 'mkdir -p /tmp/x', 'systemctl restart {{service}}', 'ls -perm'])
      expect(looksSecret(s), s).toBe(false);
  });

  it('diffs lines', () => {
    expect(diffLines('a\nb\nc', 'a\nx\nc')).toEqual([
      { kind: 'same', text: 'a' },
      { kind: 'del', text: 'b' },
      { kind: 'add', text: 'x' },
      { kind: 'same', text: 'c' },
    ]);
  });

  it('reads Ctrl+Alt shortcuts, never AltGr text or reserved keys', () => {
    expect(shortcutOf(key('KeyK', 'k'))).toBe('Ctrl+Alt+K');
    expect(shortcutOf(key('Digit7', '7'))).toBe('Ctrl+Alt+7');
    // AltGr+Q types @ on a Turkish keyboard, reported as Ctrl+Alt.
    expect(shortcutOf(key('KeyQ', '@'))).toBeNull();
    expect(shortcutOf(key('KeyE', 'Dead'))).toBeNull();
    expect(shortcutOf(key('KeyE', 'Unidentified'))).toBeNull();
    expect(shortcutOf(key('KeyK', 'k', { shiftKey: true }))).toBeNull();
    expect(shortcutOf(key('KeyT', 't'))).toBeNull();
    expect(shortcutOf(new KeyboardEvent('keydown', { code: 'KeyK', key: 'k', ctrlKey: true }))).toBeNull();
    expect(shortcutProblem('Ctrl+Alt+L')).toMatch(/desktop/);
    expect(shortcutProblem('Ctrl+K')).not.toBe('');
  });
});

describe('macro answers', () => {
  const good = {
    id: '0190c0de-0000-7000-8000-000000000001',
    scope: 'shared',
    name: 'Restart',
    body: 'systemctl restart {{svc}}',
    params: [{ name: 'svc', default: 'nginx', choices: [], description: '' }],
    shortcut: '',
    revision: 2,
    updatedBy: 'u1',
    updatedByName: 'ann',
    updatedAt: '2026-12-01T10:00:00Z',
  };

  it('keeps a valid macro and drops one the server would refuse', () => {
    expect(macroOf(good)?.name).toBe('Restart');
    expect(macroOf({ ...good, body: 'echo \x1b[2J' })).toBeNull();
    expect(macroOf({ ...good, body: 'echo ‮ok' })).toBeNull();
    expect(macroOf({ ...good, params: [] })).toBeNull();
    expect(macroOf({ ...good, shortcut: 'Ctrl+Alt+K' })).toBeNull();
    expect(macroOf({ ...good, id: '../x' })).toBeNull();
    expect(macroOf({ ...good, updatedByName: 'a‮b' })?.updatedByName).toBe('');
  });

  it('filters preferences', () => {
    const id = good.id;
    expect(prefsOf({ sent: { [id]: 3, bad: 1 }, shortcuts: { [id]: 'Ctrl+Alt+T' }, pinned: [id, id, 'x'] })).toEqual({
      sent: { [id]: 3 },
      shortcuts: {},
      pinned: [id],
    });
    expect(prefsOf({ sent: [] })).toBeNull();
  });
});
