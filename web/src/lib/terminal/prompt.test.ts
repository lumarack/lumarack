import { describe, expect, it } from 'vitest';
import { defaultPromptPrefs, loadPromptPrefs, localPromptQuery, promptKey, savePromptPrefs, sshPromptQuery } from './prompt';
import { directoryOf, maxDirectoryBytes } from './osc7';

const stored = (value: string | null) => ({ getItem: () => value });

describe('prompt preferences', () => {
  it('start on for local terminals and off for unset SSH hosts', () => {
    expect(loadPromptPrefs(stored(null))).toEqual(defaultPromptPrefs);
    expect(sshPromptQuery(defaultPromptPrefs)).toEqual({ prompt: 'powerline' });
    expect(localPromptQuery(defaultPromptPrefs)).toEqual({ prompt: 'powerline' });
  });

  it('keep only known values', () => {
    expect(loadPromptPrefs(stored('{"style":"$(x)","local":"no","ssh":true}'))).toEqual({ style: 'powerline', local: true, ssh: true, root: false });
    expect(loadPromptPrefs(stored('not json'))).toEqual(defaultPromptPrefs);
  });

  it('say the SSH default only when chosen, and nothing at all when off', () => {
    expect(sshPromptQuery({ style: 'plain', local: false, ssh: true, root: false })).toEqual({ prompt: 'plain', promptDefault: '1' });
    expect(sshPromptQuery({ style: 'plain', local: false, ssh: false, root: true })).toEqual({ prompt: 'plain', promptRoot: '1' });
    expect(localPromptQuery({ style: 'plain', local: true, ssh: false, root: true })).toEqual({ prompt: 'plain' });
    expect(localPromptQuery({ style: 'plain', local: false, ssh: true, root: false })).toBeUndefined();
    expect(sshPromptQuery({ style: 'off', local: true, ssh: true, root: false })).toBeUndefined();
    expect(localPromptQuery({ style: 'off', local: true, ssh: true, root: false })).toBeUndefined();
  });

  it('are stored under one key', () => {
    let kept: [string, string] | undefined;
    savePromptPrefs({ style: 'blocks', local: false, ssh: true, root: false }, { setItem: (k, v) => (kept = [k, v]) });
    expect(kept![0]).toBe(promptKey);
    expect(loadPromptPrefs(stored(kept![1]))).toEqual({ style: 'blocks', local: false, ssh: true, root: false });
  });
});

describe('OSC 7 directory', () => {
  it.each([
    ['file:///home/ann/site', '/home/ann/site'],
    ['file://web-01.example/var/log', '/var/log'],
    ['file:///tmp/a%20b/%C3%A9%3Cb%3E', '/tmp/a b/é<b>'],
  ])('reads %s', (report, path) => {
    expect(directoryOf(report)).toBe(path);
  });

  it.each([
    '/home/ann',
    'http://host/home',
    'file://',
    'file://a b/x',
    'file://user@host/x',
    'file:///a b',
    'file:///a?x=1',
    'file:///a#x',
    'file:///bad%zz',
    'file:///bad%ff',
    'file:///nul%00',
    'file:///line%0Arm',
    'file:///bidi%E2%80%AEgpj',
    'file:///a/../etc',
    'file:///a/%2e%2e/etc',
    `file:///${'a'.repeat(maxDirectoryBytes)}`,
    `file:///${'a'.repeat(9000)}`,
  ])('refuses %s', (report) => {
    expect(directoryOf(report)).toBeNull();
  });
});
