import { describe, expect, it } from 'vitest';
import type { ApiError } from '../api';
import { alreadyThere, needsTypedName, powerErrorText } from './power';

describe('needsTypedName', () => {
  it.each([
    ['ForceOff', 'lab', true],
    ['ForceOff', null, true],
    ['ForceOff', 'prod', true],
    ['GracefulShutdown', 'prod', true],
    ['GracefulRestart', 'prod', true],
    ['On', 'prod', false],
    ['GracefulShutdown', 'lab', false],
    ['GracefulRestart', 'staging', false],
    ['GracefulRestart', null, false],
    ['On', 'lab', false],
  ] as const)('%s on %s: %s', (type, env, want) => {
    expect(needsTypedName(type, env)).toBe(want);
  });
});

describe('alreadyThere', () => {
  it('matches only the state the action leads to', () => {
    expect(alreadyThere('On', 'on')).toBe(true);
    expect(alreadyThere('On', 'off')).toBe(false);
    expect(alreadyThere('ForceOff', 'off')).toBe(true);
    expect(alreadyThere('GracefulShutdown', 'poweringOff')).toBe(false);
    expect(alreadyThere('GracefulRestart', 'on')).toBe(false);
  });
});

describe('powerErrorText', () => {
  const err = (status: number, code?: string): ApiError => ({ kind: 'error', status, message: 'BMC said <b>no</b>', code });

  it('never shows the server or BMC message', () => {
    for (const e of [err(409, 'busy'), err(502, 'something_new'), err(500), err(418)]) {
      expect(powerErrorText(e)).not.toContain('BMC said');
    }
    expect(powerErrorText(err(500))).toBe('The power action failed. Try again later.');
    // Inherited members are not texts.
    expect(powerErrorText(err(500, 'constructor'))).toBe('The power action failed. Try again later.');
    expect(powerErrorText(err(500, '__proto__'))).toBe('The power action failed. Try again later.');
  });

  it('adds the wait to a rate limit when the server sends one', () => {
    const t: ApiError = { kind: 'throttled', status: 429, message: 'x', code: 'rate_limited', retryAfter: 7 };
    expect(powerErrorText(t)).toBe('Too many power actions. Wait a few seconds and try again. You can try again in 7 seconds.');
    expect(powerErrorText({ ...t, retryAfter: null })).toBe('Too many power actions. Wait a few seconds and try again.');
  });
});
