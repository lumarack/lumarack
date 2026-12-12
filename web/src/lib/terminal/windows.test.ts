import { describe, expect, it, vi } from 'vitest';
import { channelMessageOf, descriptorOf, fromWindow, handoffOf, newWindowId, post, windowIdPattern, windowMessageOf } from './windows';

const desc = { workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'prod', endpointId: 'e1', endpoint: '10.0.0.5:22' };
const ticket = 'A'.repeat(43);
const win = 'abcdefgh01234567';

describe('window protocol shapes', () => {
  it('makes 16-character window IDs of [a-z0-9]', () => {
    const ids = new Set(Array.from({ length: 50 }, newWindowId));
    expect(ids.size).toBe(50);
    for (const id of ids) expect(id).toMatch(windowIdPattern);
  });

  it('copies only the descriptor fields of a well-formed pane', () => {
    expect(descriptorOf({ ...desc, id: 7, generation: 2, extra: 'x' })).toEqual(desc);
    expect(descriptorOf({ ...desc, environment: null })).toEqual({ ...desc, environment: null });
  });

  it.each([
    ['a missing field', { ...desc, hostId: undefined }],
    ['a path in an ID', { ...desc, hostId: '../x' }],
    ['an unknown environment', { ...desc, environment: 'dev' }],
    ['a long host name', { ...desc, hostName: 'x'.repeat(256) }],
    ['an empty endpoint', { ...desc, endpoint: '' }],
    ['a number', 5],
    ['an array', [desc]],
  ])('drops a descriptor with %s', (_, v) => {
    expect(descriptorOf(v)).toBeNull();
  });

  it('takes a handoff only with a ticket of the server shape', () => {
    expect(handoffOf({ ...desc, ticket })).toEqual({ ...desc, ticket });
    for (const t of ['', 'short', `${ticket}A`, `${'A'.repeat(42)}=`, `${'A'.repeat(42)},`, 42]) expect(handoffOf({ ...desc, ticket: t })).toBeNull();
  });

  it('drops a whole message when one pane is malformed', () => {
    expect(windowMessageOf({ type: 'lumarack.panes', window: win, panes: [{ ...desc, ticket }] })).not.toBeNull();
    expect(windowMessageOf({ type: 'lumarack.panes', window: win, panes: [{ ...desc, ticket }, { ...desc, ticket: 'x' }] })).toBeNull();
    expect(windowMessageOf({ type: 'lumarack.panes', window: win, panes: [] })).toBeNull();
    expect(windowMessageOf({ type: 'lumarack.panes', window: win, panes: Array(17).fill({ ...desc, ticket }) })).toBeNull();
    expect(windowMessageOf({ type: 'lumarack.hello', window: 'UPPERCASE0123456' })).toBeNull();
    expect(windowMessageOf({ type: 'other', window: win })).toBeNull();
  });

  it('never takes a ticket, or anything else, over the channel', () => {
    expect(channelMessageOf({ type: 'state', window: win, panes: [desc] })).toEqual({ type: 'state', window: win, panes: [desc] });
    expect(channelMessageOf({ type: 'state', window: win, panes: [{ ...desc, ticket }] })).toBeNull();
    expect(channelMessageOf({ type: 'state', window: win, panes: [desc], ticket })).toBeNull();
    expect(channelMessageOf({ type: 'gone', window: win, extra: 1 })).toBeNull();
    expect(channelMessageOf({ type: 'query' })).toEqual({ type: 'query' });
    expect(channelMessageOf({ type: 'query', window: win })).toBeNull();
    expect(channelMessageOf({ type: 'lumarack.panes', window: win, panes: [{ ...desc, ticket }] })).toBeNull();
    // Desktop (T9.2c): a handoff waits; never its tickets.
    expect(channelMessageOf({ type: 'handoff', window: 'main' })).toEqual({ type: 'handoff', window: 'main' });
    expect(channelMessageOf({ type: 'handoff', window: win })).toEqual({ type: 'handoff', window: win });
    expect(channelMessageOf({ type: 'handoff', window: 'Main' })).toBeNull();
    expect(channelMessageOf({ type: 'handoff', window: win, panes: [{ ...desc, ticket }] })).toBeNull();
    expect(channelMessageOf({ type: 'handoff', window: win, ticket })).toBeNull();
  });
});

describe('window messages', () => {
  const event = (data: unknown, origin: string, source: unknown) => {
    const e = new MessageEvent('message', { data, origin });
    Object.defineProperty(e, 'source', { value: source });
    return e;
  };

  it('ignores a message from another origin or another source', () => {
    const opener = {};
    const hello = { type: 'lumarack.hello', window: win };
    const only = (s: unknown) => s === opener;
    expect(fromWindow(event(hello, location.origin, opener), only)).toEqual(hello);
    expect(fromWindow(event(hello, 'https://bmc.example', opener), only)).toBeNull();
    expect(fromWindow(event(hello, 'null', opener), only)).toBeNull();
    expect(fromWindow(event(hello, location.origin, {}), only)).toBeNull();
    expect(fromWindow(event(hello, location.origin, null), () => true)).toBeNull();
  });

  it('posts only to the target window, with the app origin as targetOrigin', () => {
    const w = { closed: false, postMessage: vi.fn() } as unknown as Window;
    post(w, { type: 'lumarack.hello', window: win });
    expect(w.postMessage).toHaveBeenCalledWith({ type: 'lumarack.hello', window: win }, location.origin);
    const closed = { closed: true, postMessage: vi.fn() } as unknown as Window;
    post(closed, { type: 'lumarack.hello', window: win });
    expect(closed.postMessage).not.toHaveBeenCalled();
  });
});
