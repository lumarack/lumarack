import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import type { Host } from '../workspace/api';
import { addressOf, cleanQuery } from './find';
import HostPicker from './HostPicker.svelte';

afterEach(() => vi.unstubAllGlobals());

const base = '/api/workspaces/w1';
const host = (n: number, extra: Record<string, unknown> = {}) => ({
  id: `h${n}`,
  folderId: 'f2',
  name: `web-0${n}`,
  environment: { value: n === 1 ? 'prod' : 'lab', source: { kind: 'host' } },
  endpoints: [
    { id: `b${n}`, kind: 'bmc', address: `198.51.100.${n}`, port: 443 },
    { id: `e${n}`, kind: 'ssh', address: `192.0.2.${n}`, port: 22 },
  ],
  ...extra,
});
const folders = {
  folders: [
    { id: 'f1', parentId: null, name: 'Berlin', sortOrder: 0 },
    { id: 'f2', parentId: 'f1', name: 'Rack 1', sortOrder: 0 },
  ],
};
const page = (hosts: unknown[], next: string | null = null): Reply => ({ status: 200, body: { hosts, next } });

async function open(props: Record<string, unknown> = {}, routes: Record<string, Reply | Reply[]> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`GET ${base}/folders`]: { status: 200, body: folders },
    [`GET ${base}/hosts?limit=100`]: page([host(1), host(2), host(3)]),
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  render(HostPicker, { context: apiContext(api), props: { workspace: 'w1', ...props } });
  await screen.findByRole('option', { name: /web-01/ });
  return server;
}

const field = () => screen.getByRole('combobox', { name: 'Find hosts' });
const option = (name: RegExp) => screen.getByRole('option', { name });

describe('the host picker', () => {
  it('lists the hosts at once, each with environment, address and folder', async () => {
    await open();
    expect(option(/web-01/)).toHaveTextContent('prod');
    expect(option(/web-01/)).toHaveTextContent('192.0.2.1');
    await waitFor(() => expect(option(/web-01/)).toHaveTextContent('Berlin / Rack 1'));
    expect(screen.getByText('3 hosts.')).toBeInTheDocument();
  });

  it('sends every word to the server and shows the address that was searched for', async () => {
    const server = await open({}, { [`POST ${base}/hosts/filter?limit=100`]: page([host(2)]) });
    await fireEvent.input(field(), { target: { value: ' 198.51  rack ' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    expect(server.bodyOf('POST', `${base}/hosts/filter?limit=100`)).toEqual({
      filter: { all: [{ field: 'text', op: 'contains', value: '198.51' }, { field: 'text', op: 'contains', value: 'rack' }] },
    });
    expect(option(/web-02/)).toHaveTextContent('198.51.100.2');
  });

  it('takes and gives back hosts with the keyboard, and never sends the form around it', async () => {
    await open();
    await fireEvent.keyDown(field(), { key: 'ArrowDown' });
    expect(field()).toHaveAttribute('aria-activedescendant', option(/web-02/).id);
    const enter = await fireEvent.keyDown(field(), { key: 'Enter' });
    expect(enter).toBe(false);
    const chosen = screen.getByRole('list', { name: 'Chosen hosts' });
    expect(within(chosen).getByText('web-02')).toBeInTheDocument();
    expect(option(/web-02/)).toHaveAttribute('aria-selected', 'true');
    await fireEvent.keyDown(field(), { key: 'Enter' });
    expect(screen.queryByRole('list', { name: 'Chosen hosts' })).not.toBeInTheDocument();
  });

  it('selects what is shown, up to the most, and says so', async () => {
    await open({ max: 2 });
    await fireEvent.click(screen.getByRole('button', { name: 'Select all shown (3)' }));
    expect(screen.getByText('2 hosts chosen, the most there can be')).toBeInTheDocument();
    await fireEvent.click(option(/web-03/));
    expect(within(screen.getByRole('list', { name: 'Chosen hosts' })).getAllByRole('listitem')).toHaveLength(2);
    await fireEvent.click(screen.getByRole('button', { name: 'Remove web-01' }));
    await fireEvent.click(option(/web-03/));
    expect(option(/web-03/)).toHaveAttribute('aria-selected', 'true');
  });

  it('reads further pages only when asked', async () => {
    await open({}, { [`GET ${base}/hosts?limit=100`]: page([host(1)], 'c1'), [`GET ${base}/hosts?limit=100&cursor=c1`]: page([host(2)]) });
    expect(screen.getByText('1 or more hosts.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    expect(await screen.findByRole('option', { name: /web-02/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show more' })).not.toBeInTheDocument();
  });

  it('takes no host of the search before when Enter comes early', async () => {
    const onPick = vi.fn();
    await open({ onPick }, { [`POST ${base}/hosts/filter?limit=100`]: page([host(3)]) });
    await fireEvent.input(field(), { target: { value: 'web-03' } });
    await fireEvent.keyDown(field(), { key: 'Enter' });
    expect(onPick).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    await fireEvent.keyDown(field(), { key: 'Enter' });
    expect(onPick).toHaveBeenCalledWith(expect.objectContaining({ id: 'h3' }));
  });

  it('takes nothing from an old list after a failed search, nor for a text no name holds', async () => {
    const onPick = vi.fn();
    await open({ onPick }, { [`POST ${base}/hosts/filter?limit=100`]: { status: 500, body: { error: 'The server failed.' } } });
    await fireEvent.input(field(), { target: { value: 'x' } });
    expect(await screen.findByText('The search failed. The list is from before.')).toBeInTheDocument();
    await fireEvent.keyDown(field(), { key: 'Enter' });
    await fireEvent.input(field(), { target: { value: 'a\u202e' } });
    expect(screen.getByText('No name or address holds this text.')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 300));
    await fireEvent.keyDown(field(), { key: 'Enter' });
    await fireEvent.click(screen.getAllByRole('option')[0]);
    expect(onPick).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: /Select all shown/ })).not.toBeInTheDocument();
  });

  it('says why a host cannot be taken', async () => {
    const onPick = vi.fn();
    await open({ onPick, unfit: (h: Host) => (h.id === 'h1' ? 'Already open' : '') });
    expect(option(/web-01/)).toHaveTextContent('Already open');
    await fireEvent.click(option(/web-01/));
    expect(onPick).not.toHaveBeenCalled();
  });
});

describe('the search text', () => {
  it('is empty for what no name holds', () => {
    expect(cleanQuery('  db-01 ')).toBe('db-01');
    expect(cleanQuery('db\u202e01')).toBe('');
  });

  it('shows the SSH address unless another one was searched for', () => {
    const h = { ...host(1), environment: null } as unknown as Host;
    expect(addressOf(h, '')).toBe('192.0.2.1');
    expect(addressOf(h, 'web 198.51')).toBe('198.51.100.1');
  });
});
