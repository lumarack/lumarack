import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import SerialPicker from './SerialPicker.svelte';
import { unsupportedText, type PickHost, type SerialChoice, type SerialSettings } from './serial';

const ws = '/api/workspaces/w1/serial';
const s115: SerialSettings = { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };
const ports = [
  { id: 'id-a', label: 'COM3', detail: 'USB-Serial (cable to sw-01)' },
  { id: 'id-b', label: 'COM4' },
];
const hosts: PickHost[] = [
  { id: 'h1', name: 'db-01', environment: 'prod' },
  { id: 'h2', name: 'lab-01', environment: 'lab' },
  { id: 'h3', name: 'new-01', environment: null },
];

let server: ReturnType<typeof fakeServer>;
let onOpen: ReturnType<typeof vi.fn<(c: SerialChoice, e: string) => void>>;
let onClose: ReturnType<typeof vi.fn<() => void>>;

type Loader = () => Promise<{ hosts: PickHost[]; complete: boolean }>;
const hostDetail = (id: string, name: string, env: string): Reply => ({
  status: 200,
  body: { host: { id, folderId: 'f1', name, environment: { value: env, source: 'host' }, notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } }, endpoints: [] },
});
const savedProd = { [`GET ${ws}/prefs`]: { status: 200, body: { ports: { COM3: { settings: s115, host: 'h1', target: 'USB-Serial (cable to sw-01)' } } } } } as Record<string, Reply>;

async function start(more: Record<string, Reply | Reply[]> = {}, loadHosts: Loader = async () => ({ hosts, complete: true })) {
  server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`GET ${ws}/ports`]: { status: 200, body: ports },
    [`GET ${ws}/prefs`]: { status: 200, body: { ports: {} } },
    [`PUT ${ws}/prefs`]: { status: 204 },
    ...more,
  });
  const api = new Api(() => {});
  await api.session();
  onOpen = vi.fn();
  onClose = vi.fn();
  render(SerialPicker, { api, workspace: 'w1', loadHosts, onOpen, onClose });
  await screen.findByRole('radio', { name: /COM4/ }).catch(() => {});
}

const radio = (name: RegExp) => screen.findByRole('radio', { name });
const open = () => screen.getByRole('button', { name: 'Open' });
const pick = async (name: RegExp) => {
  await fireEvent.click(await radio(name));
};
/** Selects a host once the list has loaded. */
async function tie(name: string) {
  await screen.findByRole('option', { name: new RegExp(`^${name}`) });
  await fireEvent.change(screen.getByLabelText('Host this port is cabled to'), { target: { value: hosts.find((h) => h.name === name)!.id } });
}

beforeEach(() => vi.stubGlobal('ResizeObserver', class {}));
afterEach(() => vi.unstubAllGlobals());

describe('serial picker (T10.5b2)', () => {
  it('lists ports with their detail as text, and opens nothing without a choice', async () => {
    await start();
    expect(await radio(/COM3/)).toBeInTheDocument();
    expect(screen.getByText('USB-Serial (cable to sw-01)')).toBeInTheDocument();
    expect(open()).toBeDisabled();
    // A serial port alone: the marker and the recommendation to tie a host.
    await pick(/COM4/);
    expect(screen.getByText('No host: the environment is not checked.')).toBeInTheDocument();
    expect(screen.getByText(/Tying a host is recommended: a port without a host gets no prod confirmation and no prod recording policy/)).toBeInTheDocument();
    expect(open()).toBeEnabled();
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalledTimes(1));
    expect(onOpen.mock.calls[0][0]).toMatchObject({ port: { id: 'id-b', label: 'COM4' }, host: null, confirmProd: false });
    expect(onOpen.mock.calls[0][0].settings).toEqual({ baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' });
  });

  it('fills in the remembered settings and host of a port', async () => {
    await start({
      [`GET ${ws}/prefs`]: { status: 200, body: { ports: { COM3: { settings: s115, host: 'h2', target: 'USB-Serial (cable to sw-01)' } } } },
    });
    await pick(/COM3/);
    await screen.findByRole('option', { name: /^lab-01/ });
    await waitFor(() => expect(screen.getByLabelText('Baud rate')).toHaveValue('115200'));
    await waitFor(() => expect(screen.getByLabelText('Host this port is cabled to')).toHaveValue('h2'));
    expect(screen.queryByRole('alert')).toBeNull();
    // The environment of the chosen host is shown.
    expect(screen.getAllByText('lab').length).toBeGreaterThan(0);
  });

  it('warns when the cable link changed and starts without a host', async () => {
    await start({
      [`GET ${ws}/prefs`]: { status: 200, body: { ports: { COM3: { settings: s115, host: 'h1', target: 'cable to sw-09' } } } },
    });
    await pick(/COM3/);
    expect(await screen.findByRole('alert')).toHaveTextContent("This port's cable link now points somewhere else. Check the host before opening.");
    expect(screen.getByLabelText('Host this port is cabled to')).toHaveValue('');
    // The settings are still the remembered ones.
    expect(screen.getByLabelText('Baud rate')).toHaveValue('115200');
  });

  it('needs the exact prod host name before Open, and only then sets confirm', async () => {
    await start();
    await pick(/COM3/);
    await tie('db-01');
    const field = screen.getByLabelText('Type the host name to confirm');
    expect(within(screen.getByRole('dialog')).getAllByText('prod').length).toBeGreaterThan(0);
    expect(open()).toBeDisabled();
    for (const wrong of ['', 'DB-01', 'db-01 ', 'db-0', 'prod']) {
      await fireEvent.input(field, { target: { value: wrong } });
      expect(open()).toBeDisabled();
    }
    await fireEvent.submit(field.closest('form')!);
    expect(onOpen).not.toHaveBeenCalled();
    await fireEvent.input(field, { target: { value: 'db-01' } });
    expect(open()).toBeEnabled();
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(onOpen.mock.calls[0][0]).toMatchObject({ host: { id: 'h1', name: 'db-01' }, confirmProd: true });
  });

  it('asks for no name on a lab host, and shows no env for a host without one', async () => {
    await start();
    await pick(/COM3/);
    await tie('lab-01');
    expect(screen.queryByLabelText('Type the host name to confirm')).toBeNull();
    await tie('new-01');
    expect(within(screen.getByRole('dialog')).getAllByText('no env').length).toBeGreaterThan(0);
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(onOpen.mock.calls[0][0]).toMatchObject({ host: { id: 'h3' }, confirmProd: false });
  });

  it('shows the macOS answer as an empty state', async () => {
    await start({ [`GET ${ws}/ports`]: { status: 501, body: { error: 'nope', code: 'unsupported' } } });
    expect(await screen.findByText(unsupportedText)).toBeInTheDocument();
    expect(screen.queryByRole('radio')).toBeNull();
    expect(open()).toBeDisabled();
  });

  it('shows an empty list and another failure as text', async () => {
    await start({ [`GET ${ws}/ports`]: { status: 200, body: [] } });
    expect(await screen.findByText(/No serial ports found/)).toBeInTheDocument();
    server = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      [`GET ${ws}/ports`]: { status: 403, body: { error: 'You may not do that.', code: 'forbidden' } },
      [`GET ${ws}/prefs`]: { status: 200, body: { ports: {} } },
    });
    const api = new Api(() => {});
    await api.session();
    render(SerialPicker, { api, workspace: 'w1', loadHosts: async () => ({ hosts: [], complete: true }), onOpen: vi.fn(), onClose: vi.fn() });
    expect(await screen.findByText('You may not do that.')).toBeInTheDocument();
  });

  it('lists again on Refresh and keeps the port chosen by its label, with the new id', async () => {
    await start({
      [`GET ${ws}/ports`]: [
        { status: 200, body: ports },
        { status: 200, body: [{ id: 'id-a2', label: 'COM3', detail: 'USB-Serial (cable to sw-01)' }] },
      ],
    });
    await pick(/COM3/);
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.queryByRole('radio', { name: /COM4/ })).toBeNull());
    expect(screen.getByRole('radio', { name: /COM3/ })).toBeChecked();
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(onOpen.mock.calls[0][0].port.id).toBe('id-a2');
    // The prefs were read once, not again by the refresh.
    expect(server.calls.filter((c) => c.method === 'GET' && c.path === `${ws}/prefs`)).toHaveLength(1);
  });

  it('remembers the settings and the tie, and keeps the entries of other ports', async () => {
    const other = { settings: { ...s115, baud: 9600 }, host: '', target: '' };
    await start({ [`GET ${ws}/prefs`]: { status: 200, body: { ports: { COM9: other } } } });
    await pick(/COM3/);
    await tie('lab-01');
    await fireEvent.change(screen.getByLabelText('Baud rate'), { target: { value: '115200' } });
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/prefs`)).toEqual({
      ports: { COM9: other, COM3: { settings: s115, host: 'h2', target: 'USB-Serial (cable to sw-01)' } },
    });
    expect(onOpen.mock.calls[0][1]).toBe('');
  });

  it('saves nothing with Remember off, and nothing over prefs it could not read', async () => {
    await start();
    await pick(/COM4/);
    await fireEvent.click(screen.getByRole('checkbox', { name: /Remember/ }));
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(server.writes()).toEqual([]);
  });

  it('does not overwrite prefs it could not read', async () => {
    await start({ [`GET ${ws}/prefs`]: { status: 500, body: { error: 'broken' } } });
    await pick(/COM4/);
    expect(await screen.findByText(/Remembered settings could not be read/)).toBeInTheDocument();
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(server.writes()).toEqual([]);
  });

  it('opens anyway when saving fails, and says so', async () => {
    await start({ [`PUT ${ws}/prefs`]: { status: 500, body: { error: 'Disk full.' } } });
    await pick(/COM4/);
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
    expect(onOpen.mock.calls[0][1]).toContain('could not be remembered');
  });

  it('refuses to drop a saved port silently when 64 are saved', async () => {
    const full = Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`PORT${i}`, { settings: s115, host: '', target: '' }]));
    await start({ [`GET ${ws}/prefs`]: { status: 200, body: { ports: full } } });
    await pick(/COM4/);
    await fireEvent.click(open());
    expect(await screen.findByText(/64 ports already/)).toBeInTheDocument();
    expect(onOpen).not.toHaveBeenCalled();
    expect(server.writes()).toEqual([]);
    await fireEvent.click(screen.getByRole('checkbox', { name: /Remember/ }));
    await fireEvent.click(open());
    await waitFor(() => expect(onOpen).toHaveBeenCalled());
  });

  describe('a saved host tie', () => {
    const hostSel = () => screen.getByLabelText('Host this port is cabled to');

    it('keeps Open disabled while the hosts load, then asks for the typed name', async () => {
      let done!: (v: { hosts: PickHost[]; complete: boolean }) => void;
      await start(savedProd, () => new Promise((res) => (done = res)));
      await pick(/COM3/);
      expect(open()).toBeDisabled();
      expect(server.calls.some((c) => c.path.includes('/hosts/h1'))).toBe(false);
      done({ hosts, complete: true });
      await waitFor(() => expect(hostSel()).toHaveValue('h1'));
      expect(open()).toBeDisabled();
      await fireEvent.input(screen.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
      expect(open()).toBeEnabled();
    });

    it('looks the host up by ID when the list failed, and still asks the name; the tie is saved as it was', async () => {
      await start({ ...savedProd, [`GET ${ws.replace('/serial', '')}/hosts/h1`]: hostDetail('h1', 'db-01', 'prod') }, async () => ({ hosts: [], complete: false }));
      await pick(/COM3/);
      expect(await screen.findByLabelText('Type the host name to confirm')).toBeInTheDocument();
      expect(hostSel()).toHaveValue('h1');
      expect(open()).toBeDisabled();
      await fireEvent.input(screen.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
      await fireEvent.click(open());
      await waitFor(() => expect(onOpen).toHaveBeenCalled());
      expect(onOpen.mock.calls[0][0]).toMatchObject({ host: { id: 'h1', environment: 'prod' }, confirmProd: true });
      expect(server.bodyOf('PUT', `${ws}/prefs`).ports.COM3.host).toBe('h1');
    });

    it('blocks Open when the saved host is gone, until the user picks one or No host', async () => {
      await start({ ...savedProd, [`GET ${ws.replace('/serial', '')}/hosts/h1`]: { status: 404, body: { error: 'Not found.' } } }, async () => ({ hosts: hosts.slice(1), complete: true }));
      await pick(/COM3/);
      expect(await screen.findByRole('alert')).toHaveTextContent(/not there any more. Pick a host, or choose No host/);
      expect(open()).toBeDisabled();
      expect(server.writes()).toEqual([]);
      await fireEvent.change(hostSel(), { target: { value: '' } });
      expect(open()).toBeEnabled();
      await fireEvent.click(open());
      await waitFor(() => expect(onOpen).toHaveBeenCalled());
      expect(onOpen.mock.calls[0][0].host).toBeNull();
      expect(server.bodyOf('PUT', `${ws}/prefs`).ports.COM3.host).toBe('');
    });

    it('blocks Open when the saved host cannot be checked', async () => {
      await start({ ...savedProd, [`GET ${ws.replace('/serial', '')}/hosts/h1`]: { status: 500, body: { error: 'broken' } } }, async () => ({ hosts: [], complete: false }));
      await pick(/COM3/);
      expect(await screen.findByText(/could not be checked/)).toBeInTheDocument();
      expect(open()).toBeDisabled();
    });

    it('clears the host again when a refresh shows the cable link changed', async () => {
      await start({
        ...savedProd,
        [`GET ${ws}/ports`]: [
          { status: 200, body: ports },
          { status: 200, body: [{ id: 'id-a2', label: 'COM3', detail: 'cable to sw-99' }] },
        ],
      });
      await pick(/COM3/);
      await waitFor(() => expect(hostSel()).toHaveValue('h1'));
      await fireEvent.input(screen.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
      await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
      await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/cable link now points somewhere else/));
      expect(hostSel()).toHaveValue('');
      expect(screen.queryByLabelText('Type the host name to confirm')).toBeNull();
    });

    it('notes that a COM or ttyUSB name can move to another adapter, once a host is tied', async () => {
      await start({ [`GET ${ws}/ports`]: { status: 200, body: [...ports, { id: 'id-c', label: '/dev/serial/by-id/usb-FTDI_1', detail: '' }] } });
      await pick(/COM3/);
      expect(screen.queryByText(/can move to another adapter/)).toBeNull();
      await tie('lab-01');
      expect(screen.getByText(/The name COM3 can move to another adapter.*Check the host at each open/)).toBeInTheDocument();
      await pick(/by-id/);
      await tie('lab-01');
      expect(screen.queryByText(/can move to another adapter/)).toBeNull();
    });
  });
});
