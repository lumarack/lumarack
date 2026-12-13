// Virtual media in the detail panel's Redfish section (T9.9c, T78, T79).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import RedfishStatus from './RedfishStatus.svelte';

const ws = '/api/workspaces/w1';
const epPath = `GET ${ws}/hosts/h1/endpoints/e1/redfish`;
const media = `${ws}/hosts/h1/endpoints/e1/redfish/virtual-media`;
const slotsPath = `GET ${media}?system=System.Embedded.1`;
const libPath = `GET ${ws}/virtual-media/images`;
const token = 'Q'.repeat(43);
const sha = 'b'.repeat(64);

const status = {
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  collected_at: new Date(Date.now() - 60_000).toISOString(),
  stale: false,
  snapshot: {
    systems: [{ id: 'System.Embedded.1', power_state: 'On', health: 'OK', health_rollup: 'OK', conditions: [], allowed_reset_types: ['On'] }],
    chassis: [],
    dropped: 0,
    skipped: 0,
  },
};

const empty = { slots: [{ id: 'CD', media_types: ['CD', 'DVD'], inserted: false }, { id: 'RemovableDisk', media_types: ['USBStick'], inserted: false }] };
const mounted = { slots: [{ id: 'CD', media_types: ['CD', 'DVD'], inserted: true, image: 'debian-12.iso', token_id: 'tok-row-1' }] };
const library = (scheme = 'https') => ({
  enabled: true,
  scheme,
  images: [
    { name: 'debian-12.iso', size: 650_000_000, modified_at: '2026-12-01T10:00:00Z', sha256: sha },
    { name: 'rescue.img', size: 1_000_000, modified_at: '2026-12-01T10:00:00Z' },
  ],
});

afterEach(() => {
  vi.unstubAllGlobals();
});

type Role = 'viewer' | 'operator' | 'admin';

async function show(routes: Record<string, Reply | Reply[]>, opts: { role?: Role; environment?: 'prod' | 'lab'; desktop?: boolean } = {}) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, [epPath]: { status: 200, body: status }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => !!opts.desktop })]);
  render(RedfishStatus, {
    context,
    props: {
      workspace: { id: 'w1', name: 'Client A', role: opts.role ?? 'operator', runFleet: false },
      hostId: 'h1',
      endpointId: 'e1',
      hostName: 'db-01',
      environment: opts.environment ?? 'lab',
      address: '10.0.0.5:443',
    },
  });
  return server;
}

const count = (server: ReturnType<typeof fakeServer>, key: string) => server.calls.filter((c) => `${c.method} ${c.path}` === key).length;

async function open() {
  await fireEvent.click(await screen.findByRole('button', { name: 'Show virtual media' }));
}

describe('virtual media section', () => {
  it('is not shown to a viewer', async () => {
    const server = await show({}, { role: 'viewer' });
    await screen.findByText('Power: On');
    expect(screen.queryByRole('group', { name: 'Virtual media' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Show virtual media' })).toBeNull();
    expect(server.calls.some((c) => c.path.includes('virtual-media'))).toBe(false);
  });

  it('reads the BMC only when asked, then shows slots and the mounted image name', async () => {
    const server = await show({ [slotsPath]: { status: 200, body: mounted }, [libPath]: { status: 200, body: library() } });
    await screen.findByRole('button', { name: 'Show virtual media' });
    expect(count(server, slotsPath)).toBe(0);
    await open();
    const group = screen.getByRole('group', { name: 'Virtual media' });
    expect(await within(group).findByText('debian-12.iso')).toBeInTheDocument();
    expect(within(group).getByRole('button', { name: 'Eject CD' })).toBeInTheDocument();
    expect(within(group).getByRole('button', { name: 'Boot from it once…' })).toBeInTheDocument();
    expect(count(server, slotsPath)).toBe(1);
    // The store row's ID is not for people.
    expect(group.textContent).not.toContain('tok-row-1');
  });

  it('shows BMC text as text and never a URL or token', async () => {
    const hostile = {
      slots: [
        { id: '<img src=x onerror=alert(1)>', media_types: ['CD'], inserted: true, host: 'evil\u202e.example' },
        { id: 'DVD', media_types: ['DVD'], inserted: true, image: `https://10.0.0.1:8443/vm/${token}/x.iso` },
      ],
    };
    await show({ [slotsPath]: { status: 200, body: hostile }, [libPath]: { status: 200, body: library() } });
    await open();
    const group = screen.getByRole('group', { name: 'Virtual media' });
    expect(await within(group).findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument();
    expect(group.querySelector('img')).toBeNull();
    expect(within(group).getByText('An image from evil.example')).toBeInTheDocument();
    expect(within(group).getByText('An image Lumarack cannot name')).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(token);
    expect(document.body.innerHTML).not.toContain('/vm/');
  });

  it('warns when the server serves images over plain HTTP', async () => {
    await show({ [slotsPath]: { status: 200, body: empty }, [libPath]: { status: 200, body: library('http') } });
    await open();
    expect(await screen.findByText(/This server serves images over plain HTTP\. Over HTTP, anyone on the management network/)).toBeInTheDocument();
  });

  it('says why a read failed in its own words', async () => {
    await show({ [slotsPath]: { status: 502, body: { error: 'BMC says <b>no</b>', code: 'auth_failed' } }, [libPath]: { status: 200, body: library() } });
    await open();
    expect(await screen.findByText(/Could not read the virtual media: The BMC refused the stored credential/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('BMC says');
  });
});

describe('insert', () => {
  it('mounts a library image with its lifetime, shows the SHA-256 and waits for the BMC', async () => {
    const server = await show({
      [slotsPath]: [
        { status: 200, body: empty },
        { status: 200, body: empty },
      ],
      [libPath]: { status: 200, body: library() },
      [`POST ${media}/insert`]: { status: 200, body: { scheme: 'https', image: 'debian-12.iso', sha256: sha, token_id: 'tok-row-1' } },
    });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Insert into CD' }));
    const d = within(await screen.findByRole('dialog', { name: 'Insert into CD on db-01' }));
    const select = d.getByLabelText('Image') as HTMLSelectElement;
    // The CD slot is not offered the disk image.
    expect([...select.options].map((o) => o.value)).toEqual(['', 'debian-12.iso']);
    expect(d.getByRole('button', { name: 'Insert' })).toBeDisabled();
    await fireEvent.change(select, { target: { value: 'debian-12.iso' } });
    expect(d.getByText(sha)).toBeInTheDocument();
    expect(d.getByText(/fetches this image over HTTPS/)).toBeInTheDocument();
    await fireEvent.change(d.getByLabelText('Link works for'), { target: { value: '480' } });
    await fireEvent.click(d.getByRole('button', { name: 'Insert' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const w = server.writes();
    expect(w).toHaveLength(1);
    expect(JSON.parse(String(w[0].init.body))).toEqual({ system: 'System.Embedded.1', slot: 'CD', image: 'debian-12.iso', ttl_minutes: 480 });
    expect(new Headers(w[0].init.headers).get('X-CSRF-Token')).toBe('csrf-operator');
    expect(screen.getByRole('status')).toHaveTextContent(/^Inserted debian-12\.iso into CD at \d\d:\d\d(\s[AP]M)?\. The slots above/);
    // No optimistic state: the slot shows what the BMC reports on the re-read.
    await waitFor(() => expect(count(server, slotsPath)).toBe(2));
    expect(within(screen.getByRole('group', { name: 'Virtual media' })).getAllByText('Empty', { selector: '.value' })).toHaveLength(2);
  });

  it('mounts an operator URL, warns over HTTP and refuses user info before sending', async () => {
    const server = await show({
      [slotsPath]: { status: 200, body: empty },
      [libPath]: { status: 200, body: library() },
      [`POST ${media}/insert`]: { status: 200, body: { scheme: 'http', host: 'mirror.example.com' } },
    });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Insert into CD' }));
    const d = within(await screen.findByRole('dialog'));
    await fireEvent.click(d.getByLabelText(/A URL/));
    const input = d.getByLabelText('Image URL');
    await fireEvent.input(input, { target: { value: 'http://u:p@mirror.example.com/x.iso' } });
    await fireEvent.submit(input.closest('form')!);
    expect(server.writes()).toHaveLength(0);
    expect(d.getByText('The URL must not hold a user name or password.')).toBeInTheDocument();

    await fireEvent.input(input, { target: { value: 'http://mirror.example.com/debian.iso?sig=secret' } });
    expect(d.getByText(/fetches this image over plain HTTP\. Over HTTP, anyone on the management network can replace/)).toBeInTheDocument();
    await fireEvent.click(d.getByRole('button', { name: 'Insert' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${media}/insert`)).toEqual({ system: 'System.Embedded.1', slot: 'CD', url: 'http://mirror.example.com/debian.iso?sig=secret' });
    expect(screen.getByRole('status')).toHaveTextContent('Inserted the image from mirror.example.com into CD');
    expect(screen.getByRole('status').textContent).not.toContain('sig=secret');
  });

  it('keeps errors in the dialog in its own words', async () => {
    await show({
      [slotsPath]: { status: 200, body: empty },
      [libPath]: { status: 200, body: library() },
      [`POST ${media}/insert`]: { status: 409, body: { error: 'BMC: <b>full</b>', code: 'inserted' } },
    });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Insert into CD' }));
    const d = within(await screen.findByRole('dialog'));
    await fireEvent.change(d.getByLabelText('Image'), { target: { value: 'debian-12.iso' } });
    await fireEvent.click(d.getByRole('button', { name: 'Insert' }));
    expect(await d.findByRole('alert')).toHaveTextContent('The slot already holds media. Eject it first.');
    expect(document.body.textContent).not.toContain('BMC: ');
  });

  it('offers mount by URL only on the desktop app, without reading the library', async () => {
    const server = await show({ [slotsPath]: { status: 200, body: empty } }, { desktop: true });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Insert into CD' }));
    const d = within(await screen.findByRole('dialog'));
    expect(d.queryByLabelText('Image')).toBeNull();
    expect(d.queryByRole('radio')).toBeNull();
    expect(d.getByLabelText('Image URL')).toBeInTheDocument();
    expect(count(server, libPath)).toBe(0);
  });
});

describe('eject and boot', () => {
  it('ejects after a confirmation and reads the slots again', async () => {
    const server = await show({
      [slotsPath]: { status: 200, body: mounted },
      [libPath]: { status: 200, body: library() },
      [`POST ${media}/eject`]: { status: 200, body: { status: 'ejected' } },
    });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Eject CD' }));
    const d = within(await screen.findByRole('dialog', { name: 'Eject CD on db-01?' }));
    expect(d.getByText('debian-12.iso')).toBeInTheDocument();
    await fireEvent.click(d.getByRole('button', { name: 'Eject' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${media}/eject`)).toEqual({ system: 'System.Embedded.1', slot: 'CD' });
    await waitFor(() => expect(count(server, slotsPath)).toBe(2));
  });

  it('needs the host name typed for a boot on prod', async () => {
    const server = await show(
      {
        [slotsPath]: { status: 200, body: mounted },
        [libPath]: { status: 200, body: library() },
        [`POST ${media}/boot`]: { status: 200, body: { status: 'set' } },
      },
      { environment: 'prod' },
    );
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Boot from it once…' }));
    const d = within(await screen.findByRole('dialog', { name: 'Boot db-01 from virtual media once?' }));
    expect(d.getByText(/does not restart it/)).toBeInTheDocument();
    const button = d.getByRole('button', { name: 'Boot from it once' });
    expect(button).toBeDisabled();
    const input = d.getByLabelText('Type the host name to confirm');
    await fireEvent.input(input, { target: { value: 'DB-01' } });
    await fireEvent.submit(input.closest('form')!);
    expect(server.writes()).toHaveLength(0);
    await fireEvent.input(input, { target: { value: 'db-01' } });
    await fireEvent.click(button);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${media}/boot`)).toEqual({ system: 'System.Embedded.1', confirm: 'db-01' });
  });

  it('sends a boot off prod without a typed name', async () => {
    const server = await show({
      [slotsPath]: { status: 200, body: mounted },
      [libPath]: { status: 200, body: library() },
      [`POST ${media}/boot`]: { status: 200, body: { status: 'set' } },
    });
    await open();
    await fireEvent.click(await screen.findByRole('button', { name: 'Boot from it once…' }));
    const d = within(await screen.findByRole('dialog'));
    expect(d.queryByLabelText('Type the host name to confirm')).toBeNull();
    await fireEvent.click(d.getByRole('button', { name: 'Boot from it once' }));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('POST', `${media}/boot`)).toEqual({ system: 'System.Embedded.1', confirm: '' });
  });

  it('offers no boot when nothing is in a CD or DVD slot', async () => {
    await show({ [slotsPath]: { status: 200, body: empty }, [libPath]: { status: 200, body: library() } });
    await open();
    await screen.findByRole('button', { name: 'Insert into CD' });
    expect(screen.queryByRole('button', { name: 'Boot from it once…' })).toBeNull();
  });
});
