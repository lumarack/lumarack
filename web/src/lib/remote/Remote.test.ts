// VNC and Remote Desktop from the workspace (R0.11): the endpoints open from
// the detail panel, the web downloads an .rdp file and the desktop launches.
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { stubSockets } from '../terminal/fake-socket.test-util';
import { detailPane, hostRow, listed, openUnfiled, specs, start, ws, type Options } from '../workspace/connect.test-util';
import { rdpFileName } from './remote';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));

const h1 = `${ws}/hosts/h1`;
const eps = (share = {}) => [
  { id: 'r1', hostId: 'h1', kind: 'rdp', address: '10.0.0.1', port: 3389, driver: '', via: 'network', username: 'admin', domain: 'CORP', share },
];
const host = (share = {}): Options['more'] => ({
  [`GET ${h1}`]: { status: 200, body: { host: { ...listed(specs[0]), notes: '' }, endpoints: eps(share) } },
});

beforeEach(() => void stubSockets());
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const shown = {
  address: '10.0.0.1',
  port: 3389,
  username: 'admin',
  domain: 'CORP',
  share: { drives: false, printers: false, clipboard: false },
  via: 'network',
};

async function openDialog(options: Options) {
  const started = await start({ rdpOpen: 'client', ...options });
  await openUnfiled();
  await fireEvent.click(hostRow('db-01'));
  const button = await within(detailPane()).findByRole('button', { name: 'Open Remote Desktop on 10.0.0.1:3389' });
  await fireEvent.click(button);
  const dialog = await screen.findByRole('dialog', { name: /^Remote Desktop/ });
  await within(dialog).findByText(/never stores or passes it/);
  return { ...started, dialog: within(dialog) };
}

describe('Remote Desktop', () => {
  it('names the file as the server does', () => {
    expect(rdpFileName('db 01/..')).toBe('db 01_.rdp');
    expect(rdpFileName('…')).toBe('_.rdp');
    expect(rdpFileName(' . ')).toBe('remote-desktop.rdp');
    expect(rdpFileName('a'.repeat(81))).toBe('remote-desktop.rdp');
  });

  it('opens inside Lumarack unless the user chose their own client (R0.19D)', async () => {
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      disconnect() {}
    });
    await start({
      hostClick: 'details',
      more: { ...host(), [`POST ${h1}/endpoints/r1/rdp-check`]: { status: 502, body: { error: 'The target cannot be reached.', code: 'unreachable' } } },
    });
    await openUnfiled();
    await fireEvent.click(hostRow('db-01'));
    await fireEvent.click(await within(detailPane()).findByRole('button', { name: 'Open Remote Desktop on 10.0.0.1:3389' }));
    const pane = within(await screen.findByRole('region', { name: 'Remote Desktop of db-01' }));
    expect(await pane.findByRole('alert')).toHaveTextContent('The target cannot be reached.');
    // The other way stays one click away.
    await fireEvent.click(pane.getByRole('button', { name: 'Use this computer’s Remote Desktop' }));
    expect(await screen.findByRole('dialog', { name: /^Remote Desktop/ })).toBeInTheDocument();
  });

  it('downloads the .rdp file on the web, with no desktop wording', async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    const { dialog, server } = await openDialog({
      more: { ...host(), [`GET ${h1}/endpoints/r1/rdp-file`]: { status: 200, text: 'full address:s:10.0.0.1:3389\r\n' } },
    });
    expect(dialog.getByText('Nothing of this computer is shared with the server.')).toBeInTheDocument();
    expect(dialog.queryByText(/tunnel|Start Remote Desktop/)).not.toBeInTheDocument();
    await fireEvent.click(dialog.getByRole('button', { name: 'Download .rdp file' }));
    await dialog.findByText(/was downloaded/);
    expect(click).toHaveBeenCalled();
    expect(server.calls.some((c) => c.path.endsWith('/rdp-client'))).toBe(false);
  });

  it('says the desktop app can open a tunnelled target', async () => {
    const { dialog } = await openDialog({
      more: {
        ...host({ drives: true }),
        [`GET ${h1}/endpoints/r1/rdp-file`]: { status: 409, body: { error: 'x', code: 'tunnelled' } },
      },
    });
    expect(dialog.getByText(/drives will be shared/)).toBeInTheDocument();
    await fireEvent.click(dialog.getByRole('button', { name: 'Download .rdp file' }));
    expect(await dialog.findByRole('alert')).toHaveTextContent('The desktop app can open it');
  });

  it('launches the client on the desktop', async () => {
    const { dialog, server } = await openDialog({
      desktop: true,
      more: {
        ...host(),
        'GET /api/desktop/rdp-client': { status: 200, body: { client: 'mstsc' } },
        [`POST ${h1}/endpoints/r1/rdp-launch`]: { status: 200, body: { client: 'mstsc', tunnelled: false } },
      },
    });
    await fireEvent.click(dialog.getByRole('button', { name: 'Start Remote Desktop' }));
    await dialog.findByText('mstsc was started.');
    expect(server.bodyOf('POST', `${h1}/endpoints/r1/rdp-launch`)).toEqual({ shown });
  });

  it('reloads a changed endpoint and does not launch again by itself', async () => {
    const launch = `${h1}/endpoints/r1/rdp-launch`;
    const detail = { status: 200, body: { host: { ...listed(specs[0]), notes: '' }, endpoints: eps() } };
    const { dialog, server } = await openDialog({
      desktop: true,
      more: {
        [`GET ${h1}`]: detail,
        'GET /api/desktop/rdp-client': { status: 200, body: { client: 'mstsc' } },
        [`POST ${launch}`]: { status: 409, body: { error: 'x', code: 'changed' } },
      },
    });
    // Someone else changes the endpoint while the dialog is open.
    detail.body.endpoints = eps({ printers: true });
    await fireEvent.click(dialog.getByRole('button', { name: 'Start Remote Desktop' }));
    expect(await dialog.findByText(/printers will be shared/)).toBeInTheDocument();
    expect(dialog.getByRole('alert')).toHaveTextContent('This endpoint changed since you opened it');
    expect(server.calls.filter((c) => c.path === launch)).toHaveLength(1);
  });

  it('does not promise drive sharing with Remmina', async () => {
    const { dialog } = await openDialog({
      desktop: true,
      more: { ...host({ drives: true, clipboard: true }), 'GET /api/desktop/rdp-client': { status: 200, body: { client: 'Remmina' } } },
    });
    expect(dialog.getByText(/computer's clipboard will be shared/)).toBeInTheDocument();
    expect(dialog.getByText(/Drives are not shared/)).toBeInTheDocument();
  });

  it('shows the address to copy when the desktop has no client', async () => {
    const { dialog } = await openDialog({ desktop: true, more: { ...host(), 'GET /api/desktop/rdp-client': { status: 200, body: { client: '' } } } });
    expect(dialog.getByText(/No Remote Desktop client was found/)).toBeInTheDocument();
    expect(dialog.queryByRole('button', { name: 'Start Remote Desktop' })).not.toBeInTheDocument();
  });

  it('needs the typed host name on prod, and sends the confirmation', async () => {
    const settings = {
      [`GET ${h1}/settings`]: {
        status: 200,
        body: {
          settings: {},
          resolved: Object.fromEntries(
            ['environment', 'ssh_credential_profile', 'bmc_credential_profile', 'jump_host', 'ssh_user', 'ssh_port', 'terminal_font_size', 'default_tags', 'host_stats', 'shell_prompt', 'bmc_actions'].map((k) => [
              k,
              k === 'environment' ? { value: 'prod', source: 'host' } : { value: null, source: 'default', name: null },
            ]),
          ),
        },
      },
    };
    const { dialog, server } = await openDialog({
      desktop: true,
      more: {
        ...host(),
        ...settings,
        'GET /api/desktop/rdp-client': { status: 200, body: { client: 'mstsc' } },
        [`POST ${h1}/endpoints/r1/rdp-launch`]: { status: 200, body: { client: 'mstsc', tunnelled: false } },
      },
    });
    const go = dialog.getByRole('button', { name: 'Start Remote Desktop' });
    expect(go).toBeDisabled();
    await fireEvent.input(dialog.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(go);
    await waitFor(() => expect(server.bodyOf('POST', `${h1}/endpoints/r1/rdp-launch`)).toEqual({ confirm: 'prod', shown }));
  });
});
