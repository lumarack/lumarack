// Where VNC and RDP meet the rest of the app (R0.11): saved arrangements,
// the New host dialog, the endpoint dialog and the import's texts.
import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { issueMessage } from '../importexport/api';
import { lastSessionOf } from '../terminal/last-session';
import { savedLayoutOf, snapshot } from '../terminal/layouts';
import { TerminalTabs } from '../terminal/tabs.svelte';
import EndpointDialog from '../workspace/EndpointDialog.svelte';
import { buildSetup, type EndpointRow, type HostForm } from '../workspace/newhost';

const target = { workspace: 'w1', hostId: 'h1', hostName: 'kvm', environment: 'lab' as const, endpointId: 'e1', endpoint: '127.0.0.1:5900' };
const pane = { host: 'h1', endpoint: 'e1', kind: 'vnc' };

describe('saved arrangements', () => {
  it('keep a VNC pane as its host and endpoint, and restore it disconnected', () => {
    const tabs = new TerminalTabs();
    tabs.open(target, 'vnc');
    expect(snapshot(tabs, 'w1')).toEqual([{ root: { pane } }]);
    expect(savedLayoutOf({ windows: [{ tabs: [{ root: { pane } }] }] })).not.toBeNull();
    expect(lastSessionOf({ windows: [{ tabs: [{ root: { pane: { workspace: 'w1', ...pane } } }] }] })).not.toBeNull();
    tabs.restore({ pane: { ...target, kind: 'vnc' } });
    expect(tabs.panes.at(-1)).toMatchObject({ kind: 'vnc', disconnected: true });
  });
});

const row = (key: number, over: Partial<EndpointRow>): EndpointRow => ({ key, kind: 'ssh', address: '', port: '', driver: '', ...over });
const form = (endpoints: EndpointRow[]): HostForm => ({
  name: 'kvm',
  folderId: '',
  endpoints,
  environment: '',
  sshProfile: '',
  bmcProfile: '',
  sshUser: '',
  sshPort: '',
  jumpHost: '',
  fontSize: '',
  hostStats: '',
  tags: '',
});

describe('the New host dialog’s request', () => {
  it('sends VNC’s path and RDP’s name and sharing, off unless chosen', () => {
    const built = buildSetup(
      form([
        row(1, { address: '10.0.0.5' }),
        row(2, { kind: 'vnc', address: '127.0.0.1', via: 'ssh' }),
        row(3, { kind: 'rdp', address: '10.0.0.6', username: ' admin ', share: { clipboard: true } }),
      ]),
      false,
    );
    expect('setup' in built && built.setup.endpoints.slice(1)).toEqual([
      { kind: 'vnc', address: '127.0.0.1', port: 0, driver: '', via: 'ssh' },
      { kind: 'rdp', address: '10.0.0.6', port: 0, driver: '', via: 'network', username: 'admin', share: { drives: false, printers: false, clipboard: true } },
    ]);
  });

  it('needs an SSH endpoint to go through SSH', () => {
    const built = buildSetup(form([row(1, { kind: 'vnc', address: '127.0.0.1', via: 'ssh' })]), false);
    expect('errors' in built && built.errors['endpoints.1.address']).toMatch(/needs an SSH endpoint/);
  });
});

describe('the endpoint dialog', () => {
  async function add(hasSsh: boolean) {
    const onSave = vi.fn();
    render(EndpointDialog, { hostName: 'kvm', endpoint: null, busy: false, error: '', onSave, onClose: () => {}, hasSsh });
    await fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'vnc' } });
    return onSave;
  }

  it('suggests VNC through SSH on a host that has it, and says why', async () => {
    const onSave = await add(true);
    expect(screen.getByLabelText('Connect')).toHaveValue('ssh');
    expect(screen.getByText(/VNC is not encrypted by itself; through SSH/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Add endpoint' }));
    expect(onSave).toHaveBeenCalledWith('vnc', { address: '127.0.0.1', port: 5900, driver: '', via: 'ssh' });
  });

  it('connects directly without SSH, with the warning', async () => {
    await add(false);
    expect(screen.getByLabelText('Connect')).toHaveValue('network');
    expect(screen.getByText(/a direct connection can be read on the network/)).toBeInTheDocument();
  });

  it('has RDP’s sharing off, and says the password is never stored', async () => {
    render(EndpointDialog, { hostName: 'kvm', endpoint: null, busy: false, error: '', onSave: () => {}, onClose: () => {} });
    await fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'rdp' } });
    for (const box of screen.getAllByRole('checkbox')) expect(box).not.toBeChecked();
    expect(screen.getAllByRole('checkbox')).toHaveLength(3);
    expect(screen.getByText(/typed for each connection and never stored/)).toBeInTheDocument();
    // The web never shows the desktop's tunnel wording.
    expect(screen.queryByText(/local tunnel/)).not.toBeInTheDocument();
  });
});

describe('import texts', () => {
  it('name the VNC and RDP fields', () => {
    const issue = (code: string, field: string) => issueMessage({ code, field } as never, false);
    expect(issue('invalid_kind', 'kind')).toContain('vnc or rdp');
    expect(issue('invalid_driver', 'via')).toContain('via');
    expect(issue('invalid_ssh_user', 'username')).toContain('RDP');
  });
});
