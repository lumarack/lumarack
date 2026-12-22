import { fireEvent, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildSetup } from './newhost';
import { detailPane, hostRow, listed, openUnfiled, specs, start, unfiledPath, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const page = { status: 200, body: { hosts: [{ ...listed(specs[0]), detectedIcon: 'debian' }], next: null } };

describe('host icons', () => {
  it('draws the detected icon beside the environment tag in the tree', async () => {
    await start({ more: { [`GET ${unfiledPath}`]: page } });
    await openUnfiled();
    expect(within(hostRow('db-01')).getByTitle('Debian')).toBeInTheDocument();
    expect(within(hostRow('db-01')).getByText('lab')).toBeInTheDocument();
  });

  it('changes the icon from the detail panel, "Detected or default" first', async () => {
    const { server } = await start({
      more: {
        [`GET ${unfiledPath}`]: page,
        [`PATCH ${ws}/hosts/h1`]: { status: 200, body: { id: 'h1', folderId: null, name: 'db-01', icon: 'router' } },
      },
    });
    await openUnfiled();
    await fireEvent.click(hostRow('db-01'));
    await fireEvent.click(await within(detailPane()).findByRole('button', { name: 'Change icon' }));
    const select = within(screen.getByRole('dialog', { name: 'Icon of db-01' })).getByLabelText('Icon');
    expect(within(select).getAllByRole('option')[0]).toHaveTextContent('Detected or default');
    await fireEvent.change(select, { target: { value: 'router' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save icon' }));
    await vi.waitFor(() => expect(server.bodyOf('PATCH', `${ws}/hosts/h1`)).toEqual({ icon: 'router' }));
  });
});

describe('the icon of a new host', () => {
  it('is sent only when chosen', () => {
    const form = { name: 'a', folderId: null, endpoints: [], environment: '', sshProfile: '', bmcProfile: '', sshUser: '', sshPort: '', jumpHost: '', fontSize: '', hostStats: '' as const, tags: '' };
    expect(buildSetup({ ...form, icon: 'switch' }, false)).toMatchObject({ setup: { icon: 'switch' } });
    expect(buildSetup({ ...form, icon: '' }, false)).not.toHaveProperty('setup.icon');
  });
});
