import { fireEvent, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { detailPane, hostRow, listed, openUnfiled, press, specs, start, unfiledPath, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const copy = { id: 'h9', folderId: null, name: 'db-01 (copy)', endpoints: [], tags: [] };

async function duplicate(body: object, role = 'admin') {
  const page = (hosts: object[]) => ({ status: 200, body: { hosts, next: null } });
  const all = specs.map(listed);
  const started = await start({
    role,
    more: {
      [`POST ${ws}/hosts/h1/duplicate`]: { status: 201, body },
      [`GET ${unfiledPath}`]: [page(all), page([...all, { ...listed(specs[0]), id: 'h9', name: 'db-01 (copy)' }])],
      [`GET ${ws}/hosts/h9`]: { status: 200, body: { host: { ...listed(specs[0]), id: 'h9', name: 'db-01 (copy)', notes: '' }, endpoints: [] } },
      [`GET ${ws}/hosts/h9/settings`]: { status: 404, body: { error: 'none' } },
    },
  });
  await openUnfiled();
  await press(hostRow('db-01'), 'F10', { shiftKey: true });
  await fireEvent.click(within(screen.getByRole('menu', { name: 'Actions for db-01' })).getByRole('menuitem', { name: 'Duplicate' }));
  return started;
}

describe('duplicate a host', () => {
  it('posts, then says pins must be confirmed again', async () => {
    const { server } = await duplicate(copy);
    const next = await within(detailPane()).findByRole('region', { name: 'Next steps for db-01 (copy)' });
    expect(next).toHaveTextContent('must be confirmed again');
    expect(next).not.toHaveTextContent('Credential profiles were not assigned');
    expect(server.writes().map((c) => c.path)).toContain(`${ws}/hosts/h1/duplicate`);
  });

  it('says that only admins may assign the profiles that were left out', async () => {
    await duplicate({ ...copy, skippedProfiles: true }, 'operator');
    const next = await within(detailPane()).findByRole('region', { name: 'Next steps for db-01 (copy)' });
    expect(next).toHaveTextContent('Credential profiles were not assigned, because only admins may');
  });

  it('is not offered to a viewer', async () => {
    await start({ role: 'viewer' });
    await openUnfiled();
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    expect(screen.queryByRole('menuitem', { name: 'Duplicate' })).not.toBeInTheDocument();
  });
});
