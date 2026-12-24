// "Edit endpoints…" and "SSH settings…" in a host's row menu (R0.14 A5):
// they open the detail panel's own forms, for those who may edit.
import { fireEvent, screen, waitFor } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import { storeCollapsed } from '../shell';
import { detailPane, hostRow, openUnfiled, start, type Options } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

async function ready(options: Options = {}) {
  const started = await start({ hostClick: 'unset', ...options });
  await openUnfiled();
  return started;
}

const choose = (host: string, item: string) => chooseItem(`Actions for ${host}`, item);
const limited = (role: string) => ({
  'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role, scope: 'folders' }] } },
});
const endpoints = () => screen.getByRole('region', { name: 'Endpoints' });

describe('the host menu', () => {
  it('opens the only endpoint in its dialog', async () => {
    await ready();
    await choose('db-01', 'Edit endpoints…');
    const dialog = await screen.findByRole('dialog', { name: /endpoint/i });
    expect(dialog).toHaveTextContent('db-01');
    expect(screen.getByDisplayValue('10.0.0.1')).toBeInTheDocument();
    expect(hostRow('db-01')).toHaveAttribute('aria-selected', 'true');
  });

  it.each(['multi-01', 'none-01'])('focuses the Endpoints section of %s', async (name) => {
    const scrolled = vi.fn();
    Element.prototype.scrollIntoView = scrolled;
    await ready();
    await choose(name, 'Edit endpoints…');
    await waitFor(() => expect(endpoints()).toHaveFocus());
    expect(scrolled).toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    delete (Element.prototype as Partial<Element>).scrollIntoView;
  });

  it('works again on the host already selected', async () => {
    await ready();
    await fireEvent.click(hostRow('multi-01'), { detail: 1 });
    await screen.findByRole('region', { name: 'Endpoints' });
    await choose('multi-01', 'Edit endpoints…');
    await waitFor(() => expect(endpoints()).toHaveFocus());
  });

  it('opens the settings at the SSH login', async () => {
    await ready({ role: 'admin' });
    await choose('db-01', 'SSH settings…');
    await screen.findByRole('dialog', { name: 'Settings of host db-01' });
    const set = () => document.activeElement!.closest('fieldset')?.getAttribute('data-setting');
    await waitFor(() => expect(set()).toBe('ssh_credential_profile'));
  });

  it('skips the login a member may not set', async () => {
    await ready();
    await choose('db-01', 'SSH settings…');
    await screen.findByRole('dialog', { name: 'Settings of host db-01' });
    await waitFor(() => expect(document.activeElement!.closest('fieldset')?.getAttribute('data-setting')).toBe('jump_host'));
  });

  it('shows a collapsed detail pane', async () => {
    storeCollapsed('detail', true);
    const { container } = await ready();
    const main = container.querySelector('main')!;
    expect(main).toHaveClass('detail-closed');
    await choose('multi-01', 'Edit endpoints…');
    expect(main).not.toHaveClass('detail-closed');
    await waitFor(() => expect(endpoints()).toHaveFocus());
    expect(detailPane()).toContainElement(endpoints());
  });

  it.each([
    ['a viewer', { role: 'viewer' }],
    ['a folder-scoped viewer', { more: limited('viewer') }],
  ] as [string, Options][])('offers neither to %s', async (_, options) => {
    await ready(options);
    const names = itemNames(await openMenu('Actions for db-01'));
    expect(names).not.toContain('Edit endpoints…');
    expect(names).not.toContain('SSH settings…');
  });

  it('offers both to a folder-scoped operator', async () => {
    await ready({ more: limited('operator') });
    expect(itemNames(await openMenu('Actions for db-01'))).toEqual(expect.arrayContaining(['Edit endpoints…', 'SSH settings…']));
  });
});

describe('Install SSH key… in the host menu', () => {
  const item = 'Install SSH key…';

  it('is offered to an admin on a host with an SSH endpoint and opens the dialog', async () => {
    await ready({ role: 'admin' });
    await choose('db-01', item);
    await screen.findByRole('dialog', { name: 'Install SSH key on db-01' });
  });

  it('is not offered without an SSH endpoint', async () => {
    await ready({ role: 'admin' });
    expect(itemNames(await openMenu('Actions for bmc-01'))).not.toContain(item);
  });

  it.each([
    ['an operator', {}],
    ['a viewer', { role: 'viewer' }],
    ['a folder-scoped admin', { more: limited('admin') }],
  ] as [string, Options][])('is not offered to %s', async (_, options) => {
    await ready(options);
    expect(itemNames(await openMenu('Actions for db-01'))).not.toContain(item);
  });
});
