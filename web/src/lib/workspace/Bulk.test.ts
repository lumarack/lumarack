import { fireEvent, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { hostRow, openUnfiled, press, start, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const preview = `${ws}/hosts/bulk/preview`;
const apply = `${ws}/hosts/bulk/apply`;
const answer = (hosts: object[]) => ({ status: 200, body: { hosts } });
const two = [
  { id: 'h1', name: 'db-01', environment: 'lab' },
  { id: 'h7', name: 'live-01', environment: 'prod' },
];

async function chooseTwo() {
  await fireEvent.click(hostRow('db-01'), { ctrlKey: true });
  await fireEvent.click(hostRow('live-01'), { ctrlKey: true });
}

const dialog = () => screen.getByRole('dialog', { name: 'Edit 2 hosts' });
const button = (name: string) => within(dialog()).getByRole('button', { name });

describe('editing several hosts', () => {
  it('chooses with Ctrl click, Ctrl+Space and Shift+Down, and clears with Escape', async () => {
    await start();
    await openUnfiled();
    await chooseTwo();
    expect(screen.getByRole('button', { name: 'Edit 2 hosts…' })).toBeInTheDocument();
    expect(hostRow('db-01')).toHaveAttribute('aria-checked', 'true');
    expect(hostRow('bmc-01')).toHaveAttribute('aria-checked', 'false');
    await press(hostRow('db-01'), ' ', { ctrlKey: true });
    expect(screen.getByRole('button', { name: 'Edit 1 host…' })).toBeInTheDocument();
    await press(hostRow('db-01'), 'Escape');
    expect(screen.queryByRole('button', { name: /^Edit \d/ })).not.toBeInTheDocument();
    await press(hostRow('db-01'), 'ArrowDown', { shiftKey: true });
    expect(screen.getByRole('button', { name: 'Edit 2 hosts…' })).toBeInTheDocument();
  });

  it('offers no choosing to a viewer', async () => {
    await start({ role: 'viewer' });
    await openUnfiled();
    await fireEvent.click(hostRow('db-01'), { ctrlKey: true });
    expect(screen.queryByRole('button', { name: /^Edit \d/ })).not.toBeInTheDocument();
  });

  it('previews first, shows each refusal, and applies', async () => {
    const { server } = await start({
      role: 'operator',
      more: {
        [`POST ${preview}`]: answer([two[0], { ...two[1], error: 'Your role does not allow this change.' }]),
        [`POST ${apply}`]: answer([two[0], { ...two[1], error: 'Your role does not allow this change.' }]),
      },
    });
    await openUnfiled();
    await chooseTwo();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit 2 hosts…' }));
    expect(within(dialog()).queryByRole('option', { name: /credential profile/ })).not.toBeInTheDocument();
    await fireEvent.change(within(dialog()).getByLabelText('Change'), { target: { value: 'environment' } });
    await fireEvent.change(within(dialog()).getByLabelText('Environment'), { target: { value: 'staging' } });
    await fireEvent.click(button('Preview'));
    expect(await within(dialog()).findByText('Your role does not allow this change.')).toBeInTheDocument();
    expect(server.writes().map((c) => c.path)).toEqual([preview]);
    await fireEvent.click(button('Change 1 host'));
    expect(await within(dialog()).findByText(/1 host changed, 1 left as they were/)).toBeInTheDocument();
    expect(server.bodyOf('POST', apply)).toEqual({ hosts: ['h1', 'h7'], action: 'environment', value: 'staging' });
  });

  it('needs "prod" typed to delete prod hosts', async () => {
    const { server } = await start({ more: { [`POST ${preview}`]: answer(two), [`POST ${apply}`]: answer(two) } });
    await openUnfiled();
    await chooseTwo();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit 2 hosts…' }));
    await fireEvent.change(within(dialog()).getByLabelText('Change'), { target: { value: 'delete' } });
    await fireEvent.click(button('Preview'));
    const word = await within(dialog()).findByLabelText('Type prod to delete prod hosts');
    expect(button('Delete 2 hosts')).toBeDisabled();
    await fireEvent.input(word, { target: { value: 'prod' } });
    await fireEvent.click(button('Delete 2 hosts'));
    expect(await within(dialog()).findByText('2 hosts deleted.')).toBeInTheDocument();
    expect(server.bodyOf('POST', apply)).toEqual({ hosts: ['h1', 'h7'], action: 'delete', confirm: 'prod', prod: ['h7'] });
  });

  it('leaves a host alone that the list could not read', async () => {
    const [a, b] = two;
    const { server } = await start({
      more: { [`POST ${preview}`]: answer([{ id: a.id, name: '', error: 'Something went wrong.' }, b]), [`POST ${apply}`]: answer([b]) },
    });
    await openUnfiled();
    await chooseTwo();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit 2 hosts…' }));
    await fireEvent.change(within(dialog()).getByLabelText('Change'), { target: { value: 'delete' } });
    await fireEvent.click(button('Preview'));
    await fireEvent.input(await within(dialog()).findByLabelText('Type prod to delete prod hosts'), { target: { value: 'prod' } });
    await fireEvent.click(button('Delete 1 host'));
    expect(await within(dialog()).findByText(/1 host deleted, 1 left as they were/)).toBeInTheDocument();
    expect(server.bodyOf('POST', apply)).toEqual({ hosts: ['h7'], action: 'delete', confirm: 'prod', prod: ['h7'] });
  });

  it('shows the list again when another host became prod since the preview', async () => {
    const [a, b] = two;
    const { server } = await start({
      more: { [`POST ${preview}`]: [answer(two), answer([{ ...a, environment: 'prod' }, b])], [`POST ${apply}`]: [{ status: 409, body: { error: 'Look again.' } }, answer(two)] },
    });
    await openUnfiled();
    await chooseTwo();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit 2 hosts…' }));
    await fireEvent.change(within(dialog()).getByLabelText('Change'), { target: { value: 'delete' } });
    await fireEvent.click(button('Preview'));
    await fireEvent.input(await within(dialog()).findByLabelText('Type prod to delete prod hosts'), { target: { value: 'prod' } });
    await fireEvent.click(button('Delete 2 hosts'));
    expect(await within(dialog()).findByText('Look again.')).toBeInTheDocument();
    const word = within(dialog()).getByLabelText('Type prod to delete prod hosts');
    expect(word).toHaveValue('');
    await fireEvent.input(word, { target: { value: 'prod' } });
    await fireEvent.click(button('Delete 2 hosts'));
    await within(dialog()).findByText('2 hosts deleted.');
    expect(server.bodyOf('POST', apply)).toMatchObject({ prod: ['h1', 'h7'] });
  });
});
