import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { host, runInfo } from '../runs/fixtures.test-util';
import { hostile, preview, runbook, summary } from './fixtures.test-util';
import { handOffRunbook } from '../macros/handoff';
import { shellContext } from '../shell';
import Runbooks from './Runbooks.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/runbooks';
const ws = (role: string, runFleet: boolean, limited = false): Reply => ({
  status: 200,
  body: { workspaces: [{ id: 'w1', name: 'Client A', role, runFleet, limited }] },
});

function routes(extra: Record<string, Reply | Reply[]> = {}, role = 'admin', runFleet = true) {
  return fakeServer({
    'GET /api/session': { status: 200, body: admin },
    'GET /api/workspaces': ws(role, runFleet),
    [`GET ${base}`]: { status: 200, body: { runbooks: [summary()] } },
    [`GET ${base}/rb1`]: { status: 200, body: runbook() },
    ...extra,
  });
}

async function start() {
  const api = new Api(() => {});
  await api.session();
  return render(Runbooks, { context: apiContext(api) });
}

const open = async () => fireEvent.click(await screen.findByRole('button', { name: /Open install-nginx/ }));

beforeEach(() => {
  history.replaceState(null, '', '/runbooks?w=w1');
  localStorage.clear();
});
afterEach(() => vi.unstubAllGlobals());

describe('runbook editor', () => {
  it('shows the plaintext warning and saves at the opened revision', async () => {
    const server = routes({ [`PUT ${base}/rb1`]: { status: 200, body: runbook({ revision: 3 }) } });
    await start();
    await open();
    expect(await screen.findByText(/stored in plaintext/)).toBeInTheDocument();
    expect(screen.getByText(/POSIX login shell/)).toBeInTheDocument();
    const editor = screen.getByLabelText('Runbook YAML');
    await fireEvent.input(editor, { target: { value: 'name: install-nginx\nsteps: []\n' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save new revision' }));
    expect(await screen.findByText('Saved as revision 3.')).toBeInTheDocument();
    expect(server.bodyOf('PUT', `${base}/rb1`)).toEqual({ revision: 2, body: 'name: install-nginx\nsteps: []\n' });
  });

  it('shows the server\'s line and column, never the text', async () => {
    routes({
      [`PUT ${base}/rb1`]: { status: 400, body: { code: 'invalid', line: 4, column: 3, reason: 'unknown field', error: 'The runbook is not valid: unknown field.' } },
    });
    await start();
    await open();
    await fireEvent.input(await screen.findByLabelText('Runbook YAML'), { target: { value: 'bogus: 1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save new revision' }));
    expect(await screen.findByText('Line 4, column 3: The runbook is not valid: unknown field.')).toBeInTheDocument();
  });

  it('shows no editor to a member who is not an admin', async () => {
    routes({}, 'operator');
    await start();
    await open();
    expect(await screen.findByText('Reload')).toBeInTheDocument();
    expect(screen.queryByLabelText('Runbook YAML')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New runbook' })).not.toBeInTheDocument();
  });

  it('flags a change since this browser last ran it and diffs the revisions', async () => {
    localStorage.setItem('lumarack.runbook.ran.w1.rb1', '1');
    routes({
      [`GET ${base}/rb1/revisions`]: {
        status: 200,
        body: {
          revisions: [
            { ...runbook({ revision: 2 }), manifestSha256: 'a'.repeat(64) },
            { ...runbook({ revision: 1, body: 'name: install-nginx\nsteps:\n  - name: Old\n    run: ls\n', manifestSha256: 'c'.repeat(64) }) },
          ],
        },
      },
    });
    await start();
    await open();
    expect(await screen.findByText(/changed since you last ran it/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Show the changes' }));
    const group = await screen.findByRole('group', { name: /Changes from revision 1 to 2/ });
    expect(within(group).getByText('- - name: Old')).toBeInTheDocument();
    expect(within(group).getByText('+ - name: Reload')).toBeInTheDocument();
  });
});

const detail = (status: string) => ({
  run: runInfo({ status, endedAt: status === 'running' ? null : '2026-12-16T10:00:05Z' }),
  command: 'runbook install-nginx',
  hosts: [host({ status: 'done' }), host({ seq: 1, hostId: 'h2', hostName: 'web-02', environment: 'lab', status: 'failed', reason: 'unreachable', exitCode: null })],
});

describe('running a runbook', () => {
  it('previews, escapes hostile text, confirms prod and destructive, starts and shows results', async () => {
    const server = routes({
      [`POST ${base}/rb1/preview`]: { status: 200, body: preview() },
      'POST /api/workspaces/w1/runbook-runs': { status: 202, body: { id: 'r1' } },
      'GET /api/workspaces/w1/runs/r1': { status: 200, body: detail('complete') },
    });
    const { container } = await start();
    await open();
    const dry = await screen.findByRole('button', { name: 'Preview (dry run)' });
    expect(dry).toBeDisabled();
    await fireEvent.input(screen.getByLabelText('version'), { target: { value: '1.24.0' } });
    await fireEvent.click(dry);
    expect(await screen.findByText(/Dry run: 2 hosts in 2 batches, 2 steps; 1 cannot run/)).toBeInTheDocument();
    expect(server.bodyOf('POST', `${base}/rb1/preview`)).toEqual({ revision: 2, params: { version: '1.24.0' }, concurrency: 8 });
    // Literal text: no element came from the hostile name, and the bidi override is an escape.
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText(/Install <img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
    expect(screen.getByLabelText('Final text of step 1').textContent).toContain('\\u{202e}');
    expect(screen.getByText('Batch 1:').parentElement?.textContent).toContain('web-01');
    expect(screen.getByText('No admin has confirmed the host key yet.')).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Run on 2 hosts…' }));
    const dialog = await screen.findByRole('dialog');
    const next = within(dialog).getByRole('button', { name: 'Continue' });
    expect(next).toBeDisabled();
    await fireEvent.input(within(dialog).getByLabelText('Type prod to confirm'), { target: { value: 'prod' } });
    await fireEvent.click(next);
    await fireEvent.click(await within(dialog).findByRole('button', { name: 'Run the destructive command' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', '/api/workspaces/w1/runbook-runs')).toEqual({
      previewId: 'P'.repeat(43),
      confirmEnvironment: 'prod',
      confirmDestructive: true,
    });
    expect(await screen.findByText(/Finished\. Started/)).toBeInTheDocument();
    expect(screen.getByText('The host could not be reached.')).toBeInTheDocument();
    // The grid offers no output link: the server does not serve a runbook run's output yet.
    expect(screen.queryByRole('button', { name: /output/i })).not.toBeInTheDocument();
    expect(localStorage.getItem('lumarack.runbook.ran.w1.rb1')).toBe('2');
  });

  it('says so when the runbook changed under the preview', async () => {
    routes({
      [`POST ${base}/rb1/preview`]: { status: 200, body: preview({ prod: false, destructive: false }) },
      'POST /api/workspaces/w1/runbook-runs': { status: 409, body: { code: 'runbook_changed', error: 'x' } },
    });
    await start();
    await open();
    await fireEvent.input(await screen.findByLabelText('version'), { target: { value: '1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Preview (dry run)' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Run on 2 hosts…' }));
    await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Run on 2 hosts' }));
    expect(await screen.findAllByText(/runbook changed since the preview/)).not.toHaveLength(0);
  });

  it('offers no run to a member without the grant', async () => {
    routes({}, 'viewer', false);
    await start();
    await open();
    expect(await screen.findByText(/Running a runbook needs the admin role/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Preview (dry run)' })).not.toBeInTheDocument();
  });
});

describe('a draft from the assistant', () => {
  const draft = 'name: "check"\nsteps:\n  - name: "Uptime"\n    run: |-\n      uptime\n';

  it('fills an admin’s editor and saves nothing by itself', async () => {
    const server = routes();
    handOffRunbook('w1', draft);
    await start();
    expect((await screen.findByLabelText<HTMLTextAreaElement>('Runbook YAML')).value).toBe(draft);
    expect(screen.getByText(/came from the assistant/)).toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });

  it('is not opened for another workspace', async () => {
    routes();
    handOffRunbook('w2', draft);
    await start();
    await screen.findByRole('button', { name: /Open install-nginx/ });
    expect(screen.queryByLabelText('Runbook YAML')).not.toBeInTheDocument();
  });
});

describe('create with AI', () => {
  const assistant = '/api/workspaces/w1/assistant';
  const on = { [`GET ${assistant}`]: { status: 200, body: { enabled: true, providers: [{ id: 'p1', name: 'Local', kind: 'local', address: 'a', model: 'm', default: true }] } } };
  const off = { [`GET ${assistant}`]: { status: 200, body: { enabled: false, providers: [] } } };
  const button = () => screen.findByRole('button', { name: 'Create with AI' });

  it('opens the assistant set to a runbook and sends nothing by itself', async () => {
    const server = routes(on);
    await start();
    await fireEvent.click(await button());
    const dialog = await screen.findByRole('dialog', { name: 'Assistant' });
    expect(within(dialog).getByLabelText<HTMLSelectElement>('What is wanted').value).toBe('runbook');
    expect(server.writes()).toEqual([]);
  });

  it('shows the setup hint to who can set it up', async () => {
    routes(off);
    const api = new Api(() => {});
    await api.session();
    render(Runbooks, { context: new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true })]) });
    await fireEvent.click(await button());
    expect(await screen.findByRole('dialog', { name: 'The assistant is not set up' })).toBeInTheDocument();
  });

  it.each([
    ['another member', on, 'operator'],
    ['an admin who cannot set up an assistant that is off', off, 'admin'],
  ])('is not offered to %s', async (_, extra, role) => {
    routes(extra, role);
    await start();
    await screen.findByRole('button', { name: /Open install-nginx/ });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole('button', { name: 'Create with AI' })).not.toBeInTheDocument();
  });
});
