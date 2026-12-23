import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import SettingsScreen from '../settings/SettingsScreen.svelte';
import AssistantDialog from './AssistantDialog.svelte';
import AssistantSettings from './AssistantSettings.svelte';

const ws = '/api/workspaces/w1/assistant';
const preview = (hash: string): Reply => ({
  status: 200,
  body: { provider: 'local', address: 'http://127.0.0.1:11434/v1', model: 'llama', system: 'You help.', message: 'Task:\nlist\u034f', redacted: 2, fallback: false, unencrypted: true, hash },
});
const job = (state: string, text = '', more: object = {}): Reply => ({ status: state === 'running' && !text ? 202 : 200, body: { id: 'ab12', state, text, ...more } });
const fence = '```';

function open(routes: Record<string, Reply | Reply[]>, props: Record<string, unknown> = {}) {
  const server = fakeServer(routes);
  const view = render(AssistantDialog, {
    context: apiContext(new Api(() => {})),
    props: { workspace: 'w1', hosts: [{ id: 'h1', name: 'db-01' }, { id: 'h2', name: 'db-02' }], onClose: () => {}, ...props },
  });
  return { server, ...view };
}

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const type = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

afterEach(() => vi.unstubAllGlobals());

describe('asking the assistant', () => {
  it('shows what will be sent first, and sends it with its hash', async () => {
    const onRun = vi.fn();
    const { server } = open(
      {
        [`POST ${ws}/preview`]: preview('h-1'),
        [`POST ${ws}/requests`]: job('running'),
        [`GET ${ws}/requests/ab12`]: job('done', `<img src=x> [a](http://x)\n${fence}\nuptime\n${fence}\n${fence}\nrm -rf /tmp/a\u202e\n${fence}`),
      },
      { onRun },
    );
    expect(screen.queryByRole('button', { name: 'Send' })).toBeNull();
    await type('Question', 'list');
    await fireEvent.click(button('Remove db-02'));
    await fireEvent.click(button('Show what will be sent'));
    const shown = await screen.findByRole('region', { name: 'What will be sent' });
    expect(shown).toHaveTextContent('http://127.0.0.1:11434/v1');
    expect(shown).toHaveTextContent('2 parts were blanked out');
    expect(shown).toHaveTextContent('can miss some');
    expect(shown).toHaveTextContent('without encryption');
    expect(within(shown).getByLabelText('Message')).toHaveTextContent('list⟨U+034F⟩');
    expect(server.writes()).toHaveLength(1);

    await fireEvent.click(button('Send'));
    expect(server.bodyOf('POST', `${ws}/requests`)).toEqual({ kind: 'command', question: 'list', hostIds: ['h1'], text: '', hash: 'h-1' });
    const answer = await screen.findByRole('group', { name: 'Answer' }, { timeout: 3000 });
    // Text only: no element of the model's making.
    expect(answer.querySelector('img, a')).toBeNull();
    expect(answer).toHaveTextContent('<img src=x> [a](http://x)');
    const bad = within(answer).getByRole('group', { name: 'Command block 2' });
    expect(bad).toHaveTextContent('rm -rf /tmp/a⟨U+202E⟩');
    expect(bad).toHaveTextContent('Risky command: deletes files and folders recursively');
    expect(bad).toHaveTextContent('cannot be copied or carried on');
    expect(within(bad).queryByRole('button')).toBeNull();
    await fireEvent.click(button(/^Open in Run command/));
    expect(onRun).toHaveBeenCalledWith('uptime', ['h1']);
  });

  it('discards the preview when anything changes', async () => {
    open({ [`POST ${ws}/preview`]: preview('h-1') });
    await type('Question', 'list');
    await fireEvent.click(button('Show what will be sent'));
    await screen.findByRole('button', { name: 'Send' });
    await fireEvent.click(button('Remove db-01'));
    expect(screen.queryByRole('button', { name: 'Send' })).toBeNull();
  });

  it('starts as Explain with the selected text, and says why nothing was sent', async () => {
    const { server } = open(
      { [`POST ${ws}/preview`]: preview('h-1'), [`POST ${ws}/requests`]: { status: 409, body: { error: 'What would be sent has changed.' } } },
      { text: 'kernel: oops' },
    );
    expect(screen.getByLabelText<HTMLSelectElement>('What is wanted').value).toBe('explain');
    await fireEvent.click(button('Show what will be sent'));
    expect(server.bodyOf('POST', `${ws}/preview`)).toMatchObject({ kind: 'explain', text: 'kernel: oops' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Send' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('has changed');
    expect(screen.queryByRole('button', { name: 'Send' })).toBeNull();
  });

  it.each(['Cancel request', 'closing'])('stops the running request by %s', async (how) => {
    const { server, unmount } = open({
      [`POST ${ws}/preview`]: preview('h-1'),
      [`POST ${ws}/requests`]: job('running'),
      [`DELETE ${ws}/requests/ab12`]: { status: 204 },
    });
    await type('Question', 'list');
    await fireEvent.click(button('Show what will be sent'));
    await fireEvent.click(await screen.findByRole('button', { name: 'Send' }));
    await screen.findByRole('button', { name: 'Cancel request' });
    if (how === 'closing') unmount();
    else await fireEvent.click(button(how));
    await waitFor(() => expect(server.writes().some((c) => c.method === 'DELETE')).toBe(true));
  });
});

describe('the assistant’s settings', () => {
  const path = '/api/admin/assistant';
  const stored = { enabled: true, provider: 'claude', baseUrl: 'https://api.anthropic.com', model: 'claude-opus-5-6', hasKey: true, dailyLimit: 200 };

  function start(body: object) {
    const server = fakeServer({ [`GET ${path}`]: { status: 200, body }, [`PUT ${path}`]: { status: 200, body: stored } });
    render(AssistantSettings, { context: apiContext(new Api(() => {})) });
    return server;
  }

  it('offers the defaults while nothing is set up', async () => {
    start({ enabled: false, provider: '', baseUrl: '', model: '', hasKey: false, dailyLimit: 200 });
    expect((await screen.findByLabelText<HTMLInputElement>('Address')).value).toBe('https://api.anthropic.com');
    expect(screen.getByLabelText<HTMLInputElement>('Model').value).toBe('claude-opus-5-6');
    expect(screen.getByText(/30-day data retention/)).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'local' } });
    expect(screen.getByLabelText<HTMLInputElement>('Address').value).toBe('http://127.0.0.1:11434/v1');
    expect(screen.getByLabelText<HTMLInputElement>('Model').value).toBe('');
  });

  it('never shows the key, warns that a new address drops it, and saves', async () => {
    const server = start(stored);
    const key = await screen.findByLabelText<HTMLInputElement>('API key');
    expect(key.type).toBe('password');
    expect(key.value).toBe('');
    expect(screen.getByText(/A key is stored/)).toBeInTheDocument();
    await type('Address', 'https://gateway.example.com');
    expect(screen.getByText(/Saving drops the stored key/)).toBeInTheDocument();
    await fireEvent.input(key, { target: { value: 'sk-test-value' } });
    await fireEvent.click(button('Save assistant'));
    expect(server.bodyOf('PUT', path)).toEqual({
      enabled: true,
      provider: 'claude',
      baseUrl: 'https://gateway.example.com',
      model: 'claude-opus-5-6',
      dailyLimit: 200,
      apiKey: 'sk-test-value',
      removeKey: false,
    });
    await waitFor(() => expect(key.value).toBe(''));
  });

  it.each([
    [true, true],
    [false, false],
  ])('is on the Settings page for an instance admin only', (instanceAdmin, offered) => {
    fakeServer({
      'GET /api/prefs/settings': { status: 200, body: { settings: {} } },
      'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
      [`GET ${path}`]: { status: 200, body: stored },
    });
    const context = new Map<symbol, unknown>([...apiContext(new Api(() => {})), ...shellContext({ logout: () => {}, instanceAdmin: () => instanceAdmin })]);
    render(SettingsScreen, { context });
    expect(screen.queryByRole('heading', { name: 'Assistant' }) !== null).toBe(offered);
  });
});
