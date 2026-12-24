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
  body: { name: 'Ollama', provider: 'local', address: 'http://127.0.0.1:11434/v1', model: 'llama', system: 'You help.', message: 'Task:\nlist\u034f', redacted: 2, fallback: false, unencrypted: true, hash },
});
const job = (state: string, text = '', more: object = {}): Reply => ({ status: state === 'running' && !text ? 202 : 200, body: { id: 'ab12', state, text, ...more } });
const fence = '```';
const offer = (id: string, name: string, isDefault = false) => ({ id, name, provider: 'local', address: 'http://127.0.0.1:11434/v1', model: 'llama', default: isDefault });
const offered = (...providers: object[]): Reply => ({ status: 200, body: { enabled: providers.length > 0, providers } });

function open(routes: Record<string, Reply | Reply[]>, props: Record<string, unknown> = {}) {
  const server = fakeServer({ [`GET ${ws}`]: offered(offer('p1', 'Ollama', true)), ...routes });
  const view = render(AssistantDialog, {
    context: apiContext(new Api(() => {})),
    props: { workspace: 'w1', hosts: [{ id: 'h1', name: 'db-01' }, { id: 'h2', name: 'db-02' }], onClose: () => {}, ...props },
  });
  return { server, ...view };
}

const button = (name: string | RegExp) => screen.getByRole('button', { name });
const type = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
/** Until a provider is there to choose. */
const ready = () => waitFor(() => expect(screen.getByLabelText('Provider')).toBeEnabled());
const show = async () => {
  await ready();
  await fireEvent.click(button('Show what will be sent'));
};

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
    expect(screen.queryByRole('button', { name: /^Send/ })).toBeNull();
    await type('Question', 'list');
    await fireEvent.click(button('Remove db-02'));
    await show();
    const shown = await screen.findByRole('region', { name: 'What will be sent' });
    expect(shown).toHaveTextContent('http://127.0.0.1:11434/v1');
    expect(shown).toHaveTextContent('2 parts were blanked out');
    expect(shown).toHaveTextContent('can miss some');
    expect(shown).toHaveTextContent('without encryption');
    expect(within(shown).getByLabelText('Message')).toHaveTextContent('list⟨U+034F⟩');
    expect(server.writes()).toHaveLength(1);

    await fireEvent.click(button('Send to Ollama'));
    expect(server.bodyOf('POST', `${ws}/requests`)).toEqual({ kind: 'command', question: 'list', hostIds: ['h1'], text: '', providerId: 'p1', hash: 'h-1' });
    const answer = await screen.findByRole('group', { name: 'Answer' }, { timeout: 3000 });
    // Text only: no element of the model's making.
    expect(screen.getByText('The answer from Ollama is complete.')).toBeInTheDocument();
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
    await show();
    await screen.findByRole('button', { name: 'Send to Ollama' });
    await fireEvent.click(button('Remove db-01'));
    expect(screen.queryByRole('button', { name: /^Send/ })).toBeNull();
  });

  it('starts as Explain with the selected text, and says why nothing was sent', async () => {
    const { server } = open(
      { [`POST ${ws}/preview`]: preview('h-1'), [`POST ${ws}/requests`]: { status: 409, body: { error: 'What would be sent has changed.' } } },
      { text: 'kernel: oops' },
    );
    expect(screen.getByLabelText<HTMLSelectElement>('What is wanted').value).toBe('explain');
    await show();
    expect(server.bodyOf('POST', `${ws}/preview`)).toMatchObject({ kind: 'explain', text: 'kernel: oops' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Send to Ollama' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('has changed');
    expect(screen.queryByRole('button', { name: /^Send/ })).toBeNull();
  });

  it.each(['Cancel request', 'closing'])('stops the running request by %s', async (how) => {
    const { server, unmount } = open({
      [`POST ${ws}/preview`]: preview('h-1'),
      [`POST ${ws}/requests`]: job('running'),
      [`DELETE ${ws}/requests/ab12`]: { status: 204 },
    });
    await type('Question', 'list');
    await show();
    await fireEvent.click(await screen.findByRole('button', { name: 'Send to Ollama' }));
    await screen.findByRole('button', { name: 'Cancel request' });
    if (how === 'closing') unmount();
    else await fireEvent.click(button(how));
    await waitFor(() => expect(server.writes().some((c) => c.method === 'DELETE')).toBe(true));
  });
});

describe('choosing a provider', () => {
  const two = [offer('p1', 'Claude'), offer('p2', 'Ollama')];
  const select = () => screen.getByLabelText<HTMLSelectElement>('Provider');

  it('asks the user to choose when none is the default, and discards the preview on a change', async () => {
    const { server } = open({ [`GET ${ws}`]: offered(...two), [`POST ${ws}/preview`]: preview('h-1') });
    await type('Question', 'list');
    await ready();
    expect(select().value).toBe('');
    expect(button('Show what will be sent')).toBeDisabled();
    await fireEvent.change(select(), { target: { value: 'p2' } });
    await fireEvent.click(button('Show what will be sent'));
    const shown = await screen.findByRole('region', { name: 'What will be sent' });
    expect(shown).toHaveTextContent('Ollama (Local model)');
    expect(server.bodyOf('POST', `${ws}/preview`)).toMatchObject({ providerId: 'p2' });
    await fireEvent.change(select(), { target: { value: 'p1' } });
    expect(screen.queryByRole('button', { name: /^Send/ })).toBeNull();
  });

  it('preselects the default', async () => {
    open({ [`GET ${ws}`]: offered(offer('p2', 'Ollama', true), offer('p1', 'Claude')) });
    await waitFor(() => expect(select().value).toBe('p2'));
  });

  it('never moves to another provider when the chosen one is gone', async () => {
    const { server } = open({
      [`GET ${ws}`]: [offered(offer('p1', 'Claude', true), offer('p2', 'Ollama')), offered(offer('p2', 'Ollama', true))],
      [`POST ${ws}/preview`]: { status: 409, body: { error: 'This AI provider is turned off or gone. Choose another one.' } },
    });
    await type('Question', 'list');
    await show();
    expect(await screen.findByRole('alert')).toHaveTextContent('turned off or gone');
    await waitFor(() => expect(select().value).toBe(''));
    expect(button('Show what will be sent')).toBeDisabled();
    expect(server.writes()).toHaveLength(1);
  });

  it('says when no provider is turned on', async () => {
    open({ [`GET ${ws}`]: offered() });
    expect(await screen.findByText('No AI provider is turned on.')).toBeInTheDocument();
    expect(select()).toBeDisabled();
  });
});

describe('the assistant’s settings', () => {
  const path = '/api/admin/assistant';
  const claude = { id: 'p1', name: 'Claude', enabled: true, default: true, provider: 'claude', baseUrl: 'https://api.anthropic.com', model: 'claude-opus-5-6', hasKey: true, dailyLimit: 200 };
  const local = { id: 'p2', name: 'Ollama', enabled: false, default: false, provider: 'local', baseUrl: 'http://127.0.0.1:11434/v1', model: 'llama', hasKey: false, dailyLimit: 50 };
  const listed = (...providers: object[]): Reply => ({ status: 200, body: { providers } });

  function start(routes: Record<string, Reply | Reply[]>) {
    const server = fakeServer(routes);
    render(AssistantSettings, { context: apiContext(new Api(() => {})) });
    return server;
  }

  it('lists the providers', async () => {
    start({ [`GET ${path}`]: listed(claude, local) });
    const rows = within(await screen.findByRole('list', { name: 'AI providers' })).getAllByRole('listitem');
    expect(rows[0]).toHaveTextContent('Claude Default Claude API, claude-opus-5-6. On. A key is stored.');
    expect(rows[1]).toHaveTextContent('Ollama Local model, llama. Off. No key stored.');
    expect(within(rows[0]).queryByRole('button', { name: /default/ })).toBeNull();
    expect(within(rows[1]).getByRole('button', { name: 'Make Ollama the default' })).toBeInTheDocument();
  });

  it('adds a provider with a name suggested from its kind', async () => {
    const server = start({ [`GET ${path}`]: listed(claude), [`POST ${path}`]: { status: 200, body: local } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Add provider' }));
    const name = screen.getByLabelText<HTMLInputElement>('Name');
    expect(name.value).toBe('Claude 2');
    expect(screen.getByText(/30-day data retention/)).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'local' } });
    expect(name.value).toBe('Local model');
    expect(screen.getByLabelText<HTMLInputElement>('Address').value).toBe('http://127.0.0.1:11434/v1');
    expect(screen.getByLabelText<HTMLInputElement>('Model').value).toBe('');
    await type('Name', 'Ollama');
    await type('Model', 'llama');
    await fireEvent.click(button('Save provider'));
    expect(server.bodyOf('POST', path)).toEqual({
      name: 'Ollama',
      enabled: false,
      default: false,
      provider: 'local',
      baseUrl: 'http://127.0.0.1:11434/v1',
      model: 'llama',
      dailyLimit: 200,
      apiKey: '',
      removeKey: false,
    });
    expect(await screen.findByText('Saved Ollama.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('never shows the key, warns that a new address drops it, and saves', async () => {
    const server = start({ [`GET ${path}`]: listed(claude), [`PUT ${path}/p1`]: { status: 200, body: claude } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit Claude' }));
    const key = screen.getByLabelText<HTMLInputElement>('API key');
    expect(key.type).toBe('password');
    expect(key.value).toBe('');
    expect(screen.getByText(/A key is stored\. Leave this empty/)).toBeInTheDocument();
    await type('Address', 'https://gateway.example.com');
    expect(screen.getByText(/Saving drops the stored key/)).toBeInTheDocument();
    await fireEvent.input(key, { target: { value: 'sk-test-value' } });
    await fireEvent.click(button('Save provider'));
    expect(server.bodyOf('PUT', `${path}/p1`)).toEqual({
      name: 'Claude',
      enabled: true,
      default: true,
      provider: 'claude',
      baseUrl: 'https://gateway.example.com',
      model: 'claude-opus-5-6',
      dailyLimit: 200,
      apiKey: 'sk-test-value',
      removeKey: false,
    });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('shows a refusal in the form', async () => {
    start({ [`GET ${path}`]: listed(claude), [`PUT ${path}/p1`]: { status: 409, body: { error: 'Another provider has this name.' } } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit Claude' }));
    await fireEvent.click(button('Save provider'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Another provider has this name.');
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('makes a provider the default without sending a key', async () => {
    const server = start({ [`GET ${path}`]: listed(claude, local), [`PUT ${path}/p2`]: { status: 200, body: { ...local, default: true } } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Make Ollama the default' }));
    expect(await screen.findByText('Ollama is the default now.')).toBeInTheDocument();
    expect(server.bodyOf('PUT', `${path}/p2`)).toMatchObject({ name: 'Ollama', default: true, enabled: false, apiKey: '', removeKey: false });
  });

  it('removes after a confirmation that names it, and says there is no default now', async () => {
    const server = start({ [`GET ${path}`]: [listed(claude, local), listed(local)], [`DELETE ${path}/p1`]: { status: 204 } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Remove Claude' }));
    const dialog = screen.getByRole('dialog', { name: 'Remove Claude?' });
    expect(server.writes()).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove Claude' }));
    expect(await screen.findByText('Removed Claude. No provider is the default now.')).toBeInTheDocument();
    expect(server.writes().map((c) => c.method)).toEqual(['DELETE']);
    expect(screen.queryByRole('button', { name: 'Edit Claude' })).toBeNull();
  });

  it.each([
    [true, true],
    [false, false],
  ])('is on the Settings page for an instance admin only', (instanceAdmin, onPage) => {
    fakeServer({
      'GET /api/prefs/settings': { status: 200, body: { settings: {} } },
      'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
      [`GET ${path}`]: listed(claude),
    });
    const context = new Map<symbol, unknown>([...apiContext(new Api(() => {})), ...shellContext({ logout: () => {}, instanceAdmin: () => instanceAdmin })]);
    render(SettingsScreen, { context });
    expect(screen.queryByRole('heading', { name: 'Assistant' }) !== null).toBe(onPage);
  });
});
