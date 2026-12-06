// The New host dialog's logic (U1): paste parsing, the request it builds,
// where a refusal goes, and what a setting inherits.
import { describe, expect, it } from 'vitest';
import type { ResolvedSetting, ResolvedSettings } from './api';
import { settingKeys } from './api';
import { buildSetup, errorPlace, inheritedText, parseTarget, type EndpointRow, type HostForm } from './newhost';

describe('parseTarget', () => {
  it.each([
    ['root@10.0.0.5:2222', { user: 'root', address: '10.0.0.5', port: 2222 }],
    ['root@db-01.example.net', { user: 'root', address: 'db-01.example.net', port: null }],
    ['10.0.0.5:22', { user: null, address: '10.0.0.5', port: 22 }],
    ['ssh://admin@web-01:2200/', { user: 'admin', address: 'web-01', port: 2200 }],
    ['SSH://web-01', { user: null, address: 'web-01', port: null }],
    ['[2001:db8::5]:22', { user: null, address: '2001:db8::5', port: 22 }],
    ['ops@[2001:db8::5]', { user: 'ops', address: '2001:db8::5', port: null }],
    ['  root@10.0.0.5  ', { user: 'root', address: '10.0.0.5', port: null }],
  ])('reads %s', (text, want) => {
    expect(parseTarget(text)).toEqual(want);
  });

  it.each([
    ['a plain address', '10.0.0.5'],
    ['a plain IPv6 address', '2001:db8::5'],
    ['another scheme', 'https://10.0.0.5:443'],
    ['a password', 'root:secret@10.0.0.5'],
    ['a path', 'ssh://root@10.0.0.5/etc'],
    ['a port out of range', 'root@10.0.0.5:70000'],
    ['an option as user', '-oProxyCommand=x@10.0.0.5'],
    ['spaces', 'root@10.0.0.5 22'],
    ['an empty host', 'root@'],
    ['an unclosed bracket', '[2001:db8::5:22'],
    ['a password with @', 'Adm1n@prod2024'],
    ['a short password with @', 'abc@defgh'],
  ])('leaves %s alone', (_, text) => {
    expect(parseTarget(text)).toBeNull();
  });
});

const row = (key: number, over: Partial<EndpointRow> = {}): EndpointRow => ({ key, kind: 'ssh', address: '', port: '', driver: '', ...over });

const form = (over: Partial<HostForm> = {}): HostForm => ({
  name: 'web-01',
  folderId: 'f1',
  endpoints: [row(0)],
  environment: '',
  sshProfile: '',
  bmcProfile: '',
  sshUser: '',
  sshPort: '',
  jumpHost: '',
  fontSize: '',
  hostStats: '',
  tags: '',
  ...over,
});

describe('buildSetup', () => {
  it('sends only what the host sets itself; empty rows and fields inherit', () => {
    expect(buildSetup(form(), true)).toEqual({
      setup: { name: 'web-01', folderId: 'f1', endpoints: [], tags: [], settings: {} },
    });
  });

  it('builds every part with numbers for ports and the font size', () => {
    const out = buildSetup(
      form({
        endpoints: [row(0, { address: ' 10.0.0.5 ' }), row(1, { kind: 'bmc', address: '10.0.1.5', port: '8443', driver: 'idrac' })],
        environment: 'prod',
        sshProfile: 'p1',
        bmcProfile: 'p2',
        sshUser: 'root',
        sshPort: '2222',
        jumpHost: 'h9',
        fontSize: '18',
        tags: 'role:web\n\nrack:a12',
      }),
      true,
    );
    expect(out).toEqual({
      setup: {
        name: 'web-01',
        folderId: 'f1',
        endpoints: [
          { kind: 'ssh', address: '10.0.0.5', port: 0, driver: '' },
          { kind: 'bmc', address: '10.0.1.5', port: 8443, driver: 'idrac' },
        ],
        tags: ['role:web', 'rack:a12'],
        settings: {
          environment: 'prod',
          ssh_credential_profile: 'p1',
          bmc_credential_profile: 'p2',
          jump_host: 'h9',
          ssh_user: 'root',
          ssh_port: 2222,
          terminal_font_size: 18,
        },
      },
    });
  });

  it('never sends a profile for a user who may not assign one (T45)', () => {
    const out = buildSetup(form({ sshProfile: 'p1', bmcProfile: 'p2' }), false);
    expect('setup' in out && out.setup.settings).toEqual({});
  });

  it('names each field it refuses', () => {
    const out = buildSetup(
      form({
        name: ' ',
        endpoints: [row(4, { address: 'https://10.0.0.5' }), row(5, { port: '99999' })],
        sshUser: '-o',
        sshPort: 'x',
        fontSize: '40',
        tags: 'novalue',
      }),
      true,
    );
    expect('errors' in out && Object.keys(out.errors).sort()).toEqual([
      'endpoints.4.address',
      'endpoints.5.address',
      'endpoints.5.port',
      'name',
      'ssh_port',
      'ssh_user',
      'tags',
      'terminal_font_size',
    ]);
  });
});

describe('errorPlace', () => {
  const rows = [row(7), row(9)];
  it('puts an endpoint refusal next to the row the server names', () => {
    expect(errorPlace('Endpoint 2: The port must be between 1 and 65535.', rows)).toEqual({
      field: 'endpoints.9.address',
      message: 'The port must be between 1 and 65535.',
    });
  });
  it('puts settings, tags and name refusals with their sections', () => {
    expect(errorPlace('Settings: Only workspace admins can change which credential profile a host uses.', rows).field).toBe('settings');
    expect(errorPlace('Tags: Tags are at most 64 distinct key:value tags.', rows).field).toBe('tags');
    expect(errorPlace('A host with that name already exists in this workspace.', rows).field).toBe('name');
    expect(errorPlace('Something went wrong on the server.', rows).field).toBe('form');
  });
});

describe('inheritedText', () => {
  const unset: ResolvedSetting = { value: null, source: 'default', folderId: null, path: [], name: null };
  const resolved = (over: Partial<ResolvedSettings>) =>
    ({ ...Object.fromEntries(settingKeys.map((k) => [k, unset])), ...over }) as ResolvedSettings;
  const fromFolder = (value: unknown, name: string | null = null): ResolvedSetting => ({
    value,
    source: 'folder',
    folderId: 'f1',
    path: ['Frankfurt', 'DC1'],
    name,
  });

  it('says the value and the folder it comes from', () => {
    const r = resolved({ environment: fromFolder('prod'), ssh_credential_profile: fromFolder('p1', 'DC1 root key') });
    expect(inheritedText('environment', r, () => undefined)).toBe('prod, from Frankfurt / DC1');
    expect(inheritedText('ssh_credential_profile', r, () => undefined)).toBe('DC1 root key, from Frankfurt / DC1');
  });

  it('names the built-in defaults and unset settings', () => {
    expect(inheritedText('terminal_font_size', null, () => undefined)).toBe('14, the default');
    expect(inheritedText('ssh_port', resolved({}), () => undefined)).toBe('22, the default');
    expect(inheritedText('jump_host', resolved({}), () => undefined)).toBe('Not set by any folder');
  });
});
