import { describe, expect, it } from 'vitest';
import { settingKeys, type ResolvedSetting, type ResolvedSettings } from './api';
import { inheritedChanges } from './move';

const unset: ResolvedSetting = { value: null, source: 'default', folderId: null, path: [], name: null };

function settings(over: Partial<ResolvedSettings> = {}): ResolvedSettings {
  const out = Object.fromEntries(settingKeys.map((k) => [k, unset])) as ResolvedSettings;
  return { ...out, ...over };
}

const fromFolder = (folderId: string, value: unknown, name: string | null = null): ResolvedSetting => ({
  value,
  source: 'folder',
  folderId,
  path: [],
  name,
});

describe('inheritedChanges', () => {
  it('lists the environment and profile names that a host would inherit differently', () => {
    const item = settings({
      environment: fromFolder('f1', 'staging'),
      bmc_credential_profile: fromFolder('f1', 'p1', 'DC1 iDRAC root'),
      ssh_port: fromFolder('f1', 22),
    });
    const dest = settings({
      environment: fromFolder('f2', 'prod'),
      bmc_credential_profile: fromFolder('f2', 'p2', 'DC2 iDRAC root'),
      ssh_port: fromFolder('f2', 22),
    });
    expect(inheritedChanges({ host: 'h1' }, item, dest)).toEqual([
      { key: 'environment', label: 'environment', from: 'staging', to: 'prod', profile: false },
      {
        key: 'bmc_credential_profile',
        label: 'BMC credential profile',
        from: 'DC1 iDRAC root',
        to: 'DC2 iDRAC root',
        profile: true,
      },
    ]);
  });

  it('leaves out what the moved item sets itself', () => {
    const own: ResolvedSetting = { value: 'p9', source: 'host', folderId: null, path: [], name: 'Own' };
    const item = settings({ ssh_credential_profile: own, environment: { ...unset, value: 'lab', source: 'host' } });
    const dest = settings({ ssh_credential_profile: fromFolder('f2', 'p2', 'Other'), environment: fromFolder('f2', 'prod') });
    expect(inheritedChanges({ host: 'h1' }, item, dest)).toEqual([]);

    // A folder's own settings come from the folder itself; its parent's do not.
    const folder = settings({ environment: fromFolder('f3', 'lab'), ssh_user: fromFolder('f1', 'root') });
    const changes = inheritedChanges({ folder: 'f3' }, folder, settings({ environment: fromFolder('f2', 'prod') }));
    expect(changes.map((c) => [c.key, c.from, c.to])).toEqual([['ssh_user', 'root', 'not set']]);
  });

  it('inherits nothing at the top level or outside any folder', () => {
    const item = settings({ jump_host: fromFolder('f1', 'h7'), default_tags: fromFolder('f1', ['a', 'b']) });
    const changes = inheritedChanges({ host: 'h1' }, item, null, (id) => (id === 'h7' ? 'bastion-01' : undefined));
    expect(changes.map((c) => [c.label, c.from, c.to])).toEqual([
      ['jump host', 'bastion-01', 'not set'],
      ['default tags', 'a, b', 'not set'],
    ]);
  });

  it('names an unknown profile and an unknown jump host without hiding the change', () => {
    const item = settings({ ssh_credential_profile: fromFolder('f1', 'gone'), jump_host: fromFolder('f1', 'h8') });
    const changes = inheritedChanges({ host: 'h1' }, item, null);
    expect(changes.map((c) => [c.from, c.profile])).toEqual([
      ['Unknown profile', true],
      ['host h8', false],
    ]);
  });

  it('counts an empty default tag list as set', () => {
    const item = settings({ default_tags: fromFolder('f1', []) });
    expect(inheritedChanges({ host: 'h1' }, item, null).map((c) => c.from)).toEqual(['none']);
  });

  it('takes BMC actions from the workspace where no folder sets them, and unset for off', () => {
    const on = settings({ bmc_actions: fromFolder('f1', true) });
    const off = settings({ bmc_actions: fromFolder('f1', false) });
    const h = { host: 'h1' };
    const names = () => undefined;
    expect(inheritedChanges(h, on, settings()).map((c) => [c.key, c.from, c.to, c.profile])).toEqual([['bmc_actions', 'on', 'off', true]]);
    expect(inheritedChanges(h, off, settings())).toEqual([]);
    expect(inheritedChanges(h, on, null, names, true)).toEqual([]);
    expect(inheritedChanges(h, settings(), null, names, true).map((c) => [c.from, c.to])).toEqual([['off', 'on']]);
  });
});
