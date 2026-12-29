// A workspace with one unfiled host of each connection shape, for the tests
// of opening hosts and of the left pane. The test file mocks $app/navigation
// and ../terminal/xterm itself.
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { settingsContext, UserSettings, type Settings } from '../settings/store.svelte';
import { shellContext } from '../shell';
import Workspace from './Workspace.svelte';

export const ws = '/api/workspaces/w1';
export const ticketURL = 'https://bmc.example.com/.lumarack/open?ticket=SECRET-TICKET';
export const unfiledPath = `${ws}/hosts?unfiled=true&limit=500`;

type Kind = 'ssh' | 'bmc';
interface Spec {
  id: string;
  name: string;
  /** What the list says. */
  env: string;
  /** What the settings say now; env if not given. */
  now?: string;
  eps: [string, Kind, number][];
}

export const specs: Spec[] = [
  { id: 'h1', name: 'db-01', env: 'lab', eps: [['e1', 'ssh', 22]] },
  { id: 'h2', name: 'bmc-01', env: 'lab', eps: [['e2', 'bmc', 443]] },
  { id: 'h3', name: 'both-01', env: 'lab', eps: [['e3', 'ssh', 22], ['e4', 'bmc', 443]] },
  { id: 'h5', name: 'multi-01', env: 'lab', eps: [['e5', 'ssh', 22], ['e6', 'ssh', 2222]] },
  { id: 'h6', name: 'none-01', env: 'lab', eps: [] },
  { id: 'h7', name: 'live-01', env: 'prod', eps: [['e7', 'bmc', 443]] },
  { id: 'h8', name: 'stale-01', env: 'lab', now: 'prod', eps: [['e8', 'bmc', 443]] },
];

export const ticketPath = (name: string, ep?: string) => {
  const s = specs.find((x) => x.name === name)!;
  return `${ws}/hosts/${s.id}/endpoints/${ep ?? s.eps.find((e) => e[1] !== 'ssh')![0]}/bmc-ticket`;
};

const endpoints = (s: Spec) =>
  s.eps.map(([id, kind, port]) => ({ id, hostId: s.id, kind, address: `10.0.0.${s.id.slice(1)}`, port, driver: kind === 'ssh' ? '' : 'idrac' }));

export const listed = (s: Spec) => ({
  id: s.id,
  folderId: null,
  name: s.name,
  environment: { value: s.env, source: 'folder' },
  tags: { own: [], inherited: { value: [], source: 'default' } },
  endpoints: endpoints(s).map(({ id, kind, address, port }) => ({ id, kind, address, port })),
});

const unset = { value: null, source: 'default' };
const settings = (env: string): Reply => ({
  status: 200,
  body: {
    settings: {},
    resolved: {
      environment: { value: env, source: 'host' },
      ssh_credential_profile: { ...unset, name: null },
      bmc_credential_profile: { ...unset, name: null },
      jump_host: unset,
      ssh_user: unset,
      ssh_port: unset,
      terminal_font_size: unset,
      default_tags: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
    },
  },
});

export interface Options {
  role?: string;
  runFleet?: boolean;
  desktop?: boolean;
  url?: string;
  more?: Record<string, Reply | Reply[]>;
  /** The user's hostClick setting, 'unset' for none; most tests open hosts with a click. */
  hostClick?: Settings['hostClick'] | 'unset';
  /** The user's rdpOpen setting; inside Lumarack without it. */
  rdpOpen?: Settings['rdpOpen'];
}

export async function start({ role = 'operator', runFleet = false, desktop = false, url = '/?w=w1', more = {}, hostClick = 'terminal', rdpOpen }: Options = {}) {
  history.replaceState(null, '', url);
  const routes: Record<string, Reply | Reply[]> = {
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role, runFleet }] } },
    [`GET ${ws}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${unfiledPath}`]: { status: 200, body: { hosts: specs.map(listed), next: null } },
    [`GET ${ws}/layouts`]: { status: 200, body: { layouts: [] } },
    'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: 'T'.repeat(43) } },
  };
  for (const s of specs) {
    routes[`GET ${ws}/hosts/${s.id}`] = { status: 200, body: { host: { ...listed(s), notes: '' }, endpoints: endpoints(s) } };
    routes[`GET ${ws}/hosts/${s.id}/settings`] = settings(s.now ?? s.env);
    for (const [ep, kind] of s.eps) {
      if (kind === 'bmc') routes[`POST ${ws}/hosts/${s.id}/endpoints/${ep}/bmc-ticket`] = { status: 200, body: desktop ? { opened: true } : { url: ticketURL } };
    }
  }
  const server = fakeServer(Object.assign(routes, more));
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api)]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) context.set(k, v);
  const mine = new UserSettings(null);
  mine.values = { ...(hostClick === 'unset' ? {} : { hostClick }), ...(rdpOpen ? { rdpOpen } : {}) };
  for (const [k, v] of settingsContext(mine)) context.set(k, v);
  const view = render(Workspace, { context });
  await screen.findByRole('treeitem', { name: 'Unfiled' });
  return { server, ...view };
}

export const item = (name: string | RegExp) => screen.getByRole('treeitem', { name });
export const hostRow = (name: string) => item(new RegExp(`^${name}`));

export async function openUnfiled() {
  await fireEvent.click(item('Unfiled'));
  await screen.findByRole('treeitem', { name: /^db-01/ });
}

export async function press(el: Element, key: string, more: Record<string, unknown> = {}) {
  (el as HTMLElement).focus();
  await fireEvent.keyDown(el, { key, ...more });
}

export const tabsSection = () => screen.getByRole('region', { name: 'Tabs' });
export const bar = () => screen.getByRole('list', { name: 'Terminals' });
export const detailPane = () => screen.getByRole('complementary', { name: 'Detail' });

/** A new tab a panel opens into. */
export function stubOpen() {
  const tab = { opener: {} as unknown, location: { replace: vi.fn() }, close: vi.fn() };
  const open = vi.fn(() => tab);
  vi.stubGlobal('open', open);
  return { open, tab };
}

/** Lets the requests a click started finish. */
export const settle = () => new Promise((r) => setTimeout(r, 30));

export const menu = (name: string) => screen.getByRole('menu', { name });
export const rowButton = (host: string, name: string) => within(hostRow(host)).getByRole('button', { name });
