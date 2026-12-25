// Takes the pictures of the README from a demo server (docs/SCREENSHOTS.md):
//
//   node tools/demo/shots.mjs bin/demo.json docs/images [name]
import { mkdirSync, readFileSync } from 'node:fs';
import { launch, sleep } from './browser.mjs';

const [, , login = 'bin/demo.json', out = 'docs/images', only = ''] = process.argv;
const at = JSON.parse(readFileSync(login, 'utf8'));
mkdirSync(out, { recursive: true });

const page = await launch();
const settle = (ms = 700) => sleep(ms);

async function pick(name) {
  await page.click('nav.tree input[type=search]');
  await page.run('document.querySelector("nav.tree input[type=search]").select()');
  await page.type(name);
  await page.until(`document.querySelector('nav.tree .results')?.textContent.includes(${JSON.stringify(name)})`);
}

/** Opens a terminal on a host, as Enter on its row does. */
async function terminal(name) {
  await pick(name);
  await page.key('ArrowDown');
  await page.key('Enter');
  await page.until(`!!document.querySelector('section[aria-label="Terminal on ${name}"]')`);
  await settle(900);
}

async function line(text) {
  await page.type(text);
  await page.key('Enter');
  await settle(250);
}

/** Opens a host's page, from the tree or from another host's page. */
async function host(name) {
  if (await page.run('!!document.querySelector("main.hosting")')) {
    await page.click('button', 'Open another host');
    await page.until('!!document.querySelector("[role=dialog] [role=option]")');
    await page.type(name);
    await page.until(`document.querySelectorAll('[role=dialog] [role=option]').length === 1`);
    await page.key('Enter');
  } else {
    await pick(name);
    await page.key('ArrowDown');
    await page.key(' ');
    await page.click('button', 'Open host page');
  }
  await page.until(`document.querySelector('header h1')?.textContent === ${JSON.stringify(name)}`);
  await settle(1500);
}

const section = async (name) => {
  await page.click('nav.nav button', name);
  await settle(1500);
};

const clear = () => page.run(`document.querySelector('nav.tree input[type=search]').value && document.querySelector('nav.tree input[type=search]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);

async function take(name, theme) {
  if (only && !name.startsWith(only)) return;
  await page.run(`document.documentElement.dataset.theme = '${theme}'`);
  // Nothing blinks or is marked by where the pointer was.
  await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1, y: 1 });
  await settle(400);
  await page.shot(`${out}/${name}.webp`, 'webp');
  console.log(`${name}.webp`);
}

try {
  await page.size(1280, 800, 1.25);
  await page.theme('dark');
  await page.signIn(at);
  await page.until('!!document.querySelector("[role=tree] [role=treeitem]")');

  // The tree, open down to a rack.
  for (const name of ['Berlin', 'Rack 1']) await page.click('[role=treeitem]', name);
  await terminal('web-01');
  await line('uptime');
  await line('systemctl status nginx');
  await line('df -h');
  await terminal('db-01');
  await line('tail /var/log/postgresql/postgresql-16-main.log');
  await clear();
  // Room for the terminals: the details of the host are folded away.
  await page.click('button', 'Hide the detail pane');
  await settle();
  await take('terminals-dark', 'dark');
  await page.click('button', 'Show the detail pane');

  await host('db-01');
  await take('host-dark', 'dark');
  await take('host-light', 'light');
  await section('Cron');
  await take('cron-light', 'light');
  await host('mail-01');
  await section('Updates');
  await take('updates-dark', 'dark');
  await page.size(1440, 860, 1.25);
  await section('Services');
  await page.click('button', 'Side by side');
  await page.until('!!document.querySelector("[role=dialog] [role=option]")');
  await page.type('web-staging-01');
  await page.until(`document.querySelectorAll('[role=dialog] [role=option]').length === 1`);
  await page.key('Enter');
  await settle(2000);
  await take('side-by-side-dark', 'dark');
  await page.size(1280, 800, 1.25);
  await page.open(`${at.url}/overview?w=${at.workspace}`);
  await page.until('document.querySelectorAll("tbody tr").length > 5');
  await settle(1000);
  await take('host-status-light', 'light');
  if (page.errors.length) throw new Error(page.errors.join('\n'));
} finally {
  await page.close();
}
