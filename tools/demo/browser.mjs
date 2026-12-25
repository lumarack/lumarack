// A small driver for a Chrome, Chromium or Edge that is already on this
// computer, over its DevTools protocol: nothing to install. The browser runs
// without a window and with an empty profile of its own, which is deleted.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const known = [
  process.env.BROWSER,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
];

const keys = { Enter: [13, '\r'], Escape: [27], Tab: [9], ArrowDown: [40], ArrowUp: [38], ArrowLeft: [37], ArrowRight: [39], Home: [36], End: [35], ' ': [32, ' '] };

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** scale is the browser's own: a terminal draws wrongly with one that is only emulated. */
export async function launch(scale = 1) {
  const exe = known.find((p) => p && existsSync(p));
  if (!exe) throw new Error('No Chrome, Chromium or Edge found. Set BROWSER to one.');
  const profile = mkdtempSync(join(tmpdir(), 'lumarack-demo-'));
  const child = spawn(exe, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--hide-scrollbars', '--lang=en-US', '--accept-lang=en-US', '--force-color-profile=srgb', '--window-size=1440,900', `--force-device-scale-factor=${scale}`, 'about:blank'], {
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const address = await new Promise((done, failed) => {
    let said = '';
    child.stderr.on('data', (d) => {
      said += d;
      const m = /DevTools listening on (ws:\S+)/.exec(said);
      if (m) done(m[1]);
    });
    child.on('exit', () => failed(new Error(`The browser ended: ${said.slice(-400)}`)));
  });
  const port = new URL(address).port;
  const target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page');
  const page = await connect(target.webSocketDebuggerUrl);
  page.close = async () => {
    child.removeAllListeners('exit');
    const gone = new Promise((done) => child.on('exit', done));
    await page.send('Browser.close').catch(() => {});
    await Promise.race([gone, sleep(3000)]);
    if (child.exitCode === null) child.kill();
    await sleep(200);
    try {
      rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      console.error(`Left behind: ${profile}`);
    }
  };
  return page;
}

async function connect(url) {
  const socket = new WebSocket(url);
  await new Promise((done, failed) => {
    socket.onopen = done;
    socket.onerror = () => failed(new Error('The browser did not answer.'));
  });
  let next = 1;
  const waiting = new Map();
  const errors = [];
  socket.onclose = () => waiting.forEach(([, failed]) => failed(new Error('The browser is gone.')));
  socket.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text);
    if (!m.id) return;
    const [done, failed] = waiting.get(m.id);
    waiting.delete(m.id);
    if (m.error) failed(new Error(m.error.message));
    else done(m.result);
  };
  const send = (method, params = {}) =>
    new Promise((done, failed) => {
      waiting.set(next, [done, failed]);
      socket.send(JSON.stringify({ id: next++, method, params }));
    });
  await Promise.all([send('Page.enable'), send('Runtime.enable')]);

  const page = {
    send,
    errors,
    async run(expression) {
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
      return r.result.value;
    },
    /** Waits until the expression is true, and says what it waited for if it never is. */
    async until(expression, ms = 10000) {
      const end = Date.now() + ms;
      while (Date.now() < end) {
        if (await page.run(expression).catch(() => false)) return;
        await sleep(50);
      }
      throw new Error(`Waited in vain for: ${expression}`);
    },
    size: (width, height) => send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 0, mobile: false }),
    theme: (value) => send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value }] }),
    async open(address) {
      await send('Page.navigate', { url: address });
      await page.until('document.readyState === "complete"');
    },
    /** The middle of the first element on screen that matches, by selector and by its words or accessible name. */
    async find(selector, words = '') {
      const js = `(() => {
        const words = ${JSON.stringify(words)};
        const named = (e) => [e.textContent, e.getAttribute('aria-label'), e.title].map((t) => (t ?? '').trim().replace(/\\s+/g, ' '));
        const all = [...document.querySelectorAll(${JSON.stringify(selector)})].filter((e) => e.checkVisibility({ visibilityProperty: true }) && e.getBoundingClientRect().width > 0);
        const e = all.find((x) => !words || named(x).includes(words)) ?? all.find((x) => named(x).some((t) => t.includes(words)));
        if (!e) return null;
        e.scrollIntoView({ block: 'nearest' });
        const b = e.getBoundingClientRect();
        return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
      })()`;
      await page.until(`!!${js}`).catch(() => {
        throw new Error(`Not on the page: ${selector} ${words}`);
      });
      return page.run(js);
    },
    async click(selector, words, count = 1) {
      const { x, y } = await page.find(selector, words);
      await send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
      for (let n = 1; n <= count; n++) {
        for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: n });
      }
      await sleep(80);
    },
    type: (text) => send('Input.insertText', { text }),
    async key(key, modifiers = 0) {
      const [windowsVirtualKeyCode, text] = keys[key] ?? [key.toUpperCase().charCodeAt(0), modifiers ? undefined : key];
      const code = /^[a-z]$/i.test(key) ? `Key${key.toUpperCase()}` : key;
      await send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', key, code, windowsVirtualKeyCode, text, modifiers });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode, modifiers });
      await sleep(40);
    },
    async shot(file, format = 'png') {
      const { data } = await send('Page.captureScreenshot', format === 'png' ? { format } : { format, quality: 82 });
      writeFileSync(file, Buffer.from(data, 'base64'));
    },
    /** Signs in through the page's own form. */
    async signIn({ url, username, password }) {
      await page.open(url);
      await page.click('input[name="username"], input[autocomplete~="username"]');
      await page.type(username);
      await page.click('input[type="password"]');
      await page.type(password);
      await page.key('Enter');
      await page.until(`!document.querySelector('input[type="password"]') && !!document.querySelector('nav')`);
    },
  };
  return page;
}
