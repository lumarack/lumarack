// Fits IronRDP, the Remote Desktop viewer (R0.19D), to the page's policy at
// build time (T229). Its compiled part sits in the script as a data: address,
// which connect-src forbids: it becomes a file of its own. It opens its own
// WebSocket: it gets one from Lumarack instead. And it could make web
// requests, for a kind of login that is not used here: it cannot any more.
// So it reaches nothing but the connection that a pane opened for it. A
// script that is not, byte for byte, the one that was read fails the build.
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Plugin } from 'vite';

const module = /[\\/]@devolutions[\\/]iron-remote-desktop-rdp[\\/]iron-remote-desktop-rdp\.js$/;
/** SHA-256 of the script of version 0.9.0, which was read and tried. */
const known = 'ed97888a241047c50525bfa2008e2e5af6e5fbec04ef173df02ed4f572e9ecc7';
const compiled = /"data:application\/wasm;base64,([A-Za-z0-9+/]+={0,2})"/g;
const path = (p: string) => fileURLToPath(new URL(p, import.meta.url)).replaceAll('\\', '/');

/** The script with these changes, and its compiled part. */
export function fitRdp(code: string, wasmFile: string, channelFile: string, hash = known): { code: string; wasm: Buffer } {
  if (createHash('sha256').update(code).digest('hex') !== hash) throw new Error('iron-remote-desktop-rdp changed: read the new version, then update rdp-plugin.ts');
  const parts = [...code.matchAll(compiled)];
  const sockets = code.split('new WebSocket(').length - 1;
  const requests = code.split('return fetch(A);').length - 1;
  if (parts.length !== 1 || sockets !== 2 || code.split('WebSocket').length - 1 !== 2 || requests !== 1)
    throw new Error('iron-remote-desktop-rdp: not where it was read');
  const wasm = Buffer.from(parts[0][1], 'base64');
  if (wasm.readUInt32BE(0) !== 0x0061736d) throw new Error('iron-remote-desktop-rdp: no WebAssembly in it');
  // A function as the replacement: "$" in a string would mean something.
  const out = code.replace(compiled, () => 'lumarackRdpWasm').replaceAll('new WebSocket(', 'lumarackRdpSocket(').replace('return fetch(A);', "throw new Error('not allowed');");
  return {
    code: `import lumarackRdpWasm from ${JSON.stringify(`${wasmFile}?url`)};\nimport { openRdpSocket as lumarackRdpSocket } from ${JSON.stringify(channelFile)};\n${out}`,
    wasm,
  };
}

export function rdpPlugin(): Plugin {
  const dir = path('./.svelte-kit/rdp');
  return {
    name: 'lumarack-rdp',
    enforce: 'pre',
    // Prebundled in development, it would never come past transform.
    config: () => ({ optimizeDeps: { exclude: ['@devolutions/iron-remote-desktop-rdp'] } }),
    transform(code, id) {
      if (!module.test(id.split('?')[0])) return null;
      const out = fitRdp(code, `${dir}/iron-rdp.wasm`, path('./src/lib/remote/rdp-channel.ts'));
      mkdirSync(dir, { recursive: true });
      writeFileSync(`${dir}/iron-rdp.wasm`, out.wasm);
      return { code: out.code, map: null };
    },
  };
}
