// @vitest-environment node
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import { fitRdp } from './rdp-plugin';

const file = createRequire(import.meta.url).resolve('@devolutions/iron-remote-desktop-rdp/iron-remote-desktop-rdp.js');
const code = readFileSync(file, 'utf8');

describe('fitRdp', () => {
  it('takes the compiled part and the sockets out of the pinned version', () => {
    const out = fitRdp(code, '/x/iron.wasm', '/x/channel.ts');
    expect(WebAssembly.validate(new Uint8Array(out.wasm))).toBe(true);
    expect(out.code).toContain('from "/x/iron.wasm?url"');
    expect(out.code).toContain('from "/x/channel.ts"');
    expect(out.code).not.toMatch(/data:application|WebSocket/);
    // What is left loads the compiled part.
    expect(out.code.match(/\bfetch\(/g)).toEqual(['fetch(']);
    // Neither text turned into code nor a worker: the policy allows neither.
    expect(out.code).not.toMatch(/\beval\(|new Function\(|new Worker\(/);
  });

  it('refuses a version it does not know', () => {
    expect(() => fitRdp(`${code}\n`, 'a', 'b')).toThrow(/changed/);
    const as = (text: string) => () => fitRdp(text, 'a', 'b', createHash('sha256').update(text).digest('hex'));
    expect(as(`${code}\nnew WebSocket(a)`)).toThrow(/not where/);
    expect(as('"data:application/wasm;base64,AAAAAAAA" new WebSocket( new WebSocket( return fetch(A);')).toThrow(/no WebAssembly/);
  });
});
