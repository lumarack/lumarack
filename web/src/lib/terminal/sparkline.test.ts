import { render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { TerminalSession } from './session.svelte';
import Sparkline from './Sparkline.svelte';
import { historyText, samples } from './stats';

describe('statistics history (R0.10)', () => {
  it('keeps a bounded history in the session', () => {
    stubSockets();
    const socket = new FakeSocket('ws://x');
    const s = new TerminalSession(socket as unknown as WebSocket, () => {});
    socket.receive('{"type":"connected"}');
    s.setStats(true);
    for (let i = 0; i < samples + 5; i++) socket.receive(JSON.stringify({ type: 'stats', cpu: i }));
    expect(s.history).toHaveLength(samples);
    expect(s.history[0].cpu).toBe(5);
    vi.unstubAllGlobals();
  });

  it('draws the second series dashed and says the range in words', () => {
    const label = historyText('CPU', [null, 3, 80], (v) => `${v}%`);
    expect(label).toBe('CPU over the last 2 samples: lowest 3%, highest 80%');
    render(Sparkline, { props: { tone: 'network', label, values: [null, 3, 80], second: [1, 2, 3] } });
    const svg = screen.getByRole('img', { name: label });
    const [first, second] = svg.querySelectorAll('polyline');
    expect(first.getAttribute('points')!.split(' ')).toHaveLength(2);
    expect(second).toHaveClass('second');
    expect(svg.outerHTML).not.toContain('style=');
  });
});
