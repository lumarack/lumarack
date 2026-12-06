// asciinema v2 (.cast) parsing and playback steps for the recording player
// (T8.D3). A recording is terminal output from a managed host, so it is
// hostile input (X4): it is parsed with bounds and only ever written to a
// read-only xterm, never to the DOM (T21).

/** The most .cast text the player accepts, as the server's bound. */
export const maxCastBytes = 32 << 20;
/** Idle gaps longer than this play as this long. */
export const maxGapSeconds = 2;

export type CastEvent = { at: number; kind: 'o'; data: string } | { at: number; kind: 'r'; cols: number; rows: number };

export interface Cast {
  cols: number;
  rows: number;
  /** Events on the playback timeline: gaps capped at maxGapSeconds. */
  events: CastEvent[];
  /** The playback timeline's length in seconds. */
  duration: number;
}

const validSize = (cols: number, rows: number) =>
  Number.isInteger(cols) && Number.isInteger(rows) && cols >= 1 && cols <= 500 && rows >= 1 && rows <= 200;

/** Parses a recording; null if it is not a version 2 file within bounds. */
export function parseCast(text: string): Cast | null {
  if (text.length > maxCastBytes) return null;
  const lines = text.split('\n');
  let header: unknown;
  try {
    header = JSON.parse(lines[0] ?? '');
  } catch {
    return null;
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) return null;
  const h = header as Record<string, unknown>;
  if (h.version !== 2 || typeof h.width !== 'number' || typeof h.height !== 'number' || !validSize(h.width, h.height)) {
    return null;
  }
  const events: CastEvent[] = [];
  let last = 0;
  let at = 0;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line === '') continue;
    let v: unknown;
    try {
      v = JSON.parse(line);
    } catch {
      return null;
    }
    if (!Array.isArray(v) || v.length !== 3) return null;
    const [t, kind, data] = v as unknown[];
    if (typeof t !== 'number' || !Number.isFinite(t) || t < 0 || typeof data !== 'string') return null;
    // Time never runs backwards on the playback timeline.
    at += Math.min(Math.max(t - last, 0), maxGapSeconds);
    last = Math.max(last, t);
    if (kind === 'o') {
      events.push({ at, kind: 'o', data });
    } else if (kind === 'r') {
      const m = /^(\d{1,3})x(\d{1,3})$/.exec(data);
      const cols = m ? Number(m[1]) : 0;
      const rows = m ? Number(m[2]) : 0;
      if (!validSize(cols, rows)) return null;
      events.push({ at, kind: 'r', cols, rows });
    } else {
      return null; // only output and resizes are recorded
    }
  }
  return { cols: h.width, rows: h.height, events, duration: at };
}

export type Step = { data: string } | { cols: number; rows: number };

/**
 * The steps from event index from up to the playback position: output
 * merged into one write between resizes, so seeking stays fast. next is the
 * first event not played.
 */
export function advance(cast: Cast, from: number, position: number): { next: number; steps: Step[] } {
  const steps: Step[] = [];
  let out = '';
  let i = from;
  for (; i < cast.events.length && cast.events[i].at <= position; i++) {
    const e = cast.events[i];
    if (e.kind === 'o') {
      out += e.data;
    } else {
      if (out) steps.push({ data: out });
      out = '';
      steps.push({ cols: e.cols, rows: e.rows });
    }
  }
  if (out) steps.push({ data: out });
  return { next: i, steps };
}

/** m:ss or h:mm:ss for a number of seconds. */
export function clockText(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, '0');
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}
