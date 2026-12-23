// What one window of the app tells the others: a sign-out or a desktop Lock
// clears every window, not only the one where it was pressed (T110). The
// message names no user and carries nothing else.
import { teamId } from '../team/team';

export type SessionMessage = 'signed-out' | 'lock';

// A team window's sign-out concerns its own server only.
const name = teamId ? `lumarack-session:${teamId}` : 'lumarack-session';

export interface SessionChannel {
  say(m: SessionMessage): void;
  close(): void;
}

export function sessionChannel(heard: (m: SessionMessage) => void): SessionChannel {
  const ch = typeof BroadcastChannel === 'function' ? new BroadcastChannel(name) : null;
  if (ch)
    ch.onmessage = (e) => {
      if (e.data === 'signed-out' || e.data === 'lock') heard(e.data);
    };
  return { say: (m) => ch?.postMessage(m), close: () => ch?.close() };
}
