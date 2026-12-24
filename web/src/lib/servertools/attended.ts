// Whether somebody is at the page. Requests that repeat by themselves stop
// without: they would keep the login session alive for ever (T194).

/** Below the shortest idle limit of a session. */
export const unattendedMs = 10 * 60_000;

let last = Date.now();
if (typeof window !== 'undefined') {
  for (const type of ['pointermove', 'keydown', 'wheel']) window.addEventListener(type, () => (last = Date.now()), { passive: true, capture: true });
}

export const attended = () => !document.hidden && Date.now() - last < unattendedMs;
