// Automatic reconnect of an SSH terminal after a lost connection (R0.10,
// T100): a bounded number of attempts with growing waits, a countdown and a
// stop. Only the pane's own session state starts it, never output.

export const delays = [2, 5, 10, 20, 30] as const;
/** A connection that lasted this long starts the count again. */
export const stableMs = 60_000;

export class Reconnector {
  /** The attempt being waited for, or null. */
  waiting = $state<{ attempt: number; seconds: number } | null>(null);
  /** What a screen reader hears, once an attempt. */
  announce = $state('');
  #attempts = 0;
  #tick: ReturnType<typeof setInterval> | undefined;
  #stable: ReturnType<typeof setTimeout> | undefined;
  #run: () => void;

  constructor(run: () => void) {
    this.#run = run;
  }

  /** The connection, or an attempt, was lost. */
  lost() {
    this.#clear();
    if (this.#attempts >= delays.length) {
      this.announce = `Reconnecting failed ${delays.length} times. Use Reconnect to try again.`;
      return;
    }
    const attempt = ++this.#attempts;
    let seconds: number = delays[attempt - 1];
    this.waiting = { attempt, seconds };
    this.announce = `Connection lost. Reconnect attempt ${attempt} of ${delays.length} in ${seconds} seconds.`;
    this.#tick = setInterval(() => {
      seconds--;
      if (seconds > 0) this.waiting = { attempt, seconds };
      else this.now();
    }, 1000);
  }

  /** Tries without waiting longer. */
  now() {
    this.#clear();
    this.#run();
  }

  connected() {
    this.#clear();
    this.announce = '';
    this.#stable = setTimeout(() => (this.#attempts = 0), stableMs);
  }

  /** Ends the waiting: the user stopped it, or the terminal ended for good. */
  stop() {
    this.#clear();
    this.#attempts = 0;
    this.announce = '';
  }

  #clear() {
    clearInterval(this.#tick);
    clearTimeout(this.#stable);
    this.waiting = null;
  }
}
