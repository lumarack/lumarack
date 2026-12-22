// Automatic reconnect of an SSH terminal after a lost connection (R0.10,
// T100): a bounded number of attempts with growing waits, a countdown and a
// stop. Only the pane's own session state starts it, never output. After an
// automatic reconnect the user must use the pane before another one follows,
// so a host that keeps dropping cannot keep an unattended login alive.

export const delays = [2, 5, 10, 20, 30] as const;
export class Reconnector {
  /** The attempt being waited for, or null. */
  waiting = $state<{ attempt: number; seconds: number } | null>(null);
  /** What a screen reader hears, once an attempt. */
  announce = $state('');
  #attempts = 0;
  #tick: ReturnType<typeof setInterval> | undefined;
  #connected = false;
  /** The next connection is an automatic one. */
  #auto = false;
  /** Connected automatically and not used since. */
  #unused = false;
  #run: () => void;

  constructor(run: () => void) {
    this.#run = run;
  }

  /** The connection, or an attempt, was lost. */
  lost() {
    this.#clear();
    this.#connected = false;
    if (this.#unused) {
      this.announce = 'Connection lost again, and nothing was done here since the automatic reconnect. Use Reconnect.';
      return;
    }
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
    this.#auto = true;
    this.#run();
  }

  connected() {
    this.#clear();
    this.announce = '';
    this.#connected = true;
    this.#unused = this.#auto;
    this.#auto = false;
  }

  /** The user used the pane (a key, the pointer, a paste): the count starts again. */
  used() {
    if (!this.#connected) return;
    this.#unused = false;
    this.#attempts = 0;
  }

  /** Ends the waiting: the user stopped it, or the terminal ended for good. */
  stop() {
    this.#clear();
    this.#attempts = 0;
    this.#connected = this.#auto = this.#unused = false;
    this.announce = '';
  }

  #clear() {
    clearInterval(this.#tick);
    this.waiting = null;
  }
}
