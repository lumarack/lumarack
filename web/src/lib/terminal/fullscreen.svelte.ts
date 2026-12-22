// Full screen for the whole window (R0.10), through the Fullscreen API. With
// the keyboard lock a browser offers, Escape still reaches the terminal (it
// then has to be held to leave); without it, Escape leaves full screen.

type KeyboardLock = { lock?: (keys: string[]) => Promise<void>; unlock?: () => void };
const keyboard = () => (navigator as Navigator & { keyboard?: KeyboardLock }).keyboard;

export class WindowFullscreen {
  active = $state(false);
  /** Whether Escape still reaches the terminal. */
  escapeStays = $state(false);
  readonly supported = typeof document !== 'undefined' && !!document.fullscreenEnabled;

  /** Follows the browser's state; returns the cleanup. */
  watch(): () => void {
    const on = () => {
      this.active = !!document.fullscreenElement;
      if (!this.active) {
        keyboard()?.unlock?.();
        this.escapeStays = false;
      }
    };
    on();
    document.addEventListener('fullscreenchange', on);
    return () => document.removeEventListener('fullscreenchange', on);
  }

  async toggle(): Promise<void> {
    try {
      if (document.fullscreenElement) return await document.exitFullscreen();
      await document.documentElement.requestFullscreen();
    } catch {
      return; // The browser refused: nothing changed.
    }
    const lock = keyboard();
    if (!lock?.lock) return;
    try {
      await lock.lock(['Escape']);
      this.escapeStays = true;
    } catch {
      this.escapeStays = false;
    }
  }
}
