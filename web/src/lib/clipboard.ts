// Reading the clipboard for a paste the user asked for with the mouse (R0.14,
// T176). A browser asks its own permission. The desktop's WebView keeps that
// permission denied, so there Go reads the text, only while the user is in
// Lumarack's window. Nothing calls this without a click.
import { errorText, type Api } from './api';

const mac = () => /Mac|iPhone|iPad/.test(navigator.userAgent);

/** The keys that paste into a terminal, where Ctrl+V belongs to the shell. */
export const terminalPasteKeys = () => (mac() ? 'Cmd+V' : 'Ctrl+Shift+V');
/** The keys that paste into a field. */
export const fieldPasteKeys = () => (mac() ? 'Cmd+V' : 'Ctrl+V');

export type Clip = { text: string } | { problem: string };

/** instead says what the user can do when the clipboard could not be read. */
export async function readClipboard(api: Pick<Api, 'send'>, desktop: boolean, instead: string): Promise<Clip> {
  if (desktop) {
    const res = await api.send<{ text?: unknown }>('POST', '/api/desktop/clipboard', {});
    if (res.ok && typeof res.data.text === 'string') return { text: res.data.text };
    if (!res.ok && res.status === 413) return { problem: errorText(res) };
    return { problem: `The clipboard could not be read. ${instead}` };
  }
  try {
    return { text: await navigator.clipboard.readText() };
  } catch {
    return { problem: `Your browser did not let Lumarack read the clipboard. ${instead}` };
  }
}
