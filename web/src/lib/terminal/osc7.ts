// The directory a shell reports with OSC 7 (R0.12). It is text the host
// chose: parsed strictly and bounded, shown only as text, never run, and used
// only as the path given to the Files API, which checks it again.

/** The longest report read, and the longest path kept (the server's MaxPathBytes). */
const maxReport = 8192;
export const maxDirectoryBytes = 4096;

/** The absolute path of a file://host/path report, or null for anything else. */
export function directoryOf(data: string): string | null {
  if (data.length > maxReport) return null;
  const m = /^file:\/\/[A-Za-z0-9._-]{0,255}(\/[\x21-\x7e]*)$/.exec(data);
  if (!m || /[?#]/.test(m[1])) return null;
  let path: string;
  try {
    path = decodeURIComponent(m[1]);
  } catch {
    return null;
  }
  // Controls, and format characters that could reorder what is shown.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\ufffd]/u.test(path)) return null;
  if (path.split('/').some((s) => s === '.' || s === '..')) return null;
  return new TextEncoder().encode(path).length > maxDirectoryBytes ? null : path;
}
