// One question at a time in the whole window (R0.18, T214). Many buttons ask the
// server something before their dialog opens. With two hosts side by side a slow
// answer of one could open its question under that of the other, and take the
// keys meant for it. So a question is shown only if nothing else was asked
// meanwhile and no dialog is on screen.
let latest = 0;

/** Whether a dialog is on screen; one on a hidden page does not count. */
export const dialogShown = () => [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].some((d) => d.checkVisibility?.() ?? true);

/** Begins a question at the click; the answer says, later, whether it may still be shown. */
export function question(): () => boolean {
  const mine = ++latest;
  return () => mine === latest && !dialogShown();
}
