import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import PasteDialog from './PasteDialog.svelte';

function show(text: string, prod = false) {
  const onPaste = vi.fn();
  const onCancel = vi.fn();
  const view = render(PasteDialog, { props: { text, prod, hostName: 'db-01', onPaste, onCancel } });
  return { onPaste, onCancel, view };
}
const box = () => screen.getByRole<HTMLTextAreaElement>('textbox');
const pasteButton = () => screen.getByRole('button', { name: 'Paste' });

describe('PasteDialog', () => {
  it('pastes only with the button, never with Enter or Ctrl+Enter', async () => {
    const { onPaste } = show('a\nb');
    expect(document.activeElement).toBe(box());
    for (const init of [{ key: 'Enter' }, { key: 'Enter', ctrlKey: true }, { key: 'Enter', metaKey: true }]) {
      // Not prevented: Enter adds a line in the box.
      expect(await fireEvent.keyDown(box(), init)).toBe(true);
    }
    expect(onPaste).not.toHaveBeenCalled();
    expect(box()).toHaveAttribute('spellcheck', 'false');
    expect(box()).toHaveAttribute('autocorrect', 'off');
    await fireEvent.click(pasteButton());
    expect(onPaste).toHaveBeenCalledExactlyOnceWith('a\nb');
  });

  it('keeps an unedited text byte for byte', async () => {
    const { onPaste } = show('a\r\nb\r');
    await fireEvent.click(pasteButton());
    expect(onPaste).toHaveBeenCalledWith('a\r\nb\r');
  });

  it('updates the count while editing and gives the edited text', async () => {
    const { onPaste } = show('one\ntwo');
    expect(screen.getByRole('dialog')).toHaveTextContent('2 lines (7 bytes)');
    await fireEvent.input(box(), { target: { value: 'one\ntwo\nthree' } });
    expect(screen.getByRole('dialog')).toHaveTextContent('3 lines (13 bytes)');
    await fireEvent.click(pasteButton());
    expect(onPaste).toHaveBeenCalledWith('one\ntwo\nthree');
  });

  it('names control characters and removes them', async () => {
    const { onPaste } = show('a\x03\x03b\x0f\t\x7f\nc');
    expect(screen.getByRole('status')).toHaveTextContent('Contains 2 × ^C (0x03), 1 × ^O (0x0f), 1 × ^? (0x7f).');
    await fireEvent.click(screen.getByRole('button', { name: 'Remove control characters' }));
    expect(screen.queryByRole('status')).toBeNull();
    await fireEvent.click(pasteButton());
    expect(onPaste).toHaveBeenCalledWith('ab\t\nc');
  });

  it('marks a prod host', () => {
    show('a\nb', true);
    expect(screen.getByRole('dialog', { name: 'Paste into prod host db-01?' })).toHaveTextContent('on a production host');
    expect(pasteButton()).toHaveClass('lr-btn--danger');
  });

  it('only shows the start of a very long text, and pastes all of it', async () => {
    const big = 'echo x\n'.repeat(40_000);
    const { onPaste } = show(big);
    expect(box()).toHaveAttribute('readonly');
    expect(box().value.length).toBe(16 * 1024);
    expect(screen.getByText(/too long to edit here/)).toBeInTheDocument();
    await fireEvent.click(pasteButton());
    expect(onPaste).toHaveBeenCalledWith(big);
  });

  it('cancels without pasting and leaves no text behind', async () => {
    const { onPaste, onCancel, view } = show('secret-line\n');
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalled();
    expect(onPaste).not.toHaveBeenCalled();
    view.unmount();
    expect(document.body.innerHTML).not.toContain('secret-line');
  });
});
