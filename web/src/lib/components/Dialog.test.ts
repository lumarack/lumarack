import { fireEvent, render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import Dialog from './Dialog.svelte';

const body = createRawSnippet(() => ({
  render: () => '<div><input aria-label="First" /><button>Last</button></div>',
}));

describe('Dialog', () => {
  it('is a labelled modal that takes focus and returns it when closed', async () => {
    const opener = document.createElement('button');
    document.body.append(opener);
    opener.focus();
    const onClose = vi.fn();
    const { unmount } = render(Dialog, { title: 'Rename host db-01', onClose, children: body });
    const dialog = screen.getByRole('dialog', { name: 'Rename host db-01' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(document.activeElement).toBe(screen.getByLabelText('First'));
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledOnce();
    unmount();
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('keeps Tab inside the dialog', async () => {
    render(Dialog, { title: 'T', onClose: () => {}, children: body });
    const first = screen.getByLabelText('First');
    const last = screen.getByRole('button', { name: 'Last' });
    last.focus();
    await fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(first);
    await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);
  });
});
