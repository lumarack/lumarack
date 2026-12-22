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
    const first = screen.getByRole('button', { name: 'Close dialog' });
    const last = screen.getByRole('button', { name: 'Last' });
    last.focus();
    await fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(first);
    await fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);
  });

  it('closes on Escape wherever focus is, but not from a terminal', async () => {
    const onClose = vi.fn();
    render(Dialog, { title: 'T', onClose, children: body });
    const term = document.createElement('div');
    term.className = 'xterm';
    const inside = document.createElement('textarea');
    term.append(inside);
    screen.getByRole('dialog').append(term);
    await fireEvent.keyDown(inside, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
    await fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledOnce();
    term.remove();
  });

  it('takes focus back when the focused element is removed', async () => {
    render(Dialog, { title: 'T', onClose: () => {}, children: body });
    screen.getByLabelText('First').remove();
    await vi.waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Last' })));
  });

  it('has a close button, and asks before changed input is lost', async () => {
    const onClose = vi.fn();
    render(Dialog, { title: 'T', onClose, children: body });
    const close = screen.getByRole('button', { name: 'Close dialog' });
    await fireEvent.click(close);
    expect(onClose).toHaveBeenCalledOnce();

    const field = screen.getByLabelText('First');
    field.focus();
    await fireEvent.input(field, { target: { value: 'typed' } });
    await fireEvent.click(close);
    expect(screen.getByRole('alertdialog')).toBeInTheDocument();
    await fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(onClose).toHaveBeenCalledOnce();
    await fireEvent.click(close);
    await fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('lets only the topmost of two dialogs close', async () => {
    const lower = vi.fn();
    const upper = vi.fn();
    render(Dialog, { title: 'Lower', onClose: lower, children: body });
    const top = render(Dialog, { title: 'Upper', onClose: upper, children: body });
    await fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(upper).toHaveBeenCalledOnce();
    expect(lower).not.toHaveBeenCalled();
    top.unmount();
    await fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(lower).toHaveBeenCalledOnce();
  });
});
