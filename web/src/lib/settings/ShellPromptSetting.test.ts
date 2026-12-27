import { fireEvent, render, screen } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import { loadPromptPrefs, promptKey } from '../terminal/prompt';
import ShellPromptSetting from './ShellPromptSetting.svelte';

describe('shell prompt settings', () => {
  beforeEach(() => localStorage.removeItem(promptKey));

  it('keeps the style and where it applies on this device', async () => {
    render(ShellPromptSetting, { local: true });
    expect(screen.getByRole('checkbox', { name: 'Use it in local terminals' })).toBeChecked();
    const ssh = screen.getByRole('checkbox', { name: /SSH hosts/ });
    expect(ssh).not.toBeChecked();
    await fireEvent.click(ssh);
    await fireEvent.change(screen.getByLabelText('Prompt style'), { target: { value: 'plain' } });
    expect(loadPromptPrefs()).toEqual({ style: 'plain', local: true, ssh: true, root: false });
    expect(screen.getByRole('img', { name: 'Preview of the Plain prompt' })).toBeInTheDocument();
  });

  it('has no local switch without local terminals, and Off disables the rest', async () => {
    render(ShellPromptSetting, { local: false });
    expect(screen.queryByRole('checkbox', { name: 'Use it in local terminals' })).toBeNull();
    await fireEvent.change(screen.getByLabelText('Prompt style'), { target: { value: 'off' } });
    expect(screen.getByRole('checkbox', { name: /SSH hosts/ })).toBeDisabled();
  });
});
