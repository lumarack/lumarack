import { describe, expect, it } from 'vitest';
import { installCommand } from './install';

describe('installCommand', () => {
  it('quotes the key line so that a comment cannot leave the quotes', () => {
    expect(installCommand("ssh-ed25519 AAAA a'; rm -rf ~ #")).toBe(
      "umask 077 && mkdir -p ~/.ssh && printf '%s\\n' 'ssh-ed25519 AAAA a'\\''; rm -rf ~ #' >> ~/.ssh/authorized_keys",
    );
  });
});
