// The rule for a new vault passphrase, as at first-run setup: at least 12
// bytes, typed twice. The server checks it again.
export const minPassphraseBytes = 12;
export const passphraseHelp = '12 characters or more.';

/** Why the pair cannot be sent, or ''. */
export function newPassphraseError(first: string, again: string): string {
  if (first !== again) return 'The passphrases do not match.';
  if (new TextEncoder().encode(first).length < minPassphraseBytes) {
    return `The unseal passphrase must be at least ${minPassphraseBytes} bytes long.`;
  }
  return '';
}
