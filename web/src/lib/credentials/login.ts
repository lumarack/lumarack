// A login being typed: a password, a pasted or loaded key, or a key for the
// server to make. It lives in the open form only and is never kept.
import type { Endpoint, LoginInput } from '../workspace/api';
import type { Generate, KeyFile, Kind, Profile, SecretType } from './api';

export interface LoginDraft {
  username: string;
  secretType: SecretType;
  source: 'paste' | 'generate';
  generate: Generate;
  secret: string;
  /** Of the key file, if it has one. */
  passphrase: string;
  /** The password that a server wants after the key. Never stored. */
  second: string;
  /** Store the key still locked, and ask for the passphrase once per start. */
  keepLocked: boolean;
  /** What the server read in the key file `of`, or why it could not. */
  file: { of: string; info: KeyFile | null; error: string } | null;
}

export const emptyDraft = (username = ''): LoginDraft => ({
  username,
  secretType: 'password',
  source: 'paste',
  generate: 'ed25519',
  secret: '',
  passphrase: '',
  second: '',
  keepLocked: true,
  file: null,
});

/** Forgets what was typed as a secret. */
export function forgetSecret(d: LoginDraft) {
  d.secret = '';
  d.passphrase = '';
  d.second = '';
  d.file = null;
}

/** The largest key file that is read; a real key is far smaller. */
export const maxKeyFile = 64 << 10;

const isKey = (kind: Kind, d: LoginDraft) => kind === 'ssh' && d.secretType === 'private_key';
export const generating = (kind: Kind, d: LoginDraft) => isKey(kind, d) && d.source === 'generate';

/** What stops a key file from being sent, or ''. Its type and fingerprint were shown before (R0.19). */
export function keyError(d: LoginDraft): string {
  if (d.secret === '') return 'Paste or load the private key.';
  if (!d.file || d.file.of !== d.secret) return 'Lumarack is still reading the key file. Look at its fingerprint, then try again.';
  if (!d.file.info) return d.file.error;
  // One that stays locked can wait for its passphrase until the first connection.
  return d.keepLocked ? '' : noPassphrase(d);
}

/** Why a key cannot be used right now: it is locked, and no passphrase was typed. */
export const noPassphrase = (d: LoginDraft) =>
  d.secretType === 'private_key' && d.file?.of === d.secret && d.file.info?.locked && d.passphrase === '' ? 'Enter the passphrase of the key file.' : '';

/** The passphrase of a locked key file, and how to store it. */
export const keyParts = (d: LoginDraft) => (d.file?.info?.locked ? { ...(d.passphrase ? { passphrase: d.passphrase } : {}), keepLocked: d.keepLocked } : {});

/** What stops the draft, or ''. The server checks it fully. */
export function draftError(kind: Kind, d: LoginDraft): string {
  if (kind !== 'vnc' && d.username.trim() === '') return 'Enter the user name.';
  if (generating(kind, d)) return '';
  if (isKey(kind, d)) return keyError(d);
  if (d.secret === '') return 'Enter the password.';
  return '';
}

/** The draft as the server takes it. */
export function loginInput(kind: Kind, d: LoginDraft, forFolder = false): LoginInput {
  const secret = generating(kind, d) ? { generate: d.generate } : { secret: d.secret, ...(isKey(kind, d) ? keyParts(d) : {}) };
  return {
    kind,
    ...(kind === 'vnc' ? {} : { username: d.username.trim() }),
    secretType: isKey(kind, d) ? 'private_key' : 'password',
    ...secret,
    ...(forFolder ? { forFolder } : {}),
  };
}

/**
 * Stored logins with the same kind and user name, to use instead of storing
 * another one. Only names are compared: whether a password is the same is
 * never said.
 */
export function sameUser(profiles: readonly Profile[] | null, kind: Kind, username: string): Profile[] {
  const u = username.trim();
  if (kind === 'vnc' || u === '') return [];
  return (profiles ?? []).filter((p) => p.kind === kind && p.username === u);
}

export const profileText = (p: Profile) =>
  p.username && !p.name.toLowerCase().includes(p.username.toLowerCase()) ? `${p.name} (user ${p.username})` : p.name;

const loopback = (a: string) => /^(localhost|::1|127(\.\d{1,3}){3})$/i.test(a.trim());

/** Password managers leave a field with these alone: it is another device's login. */
export const noManager = { 'data-1p-ignore': '', 'data-lpignore': 'true', 'data-bwignore': '' } as const;

/** Whether an admin's stored consent is for the path the endpoint takes now (inventory.CredentialPath). */
export const consentHolds = (e: Endpoint, jumpHost: string) =>
  !!e.credentialUnverified && e.credentialPath === (e.via === 'ssh' ? 'ssh' : jumpHost ? `jump:${jumpHost}` : 'direct');

/** Through SSH to the host itself, the confirmed SSH connection proves who answers VNC. */
export const provenPath = (e: Pick<Endpoint, 'via' | 'address'>) => e.via === 'ssh' && loopback(e.address);
