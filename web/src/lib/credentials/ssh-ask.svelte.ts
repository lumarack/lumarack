// What a pane asks for while it connects over SSH (R0.19): the passphrase of a
// locked key, a login where none is stored, and whether a new host key is the
// right one. A typed login serves one connection; it is stored only after it
// worked, and only when an admin chose so.
import { SvelteMap } from 'svelte/reactivity';
import { errorText, type Api } from '../api';
import { setHostLogin, type LoginInput } from '../workspace/api';
import { holdPassword, openKey, typedLogin } from './api';
import { draftError, forgetSecret, loginInput, noPassphrase, type LoginDraft } from './login';

/** Codes this can ask about; the pane shows its own text for any other. */
export const askCodes = ['key_locked', 'second_password', 'no_credential', 'login_second', 'login_refused', 'login_ticket', 'login_method', 'host_key_unconfirmed'];

/** How often each stored key was opened, or the password after it typed, here: every pane that waits for one goes on at once. */
const opened = new SvelteMap<string, number>();
export const openings = (profileId: string) => opened.get(profileId) ?? 0;

export type Keep = 'once' | 'host' | 'folder';

export interface AskPlace {
  workspace: string;
  hostId: string;
  hostName: string;
  endpointId: string;
}

export class SshAsk {
  #api: Api;
  readonly place: AskPlace;
  /** Waits until the login worked. Held in memory only, and forgotten either way. */
  #save: { input: LoginInput; keep: Keep; second: string } | null = null;

  constructor(api: Api, place: AskPlace) {
    this.#api = api;
    this.place = place;
  }

  /** Opens a locked key; the answer is why not. */
  async open(profileId: string, passphrase: string): Promise<string> {
    const { workspace, hostId } = this.place;
    const res = await openKey(this.#api, workspace, hostId, profileId, passphrase);
    if (!res.ok) return errorText(res);
    opened.set(profileId, openings(profileId) + 1);
    return '';
  }

  /** Keeps the password that the server at endpoint at wants after the key; the answer is why not. */
  async hold(profileId: string, at: string, password: string): Promise<string> {
    const { workspace, hostId } = this.place;
    const res = await holdPassword(this.#api, workspace, hostId, at, profileId, password);
    if (!res.ok) return errorText(res);
    opened.set(profileId, openings(profileId) + 1);
    return '';
  }

  /** Hands the typed login over for one connection. */
  async login(draft: LoginDraft, keep: Keep): Promise<{ ticket: string } | { error: string }> {
    const isKey = draft.secretType === 'private_key';
    const stop = keep === 'once' && isKey ? (draft.username.trim() ? (draft.secret ? '' : 'Paste or load the private key.') : 'Enter the user name.') : draftError('ssh', draft) || noPassphrase(draft);
    if (stop) return { error: stop };
    const { workspace, hostId, endpointId } = this.place;
    const input = keep === 'once' ? null : loginInput('ssh', draft, keep === 'folder');
    const res = await typedLogin(this.#api, workspace, hostId, endpointId, {
      username: draft.username.trim(),
      secretType: draft.secretType,
      secret: draft.secret,
      ...(isKey && draft.passphrase ? { passphrase: draft.passphrase } : {}),
      ...(isKey && draft.second ? { password: draft.second } : {}),
    });
    if (!res.ok) return { error: errorText(res) };
    this.#save = input && { input, keep, second: isKey ? draft.second : '' };
    forgetSecret(draft);
    return { ticket: res.data };
  }

  /** The connection did not come about: nothing is stored. */
  drop() {
    this.#save = null;
  }

  /** The connection stands. Stores the login if that was chosen, and says how it went. */
  async connected(): Promise<string> {
    const save = this.#save;
    this.#save = null;
    if (!save) return '';
    const { workspace, hostId, hostName } = this.place;
    const res = await setHostLogin(this.#api, workspace, hostId, save.input);
    if (!res.ok) return `Connected, but the login was not saved: ${errorText(res)}`;
    const id = res.data.resolved.ssh_credential_profile?.value;
    // The passphrase was typed a moment ago: it is not asked for again.
    if (save.input.keepLocked && save.input.passphrase && typeof id === 'string') await this.open(id, save.input.passphrase);
    if (save.second && typeof id === 'string') await this.hold(id, this.place.endpointId, save.second);
    return save.keep === 'folder' ? 'The login is saved for the folder.' : `The login is saved for ${hostName}.`;
  }
}
