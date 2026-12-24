// Typed calls for the assistant (R0.12, internal/api/assistant.go). Its
// answers are untrusted text; see answer.ts.
import type { Api, ApiResult } from '../api';
import { isObj, isStr } from '../runs/api';
import { enc } from '../workspace/api';

export type Provider = 'claude' | 'gemini' | 'openai' | 'local';

export const providerNames: Record<Provider, string> = {
  claude: 'Claude API',
  gemini: 'Gemini API',
  openai: 'OpenAI-compatible',
  local: 'Local model',
};

export const providerDefaults: Record<Provider, { address: string; model: string }> = {
  claude: { address: 'https://api.anthropic.com', model: 'claude-opus-5-6' },
  gemini: { address: 'https://generativelanguage.googleapis.com/v1beta/openai', model: '' },
  openai: { address: 'https://api.openai.com/v1', model: '' },
  local: { address: 'http://127.0.0.1:11434/v1', model: '' },
};

export const defaultDailyLimit = 200;
export const maxDailyLimit = 10_000;
/** Bounds on a request, as internal/core/assistant has them (bytes). */
export const maxQuestionBytes = 4000;
export const maxTextBytes = 32 * 1024;
export const maxHosts = 50;

/** How many providers can be set up, and how long a name may be (characters). */
export const maxProviders = 20;
export const maxNameLength = 60;

/** One provider of the instance. It never carries the key. */
export interface ProviderConfig {
  id: string;
  name: string;
  enabled: boolean;
  default: boolean;
  provider: Provider;
  baseUrl: string;
  model: string;
  hasKey: boolean;
  dailyLimit: number;
}

export interface Change {
  name: string;
  enabled: boolean;
  default: boolean;
  provider: Provider;
  baseUrl: string;
  model: string;
  dailyLimit: number;
  apiKey: string;
  removeKey: boolean;
}

/** A provider a user may ask: those that are turned on. */
export interface Offer {
  id: string;
  name: string;
  provider: Provider;
  address: string;
  model: string;
  default: boolean;
}

export type Kind = 'command' | 'macro' | 'runbook' | 'explain';

export const kindNames: Record<Kind, string> = {
  command: 'A command',
  macro: 'A macro',
  runbook: 'A runbook',
  explain: 'Explain selected text',
};

export interface Input {
  kind: Kind;
  question: string;
  hostIds: string[];
  text: string;
  /** The provider the user chose; a request goes to it or fails. */
  providerId: string;
}

export interface Preview {
  /** The instance's own name for the provider. */
  name: string;
  provider: string;
  address: string;
  model: string;
  system: string;
  message: string;
  redacted: number;
  /** Another model of the provider may answer if this one declines. */
  fallback?: boolean;
  /** The text crosses a network without TLS. */
  unencrypted?: boolean;
  hash: string;
}

export interface Job {
  id: string;
  state: 'running' | 'done' | 'failed' | 'cancelled';
  text: string;
  error?: string;
  truncated?: boolean;
}

const isKind = (v: unknown) => isStr(v) && Object.hasOwn(providerNames, v as string);

const isProvider = (v: unknown): v is ProviderConfig =>
  isObj(v) &&
  [v.id, v.name, v.baseUrl, v.model].every(isStr) &&
  v.id !== '' &&
  isKind(v.provider) &&
  [v.enabled, v.default, v.hasKey].every((b) => typeof b === 'boolean') &&
  Number.isInteger(v.dailyLimit);

const isOffer = (v: unknown): v is Offer =>
  isObj(v) && [v.id, v.name, v.address, v.model].every(isStr) && v.id !== '' && isKind(v.provider) && typeof v.default === 'boolean';

const listOf =
  <T>(one: (v: unknown) => v is T) =>
  (v: unknown): v is { providers: T[] } =>
    isObj(v) && Array.isArray(v.providers) && v.providers.every(one);

const isPreview = (v: unknown): v is Preview =>
  isObj(v) && [v.name, v.provider, v.address, v.model, v.system, v.message, v.hash].every(isStr) && Number.isInteger(v.redacted);

const isJob = (v: unknown): v is Job =>
  isObj(v) &&
  isStr(v.id) &&
  /^[0-9a-f]{1,64}$/.test(v.id as string) &&
  ['running', 'done', 'failed', 'cancelled'].includes(String(v.state)) &&
  isStr(v.text) &&
  (v.error === undefined || isStr(v.error));

const admin = '/api/admin/assistant';
const at = (ws: string) => `/api/workspaces/${enc(ws)}/assistant`;

/** The instance's providers, the default one first. */
export const getProviders = (api: Api) => api.send('GET', admin, undefined, listOf(isProvider));
export const createProvider = (api: Api, change: Change) => api.send('POST', admin, change, isProvider);
/** Only the choice: nothing else of the provider is written. */
export const setDefaultProvider = (api: Api, id: string) => api.send<unknown>('PUT', `${admin}/${enc(id)}/default`);
export const updateProvider = (api: Api, id: string, change: Change) => api.send('PUT', `${admin}/${enc(id)}`, change, isProvider);
export const removeProvider = (api: Api, id: string) => api.send<undefined>('DELETE', `${admin}/${enc(id)}`);

/** Whether the workspace's users may ask; null when the server did not say. */
export async function assistantEnabled(api: Api, ws: string): Promise<boolean | null> {
  const res = await api.send<unknown>('GET', at(ws));
  return res.ok && isObj(res.data) && typeof res.data.enabled === 'boolean' ? res.data.enabled : null;
}

/** The providers the workspace's user may ask. */
export const offeredProviders = (api: Api, ws: string) => api.send('GET', at(ws), undefined, listOf(isOffer));

export const previewRequest = (api: Api, ws: string, input: Input): Promise<ApiResult<Preview>> =>
  api.send('POST', `${at(ws)}/preview`, input, isPreview);
export const startRequest = (api: Api, ws: string, input: Input, hash: string) =>
  api.send('POST', `${at(ws)}/requests`, { ...input, hash }, isJob);
export const getRequest = (api: Api, ws: string, id: string) => api.send('GET', `${at(ws)}/requests/${enc(id)}`, undefined, isJob);
export const cancelRequest = (api: Api, ws: string, id: string) => api.send<undefined>('DELETE', `${at(ws)}/requests/${enc(id)}`);
