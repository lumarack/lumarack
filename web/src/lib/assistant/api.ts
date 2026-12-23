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

export interface Config {
  enabled: boolean;
  /** '' while nothing is set up. */
  provider: Provider | '';
  baseUrl: string;
  model: string;
  hasKey: boolean;
  dailyLimit: number;
}

export interface Change {
  enabled: boolean;
  provider: Provider;
  baseUrl: string;
  model: string;
  dailyLimit: number;
  apiKey: string;
  removeKey: boolean;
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
}

export interface Preview {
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

const isConfig = (v: unknown): v is Config =>
  isObj(v) &&
  typeof v.enabled === 'boolean' &&
  (v.provider === '' || Object.hasOwn(providerNames, String(v.provider))) &&
  isStr(v.baseUrl) &&
  isStr(v.model) &&
  typeof v.hasKey === 'boolean' &&
  Number.isInteger(v.dailyLimit);

const isPreview = (v: unknown): v is Preview =>
  isObj(v) && [v.provider, v.address, v.model, v.system, v.message, v.hash].every(isStr) && Number.isInteger(v.redacted);

const isJob = (v: unknown): v is Job =>
  isObj(v) &&
  isStr(v.id) &&
  /^[0-9a-f]{1,64}$/.test(v.id as string) &&
  ['running', 'done', 'failed', 'cancelled'].includes(String(v.state)) &&
  isStr(v.text) &&
  (v.error === undefined || isStr(v.error));

const admin = '/api/admin/assistant';
const at = (ws: string) => `/api/workspaces/${enc(ws)}/assistant`;

export const getConfig = (api: Api) => api.send('GET', admin, undefined, isConfig);
export const saveConfig = (api: Api, change: Change) => api.send('PUT', admin, change, isConfig);

/** Whether the workspace's users may ask; null when the server did not say. */
export async function assistantEnabled(api: Api, ws: string): Promise<boolean | null> {
  const res = await api.send<unknown>('GET', at(ws));
  return res.ok && isObj(res.data) && typeof res.data.enabled === 'boolean' ? res.data.enabled : null;
}

export const previewRequest = (api: Api, ws: string, input: Input): Promise<ApiResult<Preview>> =>
  api.send('POST', `${at(ws)}/preview`, input, isPreview);
export const startRequest = (api: Api, ws: string, input: Input, hash: string) =>
  api.send('POST', `${at(ws)}/requests`, { ...input, hash }, isJob);
export const getRequest = (api: Api, ws: string, id: string) => api.send('GET', `${at(ws)}/requests/${enc(id)}`, undefined, isJob);
export const cancelRequest = (api: Api, ws: string, id: string) => api.send<undefined>('DELETE', `${at(ws)}/requests/${enc(id)}`);
