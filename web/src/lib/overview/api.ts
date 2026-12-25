// The overview of all hosts (R0.17): one call, checked by shape.
import type { Api } from '../api';
import { isWord, listOf, problemOf, read, stampOf, textOf, type Problem } from '../alerts/api';
import { isId, isObj, isStr, nameOf } from '../runs/api';
import type { Environment } from '../types';
import { enc } from '../workspace/api';

export interface Finding {
  kind: string;
  state: 'ok' | 'bad' | 'unknown';
  detail: string;
}

export interface OverviewHost {
  id: string;
  name: string;
  environment: Environment | null;
  chosen: boolean;
  checked: string;
  seen: string;
  stale: boolean;
  reason: string;
  findings: Finding[];
  problems: Problem[];
  hardware: string;
  hardwareAt: string;
  hardwareStale: boolean;
}

export interface Overview {
  hosts: OverviewHost[];
  more: boolean;
  enabled: boolean;
  pausedReason: string;
  pausedSince: string;
  lastRound: string;
  now: string;
}

function findingOf(v: unknown): Finding | null {
  if (!isObj(v) || !isWord(v.kind) || !isStr(v.detail)) return null;
  // Any state that is not known to be fine or wrong is not known.
  const state = v.state === 'ok' || v.state === 'bad' ? v.state : 'unknown';
  return { kind: v.kind, state, detail: textOf(v.detail) };
}

function hostOf(v: unknown): OverviewHost | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !isWord(v.reason) || typeof v.chosen !== 'boolean' || typeof v.stale !== 'boolean') return null;
  const findings = listOf(v.findings, 50, findingOf);
  const problems = listOf(v.problems, 50, problemOf);
  if (!findings || !problems) return null;
  const e = v.environment;
  return {
    id: v.id,
    name: nameOf(v.name),
    environment: e === 'prod' || e === 'staging' || e === 'lab' ? e : null,
    chosen: v.chosen,
    checked: stampOf(v.checked),
    seen: stampOf(v.seen),
    stale: v.stale,
    reason: v.reason,
    findings,
    problems,
    hardware: textOf(v.hardware, 20),
    hardwareAt: stampOf(v.hardwareAt),
    hardwareStale: v.hardwareStale === true,
  };
}

export function overviewOf(v: unknown): Overview | null {
  if (!isObj(v) || typeof v.enabled !== 'boolean' || !isWord(v.pausedReason)) return null;
  const hosts = listOf(v.hosts, 5000, hostOf);
  if (!hosts) return null;
  return {
    hosts,
    more: v.more === true,
    enabled: v.enabled,
    pausedReason: v.pausedReason,
    pausedSince: stampOf(v.pausedSince),
    lastRound: stampOf(v.lastRound),
    now: stampOf(v.now),
  };
}

export const getOverview = (api: Api, ws: string) => read(api, `/api/workspaces/${enc(ws)}/overview`, overviewOf);
