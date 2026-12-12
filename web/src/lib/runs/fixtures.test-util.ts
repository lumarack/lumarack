// Run Command fixtures in the server's JSON shape (internal/api/runs.go).

export const runInfo = (over: Record<string, unknown> = {}) => ({
  id: 'r1',
  userId: 'u2',
  username: 'oper',
  hostCount: 2,
  concurrency: 8,
  timeoutSeconds: 60,
  confirmedEnvironment: false,
  confirmedDestructive: false,
  rerunOf: null,
  startedAt: '2026-12-12T10:00:00Z',
  endedAt: null,
  status: 'running',
  outputBytes: 0,
  commandSha256: 'a'.repeat(64),
  targetsSha256: 'b'.repeat(64),
  ...over,
});

export const host = (over: Record<string, unknown> = {}) => ({
  seq: 0,
  hostId: 'h1',
  hostName: 'web-01',
  environment: 'prod',
  endpointId: 'e1',
  connectionId: '',
  status: 'done',
  reason: '',
  exitCode: 0,
  startedAt: '2026-12-12T10:00:00Z',
  endedAt: '2026-12-12T10:00:02Z',
  outputBytes: 3,
  outputTruncated: false,
  outputSha256: '',
  head: 'ok\n',
  ...over,
});
