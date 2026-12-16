// Runbook fixtures in the server's JSON shape (internal/api/runbooks.go, runbook_runs.go).
export const hostile = '<img src=x onerror=alert(1)>';

export const summary = (over: Record<string, unknown> = {}) => ({
  id: 'rb1',
  name: 'install-nginx',
  description: 'Install nginx',
  revision: 2,
  steps: 2,
  params: 1,
  files: 0,
  missing: 0,
  manifestSha256: 'a'.repeat(64),
  updatedBy: 'u1',
  updatedByName: 'root-admin',
  updatedAt: '2026-12-16T10:00:00Z',
  ...over,
});

export const runbook = (over: Record<string, unknown> = {}) => ({
  id: 'rb1',
  name: 'install-nginx',
  revision: 2,
  body: 'name: install-nginx\nsteps:\n  - name: Reload\n    run: systemctl reload nginx\n',
  bodySha256: 'b'.repeat(64),
  manifestSha256: 'a'.repeat(64),
  spec: {
    name: 'install-nginx',
    description: 'Install nginx',
    params: [{ name: 'version', pattern: '^[0-9.]{1,16}$' }],
    targets: { tags: ['role:web'], environment: ['staging'], folder: '' },
    strategy: { batchSize: 5, maxFailPercent: 10, timeoutSeconds: 3600 },
    steps: [{ name: 'Reload', run: 'systemctl reload nginx', sudo: true, timeoutSeconds: 60 }],
  },
  files: [],
  missing: [],
  updatedBy: 'u1',
  updatedByName: 'root-admin',
  updatedAt: '2026-12-16T10:00:00Z',
  ...over,
});

export const preview = (over: Record<string, unknown> = {}) => ({
  previewId: 'P'.repeat(43),
  expiresAt: '2026-12-16T10:10:00Z',
  runbook: { id: 'rb1', name: 'install-nginx', revision: 2, manifestSha256: 'a'.repeat(64) },
  hosts: [
    { hostId: 'h1', hostName: 'web-01', environment: 'prod', address: '10.0.0.1', port: 22 },
    { hostId: 'h2', hostName: 'web-02', environment: 'lab', address: '10.0.0.2', port: 22 },
  ],
  skipped: [{ hostId: 'h3', hostName: 'db-01', environment: 'staging', reason: 'host_key_unconfirmed' }],
  batches: [['h1'], ['h2']],
  steps: [
    { index: 0, name: `Install ${hostile}`, kind: 'run', sudo: true, timeoutSeconds: 600, command: "sudo -n -- sh -c 'apt-get install -y nginx\u202e'", destructive: false },
    { index: 1, name: 'Reboot', kind: 'run', sudo: false, timeoutSeconds: 60, command: 'reboot', destructive: true },
  ],
  strategy: { batchSize: 1, maxFailPercent: 10, timeoutSeconds: 3600 },
  concurrency: 1,
  warnings: ['prod', 'destructive'],
  prod: true,
  destructive: true,
  ...over,
});
