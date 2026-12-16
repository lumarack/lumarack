import { describe, expect, it } from 'vitest';
import { runbookOf, runbookPreviewOf, saveError } from './api';
import { preview, runbook } from './fixtures.test-util';

describe('runbook answers', () => {
  it('reads a runbook and refuses a malformed one', () => {
    expect(runbookOf(runbook())?.spec.steps[0].sudo).toBe(true);
    expect(runbookOf({ ...runbook(), id: '../x' })).toBeNull();
    expect(runbookOf({ ...runbook(), files: [{ name: '../etc/passwd', size: 1, sha256: '' }] })).toBeNull();
    expect(runbookOf({ ...runbook(), revision: 'two' })).toBeNull();
  });
  it('reads a scoped member\'s runbook without body or targets', () => {
    const rb = runbookOf({ ...runbook(), body: '', spec: { ...runbook().spec, targets: null } });
    expect(rb?.body).toBe('');
    expect(rb?.spec.targets).toBeNull();
  });
  it('reads a preview and refuses one with a bad host or step', () => {
    expect(runbookPreviewOf(preview())?.batches).toEqual([['h1'], ['h2']]);
    expect(runbookPreviewOf(preview({ batches: [['h 1']] }))).toBeNull();
    expect(runbookPreviewOf(preview({ steps: [{ index: 0, name: 'x', kind: 'exec', timeoutSeconds: 1 }] }))).toBeNull();
    expect(runbookPreviewOf(preview({ previewId: 'short' }))).toBeNull();
  });
  it('names the line and column of a refused text', () => {
    expect(saveError({ kind: 'error', status: 400, code: 'invalid', message: 'The runbook is not valid: unknown field.', line: 4, column: 3 })).toBe(
      'Line 4, column 3: The runbook is not valid: unknown field.',
    );
    expect(saveError({ kind: 'error', status: 409, code: 'runbook_changed', message: 'x' })).toMatch(/Someone changed/);
  });
});
