import { describe, expect, it } from 'vitest';
import { defaultForm, escapePercent, formOf, specOf, splitLine, turnedOn, type ScheduleForm } from './cron-form';

const cases: [string, Partial<ScheduleForm>][] = [
  ['* * * * *', { every: 'minutes', step: 1 }],
  ['*/15 * * * *', { every: 'minutes', step: 15 }],
  ['5 * * * *', { every: 'hourly', minute: 5 }],
  ['30 2 * * *', { every: 'daily', minute: 30, hour: 2 }],
  ['30 2 * * 1,5', { every: 'weekly', minute: 30, hour: 2, days: [1, 5] }],
  ['0 4 15 * *', { every: 'monthly', minute: 0, hour: 4, day: 15 }],
  ['@reboot', { every: 'reboot' }],
];

describe('cron form', () => {
  it.each(cases)('reads and writes %s', (spec, want) => {
    const form = formOf(spec)!;
    expect(form).toMatchObject(want);
    expect(specOf({ ...defaultForm(), ...want })).toBe(spec);
    expect(specOf(form)).toBe(spec);
  });

  it('opens ranges, names and shortcuts in the form', () => {
    expect(formOf('0 9 * * mon-fri')).toMatchObject({ every: 'weekly', days: [1, 2, 3, 4, 5] });
    expect(formOf('0 9 * * 7')).toMatchObject({ days: [0] });
    expect(formOf('@daily')).toMatchObject({ every: 'daily', hour: 0 });
    expect(formOf('@weekly')).toMatchObject({ every: 'weekly', days: [0] });
  });

  it.each(['0 9 * 1 *', '0 9 1 * 1', '0,30 * * * *', '* 2 * * *', '0 */2 * * *', '@yearly', '61 * * * *', 'nonsense'])(
    'leaves %s to be written by hand',
    (spec) => expect(formOf(spec)).toBeNull(),
  );

  it('says nothing while a value is missing', () => {
    expect(specOf({ ...defaultForm(), every: 'weekly', days: [] })).toBe('');
    expect(specOf({ ...defaultForm(), minute: NaN })).toBe('');
  });

  it('cuts a line as cron does', () => {
    expect(splitLine('30 2 * * 1\t/bin/a  -x "b  c"')).toEqual({ spec: '30 2 * * 1', command: '/bin/a  -x "b  c"' });
    expect(splitLine('@reboot /bin/a')).toEqual({ spec: '@reboot', command: '/bin/a' });
    expect(splitLine('1 2')).toEqual({ spec: '1 2', command: '' });
  });

  it('escapes only bare percent signs and turns a job on', () => {
    expect(escapePercent('date +%F \\%d %%')).toBe('date +\\%F \\%d \\%\\%');
    expect(turnedOn('# 0 1 * * * a')).toBe('0 1 * * * a');
    expect(turnedOn('##  0 1 * * * a')).toBe('0 1 * * * a');
  });
});
