import { render, screen, within } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import type { HostSummary } from '../types';
import HostRow from './HostRow.svelte';

const now = new Date('2026-11-30T14:00:00Z');
const host: HostSummary = {
  name: 'db-prod-03',
  address: '10.20.4.17',
  environment: 'prod',
  power: 'on',
  health: 'warning',
  polledAt: new Date('2026-11-30T13:58:00Z'),
};

function renderRow(props: { host: HostSummary; selected?: boolean }) {
  const table = document.createElement('table');
  const tbody = document.createElement('tbody');
  table.append(tbody);
  document.body.append(table);
  render(HostRow, { target: tbody, props: { now, ...props } });
  return screen.getByRole('row');
}

describe('HostRow', () => {
  it('shows name, address, environment, power, health and last poll', () => {
    const r = within(renderRow({ host }));
    expect(r.getByText('db-prod-03')).toHaveClass('lr-hostrow__name');
    expect(r.getByText('10.20.4.17')).toHaveClass('lr-hostrow__addr');
    expect(r.getByText('prod')).toHaveClass('lr-env--prod');
    expect(r.getByText('On')).toHaveClass('lr-badge--ok');
    expect(r.getByText('Warning')).toHaveClass('lr-badge--warn');
    expect(r.getByText('Polled 2 min ago')).toBeInTheDocument();
  });

  it('shows unknown state honestly', () => {
    const r = within(renderRow({ host: { ...host, power: 'unknown', health: 'unknown', polledAt: null } }));
    expect(r.getAllByText('Unknown')).toHaveLength(2);
    expect(r.getByText('Not polled yet')).toBeInTheDocument();
  });

  it.each([true, false])('sets aria-selected=%s', (selected) => {
    expect(renderRow({ host, selected })).toHaveAttribute('aria-selected', String(selected));
  });
});
