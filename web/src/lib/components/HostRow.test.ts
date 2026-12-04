import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import type { BmcSummary, HostSummary } from '../types';
import HostRow from './HostRow.svelte';

const now = new Date('2026-11-30T14:00:00Z');
const bmc: BmcSummary = {
  indicator: 'warning',
  state: 'ok',
  power: 'on',
  health: 'warning',
  alerts: 2,
  collectedAt: new Date('2026-11-30T13:58:00Z'),
  stale: false,
  endpoints: 1,
};
const host: HostSummary = { id: 'h1', name: 'db-prod-03', environment: 'prod', bmc };

function renderRow(props: { host: HostSummary; current?: boolean; onSelect?: (h: HostSummary) => void }) {
  const table = document.createElement('table');
  const tbody = document.createElement('tbody');
  table.append(tbody);
  document.body.append(table);
  render(HostRow, { target: tbody, props: { now, ...props } });
  return screen.getByRole('row');
}

describe('HostRow', () => {
  it('shows name, environment, power, health, alerts, state and last poll', () => {
    const r = within(renderRow({ host }));
    expect(r.getByText('db-prod-03')).toHaveClass('lr-hostrow__name');
    expect(r.getByText('prod')).toHaveClass('lr-env--prod');
    expect(r.getByText('On')).toHaveClass('lr-badge--ok');
    expect(r.getByText('Warning')).toHaveClass('lr-badge--warn');
    expect(r.getByText('2')).toHaveClass('lr-hostrow__num');
    expect(r.getByText('OK')).toHaveClass('lr-badge--ok');
    expect(r.getByText('2 min ago')).toBeInTheDocument();
    expect(r.queryByText('stale')).not.toBeInTheDocument();
    expect(r.queryByText(/BMCs/)).not.toBeInTheDocument();
  });

  it('shows an address only when given', () => {
    const r = within(renderRow({ host: { ...host, address: '10.20.4.17' } }));
    expect(r.getByText('10.20.4.17')).toHaveClass('lr-hostrow__addr');
  });

  it('shows unknown, stale, failing and several BMCs honestly', () => {
    const b: BmcSummary = { ...bmc, power: 'unknown', health: 'unknown', state: 'auth_failed', stale: true, endpoints: 2 };
    const r = within(renderRow({ host: { ...host, bmc: b } }));
    expect(r.getAllByText('Unknown')).toHaveLength(2);
    expect(r.getByText('BMC refused the credential')).toHaveClass('lr-badge--crit');
    expect(r.getByText('stale')).toHaveClass('lr-badge--warn');
    expect(r.getByText('2 BMCs')).toBeInTheDocument();
  });

  it('says "Never" before a first poll and "No BMC" without one', () => {
    expect(within(renderRow({ host: { ...host, bmc: { ...bmc, collectedAt: null } } })).getByText('Never')).toBeInTheDocument();
    document.body.innerHTML = '';
    const r = within(renderRow({ host: { ...host, bmc: null } }));
    expect(r.getByText('No BMC')).toBeInTheDocument();
    expect(r.queryByText('Unknown')).not.toBeInTheDocument();
  });

  it('selects the host from its name button and marks the current host', async () => {
    const onSelect = vi.fn();
    const row = renderRow({ host, current: true, onSelect });
    expect(row).toHaveAttribute('aria-current', 'true');
    await fireEvent.click(within(row).getByRole('button', { name: 'db-prod-03' }));
    expect(onSelect).toHaveBeenCalledWith(host);
  });

  it('is not marked when not current and has no button without onSelect', () => {
    const row = renderRow({ host });
    expect(row).not.toHaveAttribute('aria-current');
    expect(within(row).queryByRole('button')).not.toBeInTheDocument();
  });
});
