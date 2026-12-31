/**
 * @jest-environment jsdom
 */
import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { MitreCoverageResponse, MitreCoverageTechnique } from '../../common';
import { MitreCoverageTab, coverageShade, falsePositiveRate, sortCoverageRows, techniquesByTactic } from './mitre_coverage';

configure({ testIdAttribute: 'data-test-subj' });

function technique(overrides: Partial<MitreCoverageTechnique> & { id: string }): MitreCoverageTechnique {
  return {
    name: overrides.id,
    tactics: [],
    tacticsInferred: false,
    total: 1,
    open: 1,
    in_progress: 0,
    closed: 0,
    truePositive: 0,
    falsePositive: 0,
    lastSeen: '2026-11-20T08:30:00.000Z',
    topRules: [],
    ...overrides,
  };
}

const bruteForce = technique({
  id: 'T1110',
  name: 'Brute Force',
  tactics: ['Credential Access'],
  total: 12,
  open: 5,
  in_progress: 1,
  closed: 6,
  truePositive: 2,
  falsePositive: 3,
  topRules: [{ id: '5712', description: 'sshd: brute force', count: 9 }],
});
const validAccounts = technique({ id: 'T1078', name: 'Valid Accounts', tactics: ['Initial Access', 'Persistence'], total: 4, open: 4 });
const ics = technique({ id: 'T0803', total: 1 });

const coverage: MitreCoverageResponse = {
  from: 'now-7d',
  to: 'now',
  techniques: [bruteForce, validAccounts, ics],
  totals: { recordsWithMitre: 15, recordsTotal: 60, techniques: 3, tactics: 3 },
  truncated: false,
  limit: 300,
};

function apiWith(result: () => Promise<MitreCoverageResponse>) {
  return {
    fetchMitreCoverage: jest.fn(result),
    appUrl: jest.fn((path: string) => `/base${path}`),
  };
}

describe('coverage helpers', () => {
  test('coverageShade: log scale to the busiest technique, 0 for nothing', () => {
    expect(coverageShade(0, 12)).toBe(0);
    expect(coverageShade(3, 0)).toBe(0);
    expect(coverageShade(1, 1)).toBe(5);
    expect(coverageShade(12, 12)).toBe(5);
    expect(coverageShade(4, 12)).toBe(4);
    expect(coverageShade(1, 12)).toBe(2);
    expect(coverageShade(1, 100000)).toBe(1);
    expect(coverageShade(500, 12)).toBe(5);
  });

  test('techniquesByTactic keeps all 14 tactics and repeats a technique under each of its tactics', () => {
    const columns = techniquesByTactic(coverage.techniques);
    expect(Object.keys(columns)).toHaveLength(14);
    expect(columns['Credential Access'].map((t) => t.id)).toEqual(['T1110']);
    expect(columns['Initial Access'].map((t) => t.id)).toEqual(['T1078']);
    expect(columns.Persistence.map((t) => t.id)).toEqual(['T1078']);
    expect(columns.Impact).toEqual([]);
  });

  test('falsePositiveRate is over closed records and null with none closed', () => {
    expect(falsePositiveRate(bruteForce)).toBe(0.5);
    expect(falsePositiveRate(validAccounts)).toBeNull();
  });

  test('sortCoverageRows sorts both ways and keeps rows without a value last', () => {
    const rows = [
      { id: 'a', total: 2, fpRate: null as number | null },
      { id: 'b', total: 9, fpRate: 0.5 },
      { id: 'c', total: 2, fpRate: 0.1 },
    ];
    expect(sortCoverageRows(rows, 'total', 'desc').map((r) => r.id)).toEqual(['b', 'a', 'c']);
    expect(sortCoverageRows(rows, 'total', 'asc').map((r) => r.id)).toEqual(['a', 'c', 'b']);
    expect(sortCoverageRows(rows, 'fpRate', 'desc').map((r) => r.id)).toEqual(['b', 'c', 'a']);
    expect(sortCoverageRows(rows, 'fpRate', 'asc').map((r) => r.id)).toEqual(['c', 'b', 'a']);
    expect(sortCoverageRows(rows, 'id', 'desc').map((r) => r.id)).toEqual(['c', 'b', 'a']);
  });
});

describe('MitreCoverageTab', () => {
  test('fetches the window once and renders tiles, all 14 tactic columns, shaded cells, legend and table', async () => {
    const apiService = apiWith(async () => coverage);
    render(<MitreCoverageTab apiService={apiService as any} from="now-7d" to="now" />);
    // The matrix frame is there while loading, so nothing shifts when the data lands.
    expect(screen.getByTestId('wamMitreMatrix').getAttribute('aria-busy')).toBe('true');
    await waitFor(() => expect(screen.getAllByTestId('wamMitreCell')).toHaveLength(3));
    expect(apiService.fetchMitreCoverage).toHaveBeenCalledTimes(1);
    expect(apiService.fetchMitreCoverage).toHaveBeenCalledWith('now-7d', 'now');

    expect(screen.getByTestId('wamMitreStatTechniques').textContent).toContain('3');
    expect(screen.getByTestId('wamMitreStatTactics').textContent).toContain('3 of 14');
    expect(screen.getByTestId('wamMitreStatMapped').textContent).toContain('25%');
    expect(screen.getByTestId('wamMitreStatBusiest').textContent).toContain('T1110');

    const matrix = screen.getByTestId('wamMitreMatrix');
    expect(matrix.querySelectorAll('.wamMitreColumn')).toHaveLength(14);
    expect(matrix.querySelectorAll('.wamMitreColumn--empty')).toHaveLength(11);
    const names = Array.from(matrix.querySelectorAll('.wamMitreColumn__name')).map((el) => el.textContent);
    expect(names[0]).toBe('Reconnaissance');
    expect(names[13]).toBe('Impact');
    expect(screen.getByTestId('wamMitreColumn-Impact').textContent).toContain('None observed');

    const cell = screen.getByTestId('wamMitreColumn-Credential Access').querySelector('button.wamMitreCell') as HTMLButtonElement;
    expect(cell.getAttribute('aria-label')).toBe('T1110 Brute Force, 12 alerts, Credential Access');
    expect(cell.className).toContain('wamMitreCell--s5');
    expect(cell.textContent).toContain('T1110');
    expect(cell.textContent).toContain('12');
    expect(cell.textContent).toContain('Brute Force');

    expect(screen.getByTestId('wamMitreLegend').textContent).toContain('log scale');
    expect(screen.getByTestId('wamMitreUnplaced').textContent).toContain('1 technique has no enterprise tactic');
    const table = screen.getByTestId('wamMitreTable');
    expect(table.textContent).toContain('Valid Accounts');
    expect(table.textContent).toContain('Initial Access, Persistence');
    expect(table.textContent).toContain('50%');
    expect(table.textContent).toContain('T0803');
  });

  test('a cell opens the detail with the status split, outcomes, top rules and the queue link for technique and period', async () => {
    const apiService = apiWith(async () => coverage);
    render(<MitreCoverageTab apiService={apiService as any} from="now-7d" to="now" />);
    await waitFor(() => expect(screen.getAllByTestId('wamMitreCell')).toHaveLength(3));
    fireEvent.click(screen.getByTestId('wamMitreColumn-Credential Access').querySelector('button.wamMitreCell') as HTMLButtonElement);
    const detail = await screen.findByTestId('wamMitreDetail');
    expect(detail.textContent).toContain('T1110 Brute Force');
    expect(detail.textContent).toContain('Credential Access');
    expect(detail.textContent).toContain('12 alerts');
    expect(detail.textContent).toContain('3 (50% of closed)');
    expect(detail.textContent).toContain('sshd: brute force');
    const href = screen.getByTestId('wamMitreOpenInQueue').getAttribute('href') as string;
    expect(href.startsWith('/base/app/wazuh-alert-manager?')).toBe(true);
    const params = new URL(href, 'http://localhost').searchParams;
    expect(params.get('tab')).toBe('alerts');
    expect(params.get('q')).toBe('rule.mitre.id:"T1110"');
    expect(params.get('from')).toBe('now-7d');
    expect(params.get('to')).toBe('now');
  });

  test('explains an empty period instead of drawing an empty matrix', async () => {
    const apiService = apiWith(async () => ({
      ...coverage,
      techniques: [],
      totals: { recordsWithMitre: 0, recordsTotal: 42, techniques: 0, tactics: 0 },
    }));
    render(<MitreCoverageTab apiService={apiService as any} from="now-7d" to="now" />);
    const empty = await screen.findByTestId('wamMitreEmpty');
    expect(empty.textContent).toContain('No ATT&CK-mapped alerts in this period');
    expect(empty.textContent).toContain('not the rules installed');
    expect(screen.queryByTestId('wamMitreMatrix')).toBeNull();
  });

  test('says when the technique list was cut', async () => {
    const apiService = apiWith(async () => ({ ...coverage, truncated: true, totals: { ...coverage.totals, techniques: 412 } }));
    render(<MitreCoverageTab apiService={apiService as any} from="now-7d" to="now" />);
    const callout = await screen.findByTestId('wamMitreTruncated');
    expect(callout.textContent).toContain('Showing the 300 busiest of about 412 techniques');
  });

  test('shows the server message on failure and retries', async () => {
    let calls = 0;
    const apiService = apiWith(async () => {
      calls += 1;
      if (calls === 1) throw { body: { message: 'ATT&CK coverage aggregation failed: no permissions' } };
      return coverage;
    });
    render(<MitreCoverageTab apiService={apiService as any} from="now-7d" to="now" />);
    const error = await screen.findByTestId('wamMitreError');
    expect(error.textContent).toContain('no permissions');
    fireEvent.click(screen.getByTestId('wamMitreRetry'));
    await waitFor(() => expect(screen.getAllByTestId('wamMitreCell')).toHaveLength(3));
    expect(screen.queryByTestId('wamMitreError')).toBeNull();
  });
});
