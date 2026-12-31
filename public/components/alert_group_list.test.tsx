/**
 * @jest-environment jsdom
 */
import React from 'react';
import { act, configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { readFileSync } from 'fs';
import { join } from 'path';
import { ALERT_BULK_UPDATE_MAX_IDS, Alert } from '../../common';
import type { AlertGroup, AlertGroupsResponse } from '../../common';
import { FINDING_TERMS, TerminologyContext } from '../terminology';
import {
  AlertGroupByControl,
  AlertGroupList,
  AlertGroupListProps,
  alertGroupDrillDown,
  alertGroupFooter,
  alertGroupId,
  alertGroupPrefKeys,
  alertGroupTitle,
  readAlertGroupBy,
  readAlertGroupSort,
  writeAlertGroupBy,
} from './alert_group_list';
import { ALERT_GRID_STORAGE_KEY, DEFAULT_ALERT_SORT, buildAlertQueueColumns } from './alerts_view';
import type { AlertFilterState } from './filter_bar';
import { densityRowHeight, gridPrefKeys } from './queue_grid';

configure({ testIdAttribute: 'data-test-subj' });

const NOW = Date.parse('2026-11-21T10:00:00.000Z');
const TERMS = { unit: 'alert', units: 'alerts' };

function alert(id: string, overrides: Partial<Alert['_source']> = {}): Alert {
  return {
    _id: id,
    _source: {
      '@timestamp': new Date(NOW - 6 * 60000).toISOString(),
      agent: { name: 'web-01', ip: '10.0.0.5' },
      rule: { id: '5710', description: 'sshd: attempt to login using a non-existent user', level: 5 },
      status: 'open',
      ...overrides,
    } as Alert['_source'],
  } as Alert;
}

function group(overrides: Partial<AlertGroup> = {}): AlertGroup {
  return {
    key: '5710',
    missing: false,
    label: 'sshd: attempt to login using a non-existent user',
    count: 1234,
    statusCounts: { open: 1200, in_progress: 30, closed: 4 },
    maxSeverityBand: 'high',
    maxLevel: 10,
    latest: new Date(Date.now() - 6 * 60000).toISOString(),
    agents: 3,
    unassigned: 0,
    ...overrides,
  };
}

function response(groups: AlertGroup[], overrides: Partial<AlertGroupsResponse> = {}): AlertGroupsResponse {
  return {
    groupBy: 'rule',
    sort: 'count',
    size: 50,
    groups,
    total: groups.reduce((sum, item) => sum + item.count, 0),
    totalGroups: groups.filter((item) => !item.missing).length,
    totalGroupsApproximate: false,
    otherCount: 0,
    missingCount: 0,
    multiValued: false,
    ...overrides,
  };
}

const GROUPS = [
  group(),
  group({ key: '5712', label: 'sshd: brute force', count: 3, statusCounts: { open: 0, in_progress: 1, closed: 2 }, maxSeverityBand: 'critical', maxLevel: 13, agents: 1, unassigned: 2 }),
];

const FILTERS = { statuses: ['open' as const], from: 'now-24h', to: 'now' };

const COLUMNS = buildAlertQueueColumns({ caseTitles: {}, now: NOW, openAlertById: jest.fn(), onOpenCase: jest.fn() });

function listProps(overrides: Partial<AlertGroupListProps> = {}): AlertGroupListProps {
  return {
    apiService: { fetchAlertGroups: jest.fn(async () => response(GROUPS)) },
    groupBy: 'rule',
    storageKey: ALERT_GRID_STORAGE_KEY,
    getFilterParams: () => FILTERS,
    refreshKey: '0:0',
    fetchGroupPage: jest.fn(async (target: AlertGroup, page: { from: number; size: number }) => ({
      hits: [alert(`${target.key}-a1`), alert(`${target.key}-a2`)],
      total: 2,
    })),
    columns: COLUMNS,
    gridSort: DEFAULT_ALERT_SORT,
    onGridSort: jest.fn(),
    selected: [],
    onSelectionChange: jest.fn(),
    onOpenAlert: jest.fn(),
    onDrillDown: jest.fn(),
    onToast: jest.fn(),
    ...overrides,
  };
}

async function renderList(overrides: Partial<AlertGroupListProps> = {}) {
  const props = listProps(overrides);
  let utils: ReturnType<typeof render> = undefined as any;
  await act(async () => {
    utils = render(<AlertGroupList {...props} />);
  });
  const rerender = async (next: Partial<AlertGroupListProps>) => {
    await act(async () => {
      utils.rerender(<AlertGroupList {...props} {...next} />);
    });
  };
  return { props, rerender };
}

const rows = () => screen.getAllByTestId('wamAlertGroupRow');
const within = (row: HTMLElement, subject: string) => row.querySelector(`[data-test-subj="${subject}"]`) as HTMLElement;
const toggle = async (index: number) => {
  await act(async () => {
    fireEvent.click(within(rows()[index], 'wamAlertGroupToggle'));
  });
};
const lastGroupsCall = (props: AlertGroupListProps) => {
  const calls = (props.apiService.fetchAlertGroups as jest.Mock).mock.calls;
  return calls[calls.length - 1];
};

beforeEach(() => {
  window.localStorage.clear();
});

describe('grouping preferences', () => {
  test('the choice is stored beside the grid layout and an unknown value reads as ungrouped', () => {
    expect(alertGroupPrefKeys(ALERT_GRID_STORAGE_KEY)).toEqual({ groupBy: 'wam.alertsGrid.groupBy', groupSort: 'wam.alertsGrid.groupSort' });
    expect(readAlertGroupBy(ALERT_GRID_STORAGE_KEY)).toBe('none');
    writeAlertGroupBy(ALERT_GRID_STORAGE_KEY, 'agent');
    expect(window.localStorage.getItem('wam.alertsGrid.groupBy')).toBe('"agent"');
    expect(readAlertGroupBy(ALERT_GRID_STORAGE_KEY)).toBe('agent');
    window.localStorage.setItem('wam.alertsGrid.groupBy', '"toString"');
    expect(readAlertGroupBy(ALERT_GRID_STORAGE_KEY)).toBe('none');
    window.localStorage.setItem('wam.alertsGrid.groupBy', 'not json');
    expect(readAlertGroupBy(ALERT_GRID_STORAGE_KEY)).toBe('none');
    window.localStorage.setItem('wam.alertsGrid.groupSort', '"oldest"');
    expect(readAlertGroupSort(ALERT_GRID_STORAGE_KEY)).toBe('count');
  });

  test('the control lists None and every dimension, and reports the pick', () => {
    const onChange = jest.fn();
    render(<AlertGroupByControl value="none" onChange={onChange} />);
    const select = screen.getByTestId('wamAlertGroupBy') as HTMLSelectElement;
    expect(Array.from(select.options).map((option) => option.text)).toEqual(['None', 'Rule', 'Agent', 'Source IP', 'Severity', 'Assignee', 'Technique']);
    expect(select.value).toBe('none');
    fireEvent.change(select, { target: { value: 'srcip' } });
    expect(onChange).toHaveBeenCalledWith('srcip');
  });
});

describe('alertGroupDrillDown', () => {
  const base: AlertFilterState = { statuses: ['open'], ruleIds: [], agentNames: [], alertTypes: [], assignedTo: [], q: '' };

  test('rule, agent and assignee land in their filter-bar controls', () => {
    expect(alertGroupDrillDown('rule', { key: '5710', missing: false }, base)).toEqual({ ...base, ruleIds: ['5710'] });
    expect(alertGroupDrillDown('agent', { key: 'web-01', missing: false }, base)).toEqual({ ...base, agentNames: ['web-01'] });
    expect(alertGroupDrillDown('assignee', { key: 'alice', missing: false }, base)).toEqual({ ...base, assignedTo: ['alice'] });
  });

  test('source IP and technique become a quoted query clause, joined to an existing query', () => {
    expect(alertGroupDrillDown('srcip', { key: '10.0.0.9', missing: false }, base).q).toBe('data.srcip:"10.0.0.9"');
    expect(alertGroupDrillDown('technique', { key: 'T1110.001', missing: false }, { ...base, q: 'ssh' }).q).toBe('(ssh) AND rule.mitre.id:"T1110.001"');
    expect(alertGroupDrillDown('srcip', { key: 'a"b', missing: false }, base).q).toBe('data.srcip:"a\\"b"');
  });

  test('the none group is a missing-field clause for every dimension', () => {
    expect(alertGroupDrillDown('rule', { key: '', missing: true }, base).q).toBe('(*:* AND NOT _exists_:rule.id)');
    expect(alertGroupDrillDown('assignee', { key: '', missing: true }, { ...base, q: 'ssh' }).q).toBe('(ssh) AND (*:* AND NOT _exists_:assigned_to)');
    expect(alertGroupDrillDown('severity', { key: '', missing: true }, base).q).toContain('NOT _exists_:rule.level AND NOT severity_label:(informational OR info');
  });

  test('a severity band is the level range on 4.x, inside any range already set, and the band filter on 5.0', () => {
    expect(alertGroupDrillDown('severity', { key: 'high', missing: false }, base)).toEqual({ ...base, levelMin: 7, levelMax: 11 });
    expect(alertGroupDrillDown('severity', { key: 'high', missing: false }, { ...base, levelMin: 9, levelMax: 15 })).toEqual({ ...base, levelMin: 9, levelMax: 11 });
    expect(alertGroupDrillDown('severity', { key: 'low', missing: false }, base)).toEqual({ ...base, levelMin: 0, levelMax: 3 });
    const critical = alertGroupDrillDown('severity', { key: 'critical', missing: false }, base);
    expect(critical.levelMin).toBe(12);
    expect(critical.levelMax).toBeUndefined();
    // Informational has no numeric level, so on a level-filter build it is a query clause.
    expect(alertGroupDrillDown('severity', { key: 'informational', missing: false }, base).q).toBe('(severity_label:(informational OR info OR informative) AND NOT _exists_:rule.level)');
    expect(alertGroupDrillDown('severity', { key: 'informational', missing: false }, base, true)).toEqual({ ...base, severities: ['informational'] });
    expect(alertGroupDrillDown('severity', { key: 'high', missing: false }, { ...base, severities: ['high', 'critical'] }, true)).toEqual({ ...base, severities: ['high'] });
    expect(alertGroupDrillDown('severity', { key: 'bogus', missing: false }, base)).toBe(base);
  });
});

describe('group labels and the truncation footer', () => {
  test('a rule shows its description over its id, other dimensions the key alone', () => {
    expect(alertGroupTitle('rule', { key: '5710', label: 'sshd: brute force', missing: false })).toEqual({ primary: 'sshd: brute force', secondary: 'Rule 5710' });
    expect(alertGroupTitle('agent', { key: 'web-01', label: 'web-01', missing: false })).toEqual({ primary: 'web-01', secondary: null });
    expect(alertGroupTitle('severity', { key: 'informational', label: 'Informational', missing: false })).toEqual({ primary: 'Info', secondary: null });
    expect(alertGroupTitle('assignee', { key: '', label: '(none)', missing: true })).toEqual({ primary: '(none)', secondary: 'Unassigned' });
    expect(alertGroupTitle('srcip', { key: '', label: '(none)', missing: true })).toEqual({ primary: '(none)', secondary: 'No source IP' });
    expect(alertGroupId({ key: 'none', missing: false })).not.toBe(alertGroupId({ key: '', missing: true }));
  });

  test('the footer is silent when every group is shown and honest when it is not', () => {
    expect(alertGroupFooter(response(GROUPS), TERMS)).toBeNull();
    expect(alertGroupFooter(response(GROUPS, { totalGroups: 240, otherCount: 5120 }), TERMS)).toBe('Showing the top 2 of 240 groups; 5,120 alerts are in other groups.');
    expect(alertGroupFooter(response(GROUPS, { totalGroups: 4100, totalGroupsApproximate: true, otherCount: 1 }), TERMS)).toBe('Showing the top 2 of ~4,100 groups; 1 alert is in other groups.');
    // The none group is not one of the counted groups.
    expect(alertGroupFooter(response([...GROUPS, group({ key: '', missing: true, label: '(none)' })], { totalGroups: 2 }), TERMS)).toBeNull();
  });
});

describe('AlertGroupList', () => {
  test('reads the groups with the applied filters and renders one aligned row per group', async () => {
    const { props } = await renderList();
    expect(lastGroupsCall(props)).toEqual([FILTERS, { groupBy: 'rule', sort: 'count', size: 50 }]);
    expect(rows()).toHaveLength(2);
    const first = rows()[0];
    expect(within(first, 'wamAlertGroupLabel').textContent).toBe('sshd: attempt to login using a non-existent user');
    expect(first.textContent).toContain('Rule 5710');
    expect(within(first, 'wamAlertGroupCount').textContent).toBe('1,234');
    expect(within(first, 'wamAlertGroupStatus-open').textContent).toBe('1,200');
    expect(within(first, 'wamAlertGroupStatus-in_progress').textContent).toBe('30');
    expect(within(first, 'wamAlertGroupStatus-closed').textContent).toBe('4');
    expect(within(first, 'wamAlertGroupSeverity').textContent).toBe('High 10');
    expect(within(first, 'wamAlertGroupLatest').textContent).toMatch(/ago$/);
    expect(within(first, 'wamAlertGroupAgents').textContent).toBe('3');
    expect(within(first, 'wamAlertGroupUnassigned').textContent).toBe('0');
    expect(within(first, 'wamAlertGroupUnassigned').className).toContain('wamGroupRow__num--zero');
    expect(first.className).toContain('wamGroupRow--high');
    expect(rows()[1].className).toContain('wamGroupRow--critical');
    expect(within(rows()[1], 'wamAlertGroupSeverity').textContent).toBe('Critical 13');
    expect(screen.getByTestId('wamAlertGroupSummary').textContent).toBe('2 groups · 1,237 alerts');
    expect(screen.queryByTestId('wamAlertGroupFooter')).toBeNull();
    // Nothing is loaded for a collapsed group.
    expect(props.fetchGroupPage).not.toHaveBeenCalled();
  });

  test('a 5.0 group shows its band without a number, and the none group a dash-free label', async () => {
    await renderList({
      groupBy: 'agent',
      apiService: {
        fetchAlertGroups: jest.fn(async () =>
          response(
            [
              group({ key: 'web-01', label: 'web-01', maxSeverityBand: 'critical', maxLevel: null }),
              group({ key: '', missing: true, label: '(none)', count: 2, maxSeverityBand: null, maxLevel: null, latest: null }),
            ],
            { groupBy: 'agent', missingCount: 2 }
          )
        ),
      },
    });
    expect(within(rows()[0], 'wamAlertGroupSeverity').textContent).toBe('Critical');
    expect(rows()[0].textContent).not.toContain('Rule ');
    expect(within(rows()[1], 'wamAlertGroupLabel').textContent).toBe('(none)');
    expect(rows()[1].textContent).toContain('No agent name');
    expect(within(rows()[1], 'wamAlertGroupSeverity').textContent).toBe('—');
    expect(rows()[1].className).toContain('wamGroupRow--none');
  });

  test('a first fetch in flight reads as loading, then as empty when nothing matches', async () => {
    let release: (value: AlertGroupsResponse) => void = () => undefined;
    const onLoadingChange = jest.fn();
    render(
      <AlertGroupList
        {...listProps({
          apiService: { fetchAlertGroups: jest.fn(() => new Promise<AlertGroupsResponse>((resolve) => { release = resolve; })) },
          onLoadingChange,
        })}
      />
    );
    expect(document.querySelector('.euiLoadingContent')).not.toBeNull();
    expect(screen.queryByTestId('wamAlertGroupsEmpty')).toBeNull();
    expect(onLoadingChange).toHaveBeenLastCalledWith(true);
    await act(async () => {
      release(response([]));
    });
    expect(screen.getByTestId('wamAlertGroupsEmpty').textContent).toContain('No alerts found');
    expect(onLoadingChange).toHaveBeenLastCalledWith(false);
  });

  test('a failed fetch shows the error with a retry that reads again', async () => {
    const fetchAlertGroups = jest
      .fn()
      .mockRejectedValueOnce({ body: { message: 'no permissions for [indices:data/read/search]' } })
      .mockResolvedValue(response(GROUPS));
    await renderList({ apiService: { fetchAlertGroups } });
    const error = screen.getByTestId('wamAlertGroupsError');
    expect(error.textContent).toContain('no permissions for [indices:data/read/search]');
    await act(async () => {
      fireEvent.click(error.querySelector('button')!);
    });
    expect(fetchAlertGroups).toHaveBeenCalledTimes(2);
    expect(rows()).toHaveLength(2);
  });

  test('a truncated list says so and can ask for the larger bound', async () => {
    const { props } = await renderList({
      apiService: { fetchAlertGroups: jest.fn(async () => response(GROUPS, { totalGroups: 240, otherCount: 5120 })) },
    });
    expect(screen.getByTestId('wamAlertGroupFooter').textContent).toContain('Showing the top 2 of 240 groups; 5,120 alerts are in other groups.');
    await act(async () => {
      fireEvent.click(screen.getByTestId('wamAlertGroupShowMore'));
    });
    expect(lastGroupsCall(props)[1]).toEqual({ groupBy: 'rule', sort: 'count', size: 200 });
    expect(screen.queryByTestId('wamAlertGroupShowMore')).toBeNull();
  });

  test('technique groups say that one record can sit in several groups', async () => {
    await renderList({
      groupBy: 'technique',
      apiService: { fetchAlertGroups: jest.fn(async () => response([group({ key: 'T1110', label: 'T1110' })], { groupBy: 'technique', multiValued: true })) },
    });
    expect(screen.getByTestId('wamAlertGroupMultiValued').textContent).toBe('Each alert with several techniques is counted in every one of its groups.');
  });

  test('the sort control reads the groups again in that order and remembers the pick', async () => {
    const { props } = await renderList();
    await act(async () => {
      fireEvent.click(screen.getByTestId('wamAlertGroupSort-severity'));
    });
    expect(lastGroupsCall(props)[1]).toEqual({ groupBy: 'rule', sort: 'severity', size: 50 });
    expect(window.localStorage.getItem('wam.alertsGrid.groupSort')).toBe('"severity"');
  });

  test('a stored group sort is used from the first read', async () => {
    window.localStorage.setItem('wam.alertsGrid.groupSort', '"latest"');
    const { props } = await renderList();
    expect(lastGroupsCall(props)[1].sort).toBe('latest');
  });

  test('expanding a group loads its first page into the queue grid; collapsing frees it', async () => {
    const { props } = await renderList();
    await toggle(0);
    expect(props.fetchGroupPage).toHaveBeenCalledTimes(1);
    expect((props.fetchGroupPage as jest.Mock).mock.calls[0]).toEqual([GROUPS[0], { from: 0, size: 20 }]);
    expect(screen.getAllByTestId('wamAlertGroupGrid')).toHaveLength(1);
    expect(document.querySelectorAll('.wamAlertRow').length).toBe(2);
    expect(document.querySelector('.wamAlertRow[data-alert-id="5710-a1"]')).not.toBeNull();
    expect(screen.getByTestId('wamAlertGroupResultSummary').textContent).toBe('Showing 1-2 of 2 alerts');
    expect(within(rows()[0], 'wamAlertGroupToggle').getAttribute('aria-expanded')).toBe('true');

    // A second group opens beside the first.
    await toggle(1);
    expect(screen.getAllByTestId('wamAlertGroupGrid')).toHaveLength(2);
    expect(document.querySelectorAll('.wamAlertRow').length).toBe(4);

    await toggle(0);
    expect(screen.getAllByTestId('wamAlertGroupGrid')).toHaveLength(1);
    expect(document.querySelector('.wamAlertRow[data-alert-id="5710-a1"]')).toBeNull();
  });

  test('a click on the row itself toggles it, a click on a control inside does not', async () => {
    const { props } = await renderList();
    await act(async () => {
      fireEvent.click(within(rows()[0], 'wamAlertGroupFilter'));
    });
    expect(screen.queryByTestId('wamAlertGroupRecords')).toBeNull();
    expect(props.onDrillDown).toHaveBeenCalledWith(GROUPS[0]);
    await act(async () => {
      fireEvent.click(within(rows()[0], 'wamAlertGroupLabel'));
    });
    expect(screen.getAllByTestId('wamAlertGroupRecords')).toHaveLength(1);
  });

  test('a cell click inside an expanded group opens the record', async () => {
    const { props } = await renderList();
    await toggle(0);
    await act(async () => {
      fireEvent.click(document.querySelector('.wamAlertRow[data-alert-id="5710-a1"] .wamQueueGridCell') as HTMLElement);
    });
    expect((props.onOpenAlert as jest.Mock).mock.calls[0][0]._id).toBe('5710-a1');
  });

  test('a row checkbox adds to the queue selection without dropping what other groups hold', async () => {
    const elsewhere = alert('other-group-1');
    const { props } = await renderList({ selected: [elsewhere] });
    await toggle(0);
    await act(async () => {
      fireEvent.click(screen.getAllByTestId('wamQueueSelectRow')[0]);
    });
    const next = (props.onSelectionChange as jest.Mock).mock.calls[0][0] as Alert[];
    expect(next.map((item) => item._id)).toEqual(['other-group-1', '5710-a1']);
  });

  test('the page checkbox of one group leaves the selection of other groups alone', async () => {
    const elsewhere = alert('other-group-1');
    const { props } = await renderList({ selected: [elsewhere] });
    await toggle(0);
    await act(async () => {
      fireEvent.click(screen.getByTestId('wamQueueSelectAll'));
    });
    const next = (props.onSelectionChange as jest.Mock).mock.calls[0][0] as Alert[];
    expect(next.map((item) => item._id)).toEqual(['other-group-1', '5710-a1', '5710-a2']);
  });

  test('an empty or failed expansion says so in place', async () => {
    const fetchGroupPage = jest
      .fn()
      .mockResolvedValueOnce({ hits: [], total: 0 })
      .mockRejectedValueOnce(new Error('search failed'));
    await renderList({ fetchGroupPage });
    await toggle(0);
    expect(screen.getByTestId('wamAlertGroupRecordsEmpty')).not.toBeNull();
    await toggle(1);
    expect(screen.getByTestId('wamAlertGroupRecordsError').textContent).toContain('search failed');
  });

  test('Select all in group takes the whole group when it fits the bulk limit', async () => {
    const small = GROUPS[1];
    const fetchGroupPage = jest.fn(async (_target: AlertGroup, page: { from: number; size: number }) => ({
      hits: Array.from({ length: page.size }, (_, index) => alert(`s-${page.from + index}`)),
      total: 3,
    }));
    const elsewhere = alert('other-group-1');
    const { props } = await renderList({ fetchGroupPage, selected: [elsewhere] });
    const button = within(rows()[1], 'wamAlertGroupSelectAll');
    expect(button.textContent).toBe('Select all');
    await act(async () => {
      fireEvent.click(button);
    });
    await waitFor(() => expect(props.onSelectionChange).toHaveBeenCalled());
    expect(fetchGroupPage.mock.calls).toEqual([[small, { from: 0, size: 3 }]]);
    const next = (props.onSelectionChange as jest.Mock).mock.calls[0][0] as Alert[];
    expect(next.map((item) => item._id)).toEqual(['other-group-1', 's-0', 's-1', 's-2']);
    expect(props.onToast).not.toHaveBeenCalled();
  });

  test('Select all in a larger group stops at the bulk limit and says so', async () => {
    const fetchGroupPage = jest.fn(async (_target: AlertGroup, page: { from: number; size: number }) => ({
      hits: Array.from({ length: page.size }, (_, index) => alert(`s-${page.from + index}`)),
      total: 1234,
    }));
    const { props } = await renderList({ fetchGroupPage });
    const button = within(rows()[0], 'wamAlertGroupSelectAll');
    expect(button.textContent).toBe('Select first 1,000');
    await act(async () => {
      fireEvent.click(button);
    });
    await waitFor(() => expect(props.onSelectionChange).toHaveBeenCalled());
    expect(fetchGroupPage.mock.calls.map((call) => call[1])).toEqual([{ from: 0, size: 500 }, { from: 500, size: 500 }]);
    const next = (props.onSelectionChange as jest.Mock).mock.calls[0][0] as Alert[];
    expect(next).toHaveLength(ALERT_BULK_UPDATE_MAX_IDS);
    expect(props.onToast).toHaveBeenCalledWith(
      'Selected 1,000 of 1,234 alerts in this group',
      'primary',
      'Bulk actions take up to 1,000 alerts at a time. Apply the action, then select the rest.'
    );
  });

  test('a refresh reads the groups and every expanded page again, and keeps the group open', async () => {
    const { props, rerender } = await renderList();
    await toggle(0);
    expect(props.apiService.fetchAlertGroups).toHaveBeenCalledTimes(1);
    expect(props.fetchGroupPage).toHaveBeenCalledTimes(1);
    await rerender({ refreshKey: '0:1' });
    expect(props.apiService.fetchAlertGroups).toHaveBeenCalledTimes(2);
    expect(props.fetchGroupPage).toHaveBeenCalledTimes(2);
    expect(screen.getAllByTestId('wamAlertGroupGrid')).toHaveLength(1);
  });

  test('a new grid sort restarts the expanded group in that order', async () => {
    const { props, rerender } = await renderList();
    await toggle(0);
    await rerender({ gridSort: { columnId: 'severity', direction: 'desc' } });
    expect(props.fetchGroupPage).toHaveBeenCalledTimes(2);
    expect((props.fetchGroupPage as jest.Mock).mock.calls[1][1]).toEqual({ from: 0, size: 20 });
  });

  test('group rows keep the row height of the grid density', async () => {
    window.localStorage.setItem(gridPrefKeys(ALERT_GRID_STORAGE_KEY).density, '"expanded"');
    await renderList();
    expect(rows()[0].style.minHeight).toBe(`${densityRowHeight('expanded')}px`);
    expect(screen.getByTestId('wamAlertGroupList').className).toContain('wamGroupList--expanded');
  });

  test('on a 5.0 build the list speaks of findings', async () => {
    await act(async () => {
      render(
        <TerminologyContext.Provider value={FINDING_TERMS}>
          <AlertGroupList {...listProps()} />
        </TerminologyContext.Provider>
      );
    });
    expect(screen.getByTestId('wamAlertGroupSummary').textContent).toBe('2 groups · 1,237 findings');
    expect(screen.getByTestId('wamAlertGroupList').textContent).toContain('Findings');
  });

  test('the stylesheet keeps the group row inside a 1280px viewport and right-aligns its numbers', () => {
    const scss = readFileSync(join(__dirname, '..', 'index.scss'), 'utf8');
    const row = /\.wamGroupRow \{([^}]*)\}/.exec(scss);
    expect(row).not.toBeNull();
    const tracks = /grid-template-columns:\s*([^;]+);/.exec(row![1])![1];
    const fixed = tracks.replace(/minmax\((\d+)px,\s*1fr\)/, '$1px').split(/\s+/).map((track) => parseInt(track, 10));
    expect(fixed).toHaveLength(11);
    const gaps = (fixed.length - 1) * 8;
    const minWidth = fixed.reduce((sum, width) => sum + width, 0) + gaps;
    expect(row![1]).toContain(`min-width: ${minWidth}px`);
    // 1280px viewport: 16px page + 24px panel padding a side, a scrollbar, the row's own padding and border.
    expect(minWidth + 2 * 8 + 3).toBeLessThanOrEqual(1280 - 2 * 16 - 2 * 24 - 15);
    expect(/\.wamGroupRow__num \{([^}]*)\}/.exec(scss)![1]).toMatch(/text-align:\s*right/);
  });
});
