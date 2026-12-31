import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiButtonEmpty,
  EuiButtonGroup,
  EuiButtonIcon,
  EuiCallOut,
  EuiFlexGroup,
  EuiFlexItem,
  EuiLoadingContent,
  EuiProgress,
  EuiSelect,
  EuiSpacer,
  EuiTablePagination,
  EuiText,
  EuiToolTip,
  htmlIdGenerator,
} from '@elastic/eui';
import {
  ALERT_BULK_UPDATE_MAX_IDS,
  ALERT_GROUP_BYS,
  ALERT_GROUP_BY_LABELS,
  ALERT_GROUP_SORTS,
  ALERT_GROUPS_DEFAULT_SIZE,
  ALERT_GROUPS_MAX_SIZE,
  Alert,
} from '../../common';
import type { AlertGroup, AlertGroupBy, AlertGroupSort, AlertGroupsResponse } from '../../common';
import { SEVERITY_BANDS, SeverityBand, bandFromLevel, bandLevelRange, labelsOfBand } from '../../common/severity';
import { SEVERITY_LABEL, shortRuleId } from '../design';
import { useTerminology } from '../terminology';
import type { AlertFilterParams } from '../services/api';
import type { AlertFilterState } from './filter_bar';
import { QueueGrid, QueueGridColumn, QueueGridSort, densityRowHeight, isInteractiveCellTarget, useGridDensity } from './queue_grid';
import { QueueEmptyPrompt, QueueResultSummary, QueueTimestamp } from './queue_chrome';
import { SeverityBadge } from './status_badge';

/**
 * Group-by mode of the alert queue. The flat grid is replaced by one row per
 * group (rule, agent, source IP, severity band, assignee or technique) from
 * `GET /alerts/groups`, under the same filters and time range as the flat
 * list. Expanding a group loads its records from the normal list route into
 * the same `QueueGrid` and columns the flat queue uses, paged inside the
 * group, so the column layout, the flyout, row selection and the bulk-actions
 * bar behave as they do without grouping.
 */

export type AlertQueueGroupBy = AlertGroupBy | 'none';

/** Largest page the alert list route serves; "Select all in group" reads in pages of this size. */
const ALERT_LIST_MAX_PAGE_SIZE = 500;

const GROUP_SORT_LABELS: Record<AlertGroupSort, string> = { count: 'Count', latest: 'Latest', severity: 'Severity' };

/** Second line of the "(none)" group, per dimension. */
const NONE_GROUP_HINT: Record<AlertGroupBy, string> = {
  rule: 'No rule ID',
  agent: 'No agent name',
  srcip: 'No source IP',
  severity: 'No severity',
  assignee: 'Unassigned',
  technique: 'No technique',
};

/** Field a dimension drills down on when the filter bar has no control for it. */
const DRILL_DOWN_FIELD: Record<Exclude<AlertGroupBy, 'severity'>, string> = {
  rule: 'rule.id',
  agent: 'agent.name',
  srcip: 'data.srcip',
  assignee: 'assigned_to',
  technique: 'rule.mitre.id',
};

const formatCount = (value: number): string => value.toLocaleString('en-US');

/** The localStorage keys of the grouping choice; they sit beside the grid's own (`gridPrefKeys`). */
export function alertGroupPrefKeys(storageKey: string) {
  return { groupBy: `${storageKey}.groupBy`, groupSort: `${storageKey}.groupSort` };
}

function readStoredValue(key: string): unknown {
  try {
    const raw = window.localStorage.getItem(key);
    return raw == null ? null : JSON.parse(raw);
  } catch (e) {
    // No usable storage: the queue starts ungrouped.
    return null;
  }
}

function writeStoredValue(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch (e) {
    /* preference just isn't remembered */
  }
}

const isGroupBy = (value: unknown): value is AlertGroupBy => (ALERT_GROUP_BYS as readonly unknown[]).includes(value);
const isGroupSort = (value: unknown): value is AlertGroupSort => (ALERT_GROUP_SORTS as readonly unknown[]).includes(value);

/** The remembered grouping of a queue; anything this build does not know reads as ungrouped. */
export function readAlertGroupBy(storageKey: string): AlertQueueGroupBy {
  const stored = readStoredValue(alertGroupPrefKeys(storageKey).groupBy);
  return isGroupBy(stored) ? stored : 'none';
}

export function writeAlertGroupBy(storageKey: string, groupBy: AlertQueueGroupBy): void {
  writeStoredValue(alertGroupPrefKeys(storageKey).groupBy, groupBy);
}

export function readAlertGroupSort(storageKey: string): AlertGroupSort {
  const stored = readStoredValue(alertGroupPrefKeys(storageKey).groupSort);
  return isGroupSort(stored) ? stored : 'count';
}

/** Stable id of a group inside one response; the "(none)" group cannot collide with a real key. */
export function alertGroupId(group: Pick<AlertGroup, 'key' | 'missing'>): string {
  return group.missing ? 'none' : `key:${group.key}`;
}

const luceneQuoted = (value: string): string => `"${value.replace(/([\\"])/g, '\\$1')}"`;

const withQueryClause = (filters: AlertFilterState, clause: string): AlertFilterState => ({
  ...filters,
  q: filters.q ? `(${filters.q}) AND ${clause}` : clause,
});

/** Lucene clause for the records of a band that exists only as a 5.0 label. */
const labelBandQuery = (band: SeverityBand): string =>
  `(severity_label:(${labelsOfBand(band).join(' OR ')}) AND NOT _exists_:rule.level)`;

/**
 * The queue filters that show one group in the flat list (the drill-down).
 * Where the filter bar has a control for the dimension the group lands in it:
 * rule, agent, assignee, and severity as the band filter on Wazuh 5.0
 * (`labelSeverity`) or the level range on 4.x. Everything else becomes a
 * query clause. Negative clauses are anchored on `*:*` so they stay valid
 * once another clause is wrapped around them.
 */
export function alertGroupDrillDown(
  groupBy: AlertGroupBy,
  group: Pick<AlertGroup, 'key' | 'missing'>,
  filters: AlertFilterState,
  labelSeverity = false
): AlertFilterState {
  if (groupBy === 'severity') {
    if (group.missing) {
      const labels = SEVERITY_BANDS.reduce<string[]>((all, band) => all.concat(labelsOfBand(band)), []);
      return withQueryClause(filters, `(*:* AND NOT _exists_:rule.level AND NOT severity_label:(${labels.join(' OR ')}))`);
    }
    if (!(SEVERITY_BANDS as readonly string[]).includes(group.key)) return filters;
    const band = group.key as SeverityBand;
    if (labelSeverity) return { ...filters, severities: [band] };
    const range = bandLevelRange(band);
    // Informational has no level to bound; it only exists as a label.
    if (!range) return withQueryClause(filters, labelBandQuery(band));
    return {
      ...filters,
      levelMin: Math.max(filters.levelMin ?? range.min, range.min),
      levelMax: range.max == null ? filters.levelMax : Math.min(filters.levelMax ?? range.max, range.max),
    };
  }
  const field = DRILL_DOWN_FIELD[groupBy];
  if (group.missing) return withQueryClause(filters, `(*:* AND NOT _exists_:${field})`);
  if (groupBy === 'rule') return { ...filters, ruleIds: [group.key] };
  if (groupBy === 'agent') return { ...filters, agentNames: [group.key] };
  if (groupBy === 'assignee') return { ...filters, assignedTo: [group.key] };
  return withQueryClause(filters, `${field}:${luceneQuoted(group.key)}`);
}

/** The two lines of a group's label cell. */
export function alertGroupTitle(groupBy: AlertGroupBy, group: Pick<AlertGroup, 'key' | 'missing' | 'label'>): { primary: string; secondary: string | null } {
  if (group.missing) return { primary: '(none)', secondary: NONE_GROUP_HINT[groupBy] };
  if (groupBy === 'severity') {
    const band = (SEVERITY_BANDS as readonly string[]).includes(group.key) ? (group.key as SeverityBand) : null;
    return { primary: band ? SEVERITY_LABEL[band] : group.label || group.key, secondary: null };
  }
  if (groupBy === 'rule') return { primary: group.label || group.key, secondary: `Rule ${shortRuleId(group.key)}` };
  const primary = group.label || group.key;
  return { primary, secondary: primary === group.key ? null : group.key };
}

/**
 * The honest footer of a truncated group list, or null when every group is
 * shown. "(none)" is not one of the counted groups.
 */
export function alertGroupFooter(
  data: Pick<AlertGroupsResponse, 'groups' | 'totalGroups' | 'totalGroupsApproximate' | 'otherCount'>,
  terms: { unit: string; units: string }
): string | null {
  const shown = data.groups.filter((group) => !group.missing).length;
  if (data.totalGroups <= shown && data.otherCount <= 0) return null;
  const total = `${data.totalGroupsApproximate ? '~' : ''}${formatCount(Math.max(data.totalGroups, shown))}`;
  const others = data.otherCount === 1 ? `1 ${terms.unit} is` : `${formatCount(data.otherCount)} ${terms.units} are`;
  return `Showing the top ${formatCount(shown)} of ${total} groups; ${others} in other groups.`;
}

interface AlertGroupByControlProps {
  value: AlertQueueGroupBy;
  onChange: (groupBy: AlertQueueGroupBy) => void;
}

/** The "Group by" control of the queue header. */
export const AlertGroupByControl: React.FC<AlertGroupByControlProps> = ({ value, onChange }) => (
  <div className="wamGroupByControl">
    <EuiSelect
      compressed
      prepend="Group by"
      aria-label="Group the queue by"
      data-test-subj="wamAlertGroupBy"
      options={[
        { value: 'none', text: 'None' },
        ...ALERT_GROUP_BYS.map((groupBy) => ({ value: groupBy as string, text: ALERT_GROUP_BY_LABELS[groupBy] })),
      ]}
      value={value}
      onChange={(event) => {
        const picked = event.target.value;
        onChange(isGroupBy(picked) ? picked : 'none');
      }}
    />
  </div>
);

/** One page of a group's records, as the view reads it from the list route. */
export interface AlertGroupPage {
  hits: Alert[];
  total: number;
}

export type FetchAlertGroupPage = (group: AlertGroup, page: { from: number; size: number }) => Promise<AlertGroupPage>;

interface AlertGroupRecordsProps {
  group: AlertGroup;
  title: string;
  fetchPage: FetchAlertGroupPage;
  /** Changes whenever the records may have changed (filters applied, bulk update, auto-refresh). */
  refreshKey: string | number;
  storageKey: string;
  columns: Array<QueueGridColumn<Alert>>;
  sort: QueueGridSort;
  onSort: (sort: QueueGridSort | null) => void;
  onGridReset?: () => void;
  selected: Alert[];
  onSelectionChange: (rows: Alert[]) => void;
  onOpenAlert: (alert: Alert) => void;
  rowClassName?: (alert: Alert) => string | undefined;
  rowLabel?: (alert: Alert) => string;
}

const alertIdOf = (alert: Alert) => alert._id;

/**
 * The records of one expanded group: the flat queue's grid, paged within the
 * group. Mounted on expand and unmounted on collapse, so a collapsed group
 * holds no rows.
 */
const AlertGroupRecords: React.FC<AlertGroupRecordsProps> = ({
  group,
  title,
  fetchPage,
  refreshKey,
  storageKey,
  columns,
  sort,
  onSort,
  onGridReset,
  selected,
  onSelectionChange,
  onOpenAlert,
  rowClassName,
  rowLabel,
}) => {
  const terms = useTerminology();
  const [rows, setRows] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pageIndex, setPageIndex] = useState(0);
  const [pageSize, setPageSize] = useState(20);
  const [retry, setRetry] = useState(0);
  const generation = useRef(0);
  // The view hands a new `fetchPage` on every render that changes its sort;
  // the effect keys on the sort itself, so only the latest one is called.
  const fetchPageRef = useRef(fetchPage);
  fetchPageRef.current = fetchPage;
  const sortKey = `${sort.columnId}:${sort.direction}`;
  const lastSortKey = useRef(sortKey);

  useEffect(() => {
    // A new sort starts the group again from its first page, like the flat queue.
    if (lastSortKey.current !== sortKey) {
      lastSortKey.current = sortKey;
      if (pageIndex !== 0) {
        setPageIndex(0);
        return;
      }
    }
    const current = ++generation.current;
    setLoading(true);
    fetchPageRef.current(group, { from: pageIndex * pageSize, size: pageSize })
      .then((page) => {
        if (current !== generation.current) return;
        setRows(page.hits);
        setTotal(page.total);
        setError(null);
        setLoading(false);
      })
      .catch((e: any) => {
        if (current !== generation.current) return;
        setError(e?.body?.message || e?.message || 'The records could not be loaded.');
        setLoading(false);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [group.key, group.missing, pageIndex, pageSize, sortKey, refreshKey, retry]);

  useEffect(
    () => () => {
      generation.current += 1;
    },
    []
  );

  // The grid selects within its own page; the queue's selection spans every
  // expanded group, so this page's part is cut out of it and merged back.
  const pageIds = useMemo(() => new Set(rows.map(alertIdOf)), [rows]);
  const gridSelection = useMemo(
    () => ({
      selected: selected.filter((alert) => pageIds.has(alert._id)),
      onChange: (next: Alert[]) => onSelectionChange([...selected.filter((alert) => !pageIds.has(alert._id)), ...next]),
      rowLabel,
    }),
    [selected, pageIds, onSelectionChange, rowLabel]
  );

  if (error && rows.length === 0) {
    return (
      <EuiCallOut size="s" color="danger" iconType="alert" title={`The ${terms.units} of this group could not be loaded`} data-test-subj="wamAlertGroupRecordsError">
        <p>{error}</p>
        <EuiButtonEmpty size="xs" iconType="refresh" onClick={() => setRetry((value) => value + 1)}>
          Retry
        </EuiButtonEmpty>
      </EuiCallOut>
    );
  }
  if (rows.length === 0) {
    return loading ? (
      <EuiLoadingContent lines={3} data-test-subj="wamAlertGroupRecordsLoading" />
    ) : (
      <EuiText size="s" color="subdued" className="wamGroupRecords__empty" data-test-subj="wamAlertGroupRecordsEmpty">
        No {terms.units} in this group match the current filters any more.
      </EuiText>
    );
  }
  return (
    <>
      {error ? (
        <>
          <EuiCallOut size="s" color="warning" iconType="alert" title={`Refresh failed: ${error}`} data-test-subj="wamAlertGroupRecordsStale" />
          <EuiSpacer size="s" />
        </>
      ) : null}
      <QueueGrid<Alert>
        className="wamQueueTable wamAlertTable"
        data-test-subj="wamAlertGroupGrid"
        ariaLabel={`${terms.Units} in ${title}`}
        storageKey={storageKey}
        columns={columns}
        rows={rows}
        getRowId={alertIdOf}
        sort={sort}
        onSort={onSort}
        loading={loading}
        onReset={onGridReset}
        onRowClick={onOpenAlert}
        cellClassName="wamAlertCell wamClickableRow"
        rowAnchorClassName="wamAlertRow"
        rowIdAttribute="data-alert-id"
        rowClassName={rowClassName}
        selection={gridSelection}
        toolbar={<QueueResultSummary pageIndex={pageIndex} pageSize={pageSize} total={total} noun={terms.units} testSubj="wamAlertGroupResultSummary" />}
      />
      {total > 10 ? (
        <>
          <EuiSpacer size="s" />
          <EuiTablePagination
            activePage={pageIndex}
            pageCount={Math.max(1, Math.ceil(total / pageSize))}
            itemsPerPage={pageSize}
            itemsPerPageOptions={[10, 20, 50, 100]}
            onChangePage={setPageIndex}
            onChangeItemsPerPage={(next: number) => {
              setPageSize(next);
              setPageIndex(0);
            }}
          />
        </>
      ) : null}
    </>
  );
};

export interface AlertGroupListProps {
  apiService: {
    fetchAlertGroups: (
      filters: AlertFilterParams,
      opts: { groupBy: AlertGroupBy; sort?: AlertGroupSort; size?: number }
    ) => Promise<AlertGroupsResponse>;
  };
  groupBy: AlertGroupBy;
  /** localStorage prefix shared with the flat grid (`wam.alertsGrid`). */
  storageKey: string;
  /** The applied filters and time range, exactly as the flat list sends them. */
  getFilterParams: () => AlertFilterParams;
  /** Changes whenever the queue must be read again (filters applied, bulk update, auto-refresh). */
  refreshKey: string | number;
  /** One page of a group's records from the list route, in the queue's current sort. */
  fetchGroupPage: FetchAlertGroupPage;
  columns: Array<QueueGridColumn<Alert>>;
  gridSort: QueueGridSort;
  onGridSort: (sort: QueueGridSort | null) => void;
  onGridReset?: () => void;
  selected: Alert[];
  onSelectionChange: (rows: Alert[]) => void;
  onOpenAlert: (alert: Alert) => void;
  rowClassName?: (alert: Alert) => string | undefined;
  rowLabel?: (alert: Alert) => string;
  /** Apply the group as a normal filter and return to the flat list. */
  onDrillDown: (group: AlertGroup) => void;
  onToast: (title: string, color: 'success' | 'danger' | 'primary', text?: string) => void;
  /** Lets the view show the same busy state it shows for the flat fetch. */
  onLoadingChange?: (loading: boolean) => void;
}

/**
 * The grouped queue. The view mounts it with `key={groupBy}`, so the groups,
 * the expanded set and the loading state always belong to one dimension.
 */
export const AlertGroupList: React.FC<AlertGroupListProps> = ({
  apiService,
  groupBy,
  storageKey,
  getFilterParams,
  refreshKey,
  fetchGroupPage,
  columns,
  gridSort,
  onGridSort,
  onGridReset,
  selected,
  onSelectionChange,
  onOpenAlert,
  rowClassName,
  rowLabel,
  onDrillDown,
  onToast,
  onLoadingChange,
}) => {
  const terms = useTerminology();
  const density = useGridDensity(storageKey);
  const idPrefix = useMemo(() => htmlIdGenerator('wamAlertGroups')(), []);
  const [data, setData] = useState<AlertGroupsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [groupSort, setGroupSort] = useState<AlertGroupSort>(() => readAlertGroupSort(storageKey));
  const [size, setSize] = useState(ALERT_GROUPS_DEFAULT_SIZE);
  const [expanded, setExpanded] = useState<string[]>([]);
  const [selectingGroup, setSelectingGroup] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const generation = useRef(0);
  const onLoadingChangeRef = useRef(onLoadingChange);
  onLoadingChangeRef.current = onLoadingChange;

  useEffect(() => {
    const current = ++generation.current;
    setLoading(true);
    onLoadingChangeRef.current?.(true);
    apiService
      .fetchAlertGroups(getFilterParams(), { groupBy, sort: groupSort, size })
      .then((result) => {
        if (current !== generation.current) return;
        setData(result);
        setError(null);
        setLoading(false);
        onLoadingChangeRef.current?.(false);
      })
      .catch((e: any) => {
        if (current !== generation.current) return;
        setError(e?.body?.message || e?.message || 'The groups could not be loaded.');
        setLoading(false);
        onLoadingChangeRef.current?.(false);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groupBy, groupSort, size, refreshKey, retry]);

  useEffect(
    () => () => {
      generation.current += 1;
      onLoadingChangeRef.current?.(false);
    },
    []
  );

  const changeGroupSort = (next: AlertGroupSort) => {
    if (next === groupSort) return;
    setGroupSort(next);
    writeStoredValue(alertGroupPrefKeys(storageKey).groupSort, next);
  };

  const toggleGroup = (id: string) => {
    setExpanded((open) => (open.includes(id) ? open.filter((candidate) => candidate !== id) : [...open, id]));
  };

  // The bulk route takes ALERT_BULK_UPDATE_MAX_IDS ids, so the selection the
  // bulk-actions bar reads never grows past it.
  const changeSelection = useCallback(
    (next: Alert[]) => {
      if (next.length > ALERT_BULK_UPDATE_MAX_IDS) {
        onToast('Selection limit reached', 'primary', `Bulk actions take up to ${formatCount(ALERT_BULK_UPDATE_MAX_IDS)} ${terms.units} at a time.`);
        onSelectionChange(next.slice(0, ALERT_BULK_UPDATE_MAX_IDS));
        return;
      }
      onSelectionChange(next);
    },
    [onSelectionChange, onToast, terms.units]
  );

  const selectAllInGroup = async (group: AlertGroup) => {
    const id = alertGroupId(group);
    if (selectingGroup) return;
    setSelectingGroup(id);
    try {
      const wanted = Math.min(group.count, ALERT_BULK_UPDATE_MAX_IDS);
      const picked: Alert[] = [];
      for (let from = 0; from < wanted; from += ALERT_LIST_MAX_PAGE_SIZE) {
        const pageSize = Math.min(ALERT_LIST_MAX_PAGE_SIZE, wanted - from);
        const page = await fetchGroupPage(group, { from, size: pageSize });
        picked.push(...page.hits);
        if (page.hits.length < pageSize) break;
      }
      const pickedIds = new Set(picked.map(alertIdOf));
      const kept = selected.filter((alert) => !pickedIds.has(alert._id));
      const next = [...kept, ...picked].slice(0, ALERT_BULK_UPDATE_MAX_IDS);
      const added = next.length - kept.length;
      onSelectionChange(next);
      if (added < group.count) {
        onToast(
          `Selected ${formatCount(added)} of ${formatCount(group.count)} ${terms.units} in this group`,
          'primary',
          `Bulk actions take up to ${formatCount(ALERT_BULK_UPDATE_MAX_IDS)} ${terms.units} at a time. Apply the action, then select the rest.`
        );
      }
    } catch (e: any) {
      onToast('Could not select the group', 'danger', e?.body?.message || e?.message);
    } finally {
      setSelectingGroup(null);
    }
  };

  const groups = data && data.groupBy === groupBy && Array.isArray(data.groups) ? data.groups : [];
  const footer = data && groups.length > 0 ? alertGroupFooter(data, terms) : null;
  const rowHeight = densityRowHeight(density);

  const sortControl = (
    <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
      <EuiFlexItem grow={false}>
        <EuiText size="xs" color="subdued">
          Sort groups by
        </EuiText>
      </EuiFlexItem>
      <EuiFlexItem grow={false}>
        <EuiButtonGroup
          legend="Sort groups by"
          buttonSize="compressed"
          data-test-subj="wamAlertGroupSort"
          options={ALERT_GROUP_SORTS.map((value) => ({
            id: `${idPrefix}-${value}`,
            label: GROUP_SORT_LABELS[value],
            'data-test-subj': `wamAlertGroupSort-${value}`,
          }))}
          idSelected={`${idPrefix}-${groupSort}`}
          onChange={(id: string) => {
            const picked = ALERT_GROUP_SORTS.find((value) => id === `${idPrefix}-${value}`);
            if (picked) changeGroupSort(picked);
          }}
        />
      </EuiFlexItem>
    </EuiFlexGroup>
  );

  let body: React.ReactNode;
  if (error && groups.length === 0) {
    body = (
      <EuiCallOut size="s" color="danger" iconType="alert" title="The groups could not be loaded" data-test-subj="wamAlertGroupsError">
        <p>{error}</p>
        <EuiButtonEmpty size="xs" iconType="refresh" onClick={() => setRetry((value) => value + 1)}>
          Retry
        </EuiButtonEmpty>
      </EuiCallOut>
    );
  } else if (groups.length === 0) {
    // An in-flight first fetch must read as loading, not as an empty queue.
    body = loading ? (
      <EuiLoadingContent lines={5} data-test-subj="wamAlertGroupsLoading" />
    ) : (
      <QueueEmptyPrompt title={`No ${terms.units} found`} body={`No ${terms.units} matched your search criteria.`} testSubj="wamAlertGroupsEmpty" />
    );
  } else {
    body = (
      <div className={`wamGroupList wamGroupList--${density}`} data-test-subj="wamAlertGroupList">
        <div className="wamGroupList__progress">{loading ? <EuiProgress size="xs" color="accent" data-test-subj="wamAlertGroupsRefreshing" /> : null}</div>
        <div className="wamGroupRow wamGroupRow--header">
          <span />
          <span>{ALERT_GROUP_BY_LABELS[groupBy]}</span>
          <span className="wamGroupRow__num">{terms.Units}</span>
          <span className="wamGroupRow__num">Open</span>
          <span className="wamGroupRow__num">In progress</span>
          <span className="wamGroupRow__num">Closed</span>
          <span>Highest severity</span>
          <span>Latest</span>
          <span className="wamGroupRow__num">Agents</span>
          <span className="wamGroupRow__num">Unassigned</span>
          <span />
        </div>
        {groups.map((group) => {
          const id = alertGroupId(group);
          const isOpen = expanded.includes(id);
          const { primary, secondary } = alertGroupTitle(groupBy, group);
          // A numeric level is shown only when it belongs to the group's
          // highest band (a mixed 4.x / 5.0 group can top out on a label).
          const level = group.maxLevel != null && bandFromLevel(group.maxLevel) === group.maxSeverityBand ? group.maxLevel : null;
          const overLimit = group.count > ALERT_BULK_UPDATE_MAX_IDS;
          const statusCells: Array<{ id: 'open' | 'in_progress' | 'closed'; text: string }> = [
            { id: 'open', text: 'open' },
            { id: 'in_progress', text: 'in progress' },
            { id: 'closed', text: 'closed' },
          ];
          return (
            <React.Fragment key={id}>
              <div
                className={`wamGroupRow wamGroupRow--${group.maxSeverityBand || 'none'}${isOpen ? ' wamGroupRow--expanded' : ''}`}
                data-test-subj="wamAlertGroupRow"
                data-group-id={id}
                style={{ minHeight: rowHeight }}
                onClick={(event: React.MouseEvent) => {
                  if (!isInteractiveCellTarget(event.target, event.currentTarget)) toggleGroup(id);
                }}
              >
                <span className="wamGroupRow__toggle">
                  <EuiButtonIcon
                    iconType={isOpen ? 'arrowDown' : 'arrowRight'}
                    color="text"
                    aria-expanded={isOpen}
                    aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${primary}`}
                    data-test-subj="wamAlertGroupToggle"
                    onClick={() => toggleGroup(id)}
                  />
                </span>
                <span className="wamGroupRow__label">
                  <span className="wamTablePrimary">
                    <strong title={primary} data-test-subj="wamAlertGroupLabel">
                      {primary}
                    </strong>
                    {secondary ? <span className="wamTableSecondary" title={groupBy === 'rule' ? `Rule ${group.key}` : undefined}>{secondary}</span> : null}
                  </span>
                  <EuiToolTip content="Show only this group in the flat list">
                    <EuiButtonIcon
                      iconType="filter"
                      color="text"
                      aria-label={`Filter the queue to ${primary}`}
                      data-test-subj="wamAlertGroupFilter"
                      onClick={() => onDrillDown(group)}
                    />
                  </EuiToolTip>
                </span>
                <span className="wamGroupRow__num">
                  <EuiBadge color="hollow" data-test-subj="wamAlertGroupCount">
                    {formatCount(group.count)}
                  </EuiBadge>
                </span>
                {statusCells.map((status) => (
                  <span
                    key={status.id}
                    className={`wamGroupRow__num wamGroupRow__status wamGroupRow__status--${status.id}${group.statusCounts[status.id] ? '' : ' wamGroupRow__num--zero'}`}
                    title={`${formatCount(group.statusCounts[status.id])} ${status.text}`}
                    data-test-subj={`wamAlertGroupStatus-${status.id}`}
                  >
                    {formatCount(group.statusCounts[status.id])}
                  </span>
                ))}
                <span className="wamGroupRow__severity" data-test-subj="wamAlertGroupSeverity">
                  {group.maxSeverityBand ? (
                    <SeverityBadge level={level} label={group.maxSeverityBand} />
                  ) : (
                    <EuiText size="s" color="subdued">
                      —
                    </EuiText>
                  )}
                </span>
                <span className="wamGroupRow__latest">
                  <QueueTimestamp value={group.latest} testSubj="wamAlertGroupLatest" />
                </span>
                <span className="wamGroupRow__num" title={`${formatCount(group.agents)} distinct agents`} data-test-subj="wamAlertGroupAgents">
                  {formatCount(group.agents)}
                </span>
                <span
                  className={`wamGroupRow__num${group.unassigned ? '' : ' wamGroupRow__num--zero'}`}
                  title={`${formatCount(group.unassigned)} unassigned`}
                  data-test-subj="wamAlertGroupUnassigned"
                >
                  {formatCount(group.unassigned)}
                </span>
                <span className="wamGroupRow__actions">
                  <EuiToolTip
                    content={
                      overLimit
                        ? `Selects the first ${formatCount(ALERT_BULK_UPDATE_MAX_IDS)} of ${formatCount(group.count)} ${terms.units}: bulk actions take up to ${formatCount(ALERT_BULK_UPDATE_MAX_IDS)} at a time`
                        : `Select all ${formatCount(group.count)} ${group.count === 1 ? terms.unit : terms.units} in this group`
                    }
                  >
                    <EuiButtonEmpty
                      size="xs"
                      className="wamGroupRow__select"
                      data-test-subj="wamAlertGroupSelectAll"
                      isLoading={selectingGroup === id}
                      isDisabled={selectingGroup != null && selectingGroup !== id}
                      onClick={() => selectAllInGroup(group)}
                    >
                      {overLimit ? `Select first ${formatCount(ALERT_BULK_UPDATE_MAX_IDS)}` : 'Select all'}
                    </EuiButtonEmpty>
                  </EuiToolTip>
                </span>
              </div>
              {isOpen ? (
                <div className="wamGroupRecords" data-test-subj="wamAlertGroupRecords" data-group-id={id}>
                  <AlertGroupRecords
                    group={group}
                    title={primary}
                    fetchPage={fetchGroupPage}
                    refreshKey={refreshKey}
                    storageKey={storageKey}
                    columns={columns}
                    sort={gridSort}
                    onSort={onGridSort}
                    onGridReset={onGridReset}
                    selected={selected}
                    onSelectionChange={changeSelection}
                    onOpenAlert={onOpenAlert}
                    rowClassName={rowClassName}
                    rowLabel={rowLabel}
                  />
                </div>
              ) : null}
            </React.Fragment>
          );
        })}
      </div>
    );
  }

  const summary = data && groups.length > 0
    ? `${data.totalGroupsApproximate ? '~' : ''}${formatCount(Math.max(data.totalGroups, groups.filter((group) => !group.missing).length))} ${
        data.totalGroups === 1 ? 'group' : 'groups'
      } · ${formatCount(data.total)} ${data.total === 1 ? terms.unit : terms.units}`
    : '';

  return (
    <div className="wamGroupView" data-test-subj="wamAlertGroupView">
      <EuiFlexGroup className="wamGroupView__toolbar" alignItems="center" justifyContent="spaceBetween" gutterSize="s" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <EuiText size="s" color="subdued" className="wamQueueResults" data-test-subj="wamAlertGroupSummary">
            {summary}
          </EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>{sortControl}</EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      {error && groups.length > 0 ? (
        <>
          <EuiCallOut size="s" color="warning" iconType="alert" title={`Refresh failed: ${error}`} data-test-subj="wamAlertGroupsStale" />
          <EuiSpacer size="s" />
        </>
      ) : null}
      {body}
      {groups.length > 0 && data ? (
        <div className="wamGroupView__footer">
          {footer ? (
            <EuiText size="s" color="subdued" data-test-subj="wamAlertGroupFooter">
              {footer}
              {size < ALERT_GROUPS_MAX_SIZE ? (
                <EuiButtonEmpty size="xs" className="wamGroupView__more" data-test-subj="wamAlertGroupShowMore" onClick={() => setSize(ALERT_GROUPS_MAX_SIZE)}>
                  Show the top {ALERT_GROUPS_MAX_SIZE}
                </EuiButtonEmpty>
              ) : null}
            </EuiText>
          ) : null}
          {data.multiValued ? (
            <EuiText size="xs" color="subdued" data-test-subj="wamAlertGroupMultiValued">
              Each {terms.unit} with several techniques is counted in every one of its groups.
            </EuiText>
          ) : null}
        </div>
      ) : null}
    </div>
  );
};
