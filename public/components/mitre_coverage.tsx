import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  EuiBasicTable,
  EuiButton,
  EuiCallOut,
  EuiEmptyPrompt,
  EuiFlexGroup,
  EuiFlexItem,
  EuiIconTip,
  EuiPanel,
  EuiPopover,
  EuiSpacer,
  EuiStat,
  EuiText,
  EuiTitle,
} from '@elastic/eui';
import { ATTACK_TACTICS } from '../../common';
import type { MitreCoverageResponse, MitreCoverageTechnique } from '../../common';
import { AlertsApiService } from '../services/api';
import { formatAbsolute, formatRelative } from '../design';
import { queueLinkPath, techniqueQuery } from '../queue_link';
import { useTerminology } from '../terminology';

/**
 * ATT&CK coverage tab of Reporting: which techniques the cohort's records
 * were mapped to, laid out as the enterprise matrix (one column per tactic in
 * kill-chain order, all 14 always shown so gaps are visible). It is mounted
 * only when its tab is selected and fetches on its own, so the rest of the
 * page never waits for it.
 *
 * Cell shade is a single-hue sequential scale (index.scss `.wamMitreCell--sN`,
 * built from the theme's primary colour so light and dark each get their own
 * ramp); the count is always printed in the cell, so colour is never the only
 * carrier.
 */

interface Props {
  apiService: Pick<AlertsApiService, 'fetchMitreCoverage' | 'appUrl'>;
  /** Picker window as the page sends it to the metrics route (date math or ISO). */
  from: string;
  to: string;
}

export const COVERAGE_SHADE_STEPS = 5;

/**
 * Shade step (1..5) of a count on a log scale up to the busiest technique:
 * technique volumes are long-tailed, a linear scale would leave everything
 * but the top cell in the lightest step. 0 = no records.
 */
export function coverageShade(count: number, max: number): number {
  if (!(count > 0) || !(max > 0)) return 0;
  const step = Math.ceil((Math.log(count + 1) / Math.log(max + 1)) * COVERAGE_SHADE_STEPS);
  return Math.min(COVERAGE_SHADE_STEPS, Math.max(1, step));
}

/** Techniques per tactic, in the server's order (busiest first); a technique appears under each of its tactics. */
export function techniquesByTactic(techniques: MitreCoverageTechnique[]): Record<string, MitreCoverageTechnique[]> {
  const columns: Record<string, MitreCoverageTechnique[]> = {};
  for (const tactic of ATTACK_TACTICS) columns[tactic] = [];
  for (const technique of techniques) {
    for (const tactic of technique.tactics) {
      if (Object.prototype.hasOwnProperty.call(columns, tactic)) columns[tactic].push(technique);
    }
  }
  return columns;
}

/** Share of the technique's closed records that were closed as false positive; null with nothing closed. */
export function falsePositiveRate(technique: Pick<MitreCoverageTechnique, 'closed' | 'falsePositive'>): number | null {
  return technique.closed > 0 ? technique.falsePositive / technique.closed : null;
}

const pct = (rate: number | null): string => (rate == null ? '-' : `${Math.round(rate * 100)}%`);

interface DetailProps {
  technique: MitreCoverageTechnique;
  units: string;
  queueHref: string;
}

const TechniqueDetail: React.FC<DetailProps> = ({ technique, units, queueHref }) => (
  <div className="wamMitreDetail" data-test-subj="wamMitreDetail">
    <EuiTitle size="xxs">
      <h4>
        {technique.id}
        {technique.name !== technique.id ? ` ${technique.name}` : ''}
      </h4>
    </EuiTitle>
    <EuiText size="xs" color="subdued">
      {technique.tactics.length ? technique.tactics.join(', ') : 'No enterprise tactic'}
      {technique.tacticsInferred ? ' (taken from records that also carry other techniques)' : ''}
    </EuiText>
    <EuiSpacer size="s" />
    <dl className="wamMitreDetail__list">
      <dt>Total</dt>
      <dd>{technique.total.toLocaleString()} {units}</dd>
      <dt>Open</dt>
      <dd>{technique.open.toLocaleString()}</dd>
      <dt>In progress</dt>
      <dd>{technique.in_progress.toLocaleString()}</dd>
      <dt>Closed</dt>
      <dd>{technique.closed.toLocaleString()}</dd>
      <dt>True positive</dt>
      <dd>{technique.truePositive.toLocaleString()}</dd>
      <dt>False positive</dt>
      <dd>
        {technique.falsePositive.toLocaleString()}
        {technique.closed > 0 ? ` (${pct(falsePositiveRate(technique))} of closed)` : ''}
      </dd>
      <dt>Last seen</dt>
      <dd title={formatAbsolute(technique.lastSeen)}>{formatRelative(technique.lastSeen)}</dd>
    </dl>
    {technique.topRules.length > 0 ? (
      <>
        <EuiSpacer size="s" />
        <EuiText size="xs"><strong>Top rules</strong></EuiText>
        <ul className="wamMitreDetail__rules">
          {technique.topRules.map((rule) => (
            <li key={rule.id} title={rule.description || rule.id}>
              <span className="wamMitreDetail__ruleCount">{rule.count.toLocaleString()}</span>
              <span className="wamMitreDetail__ruleText">{rule.id}{rule.description ? ` ${rule.description}` : ''}</span>
            </li>
          ))}
        </ul>
      </>
    ) : null}
    <EuiSpacer size="m" />
    <EuiButton size="s" fullWidth iconType="list" href={queueHref} data-test-subj="wamMitreOpenInQueue">
      Open in queue
    </EuiButton>
  </div>
);

interface MatrixProps {
  techniques: MitreCoverageTechnique[];
  loading: boolean;
  units: string;
  queueHref: (technique: MitreCoverageTechnique) => string;
}

export const MitreMatrix: React.FC<MatrixProps> = ({ techniques, loading, units, queueHref }) => {
  // One popover at a time, keyed by tactic and technique (a technique can sit in several columns).
  const [openKey, setOpenKey] = useState<string | null>(null);
  const columns = useMemo(() => techniquesByTactic(techniques), [techniques]);
  const max = techniques.reduce((top, technique) => Math.max(top, technique.total), 0);

  return (
    <div
      className="wamMitreMatrix"
      role="group"
      aria-label="ATT&CK matrix, one column per tactic in kill-chain order"
      aria-busy={loading}
      tabIndex={0}
      data-test-subj="wamMitreMatrix"
    >
      <div className="wamMitreMatrix__grid">
        {ATTACK_TACTICS.map((tactic) => {
          const cells = columns[tactic];
          const empty = cells.length === 0;
          return (
            <section
              key={tactic}
              className={`wamMitreColumn${empty ? ' wamMitreColumn--empty' : ''}`}
              aria-label={`${tactic}: ${empty ? 'no techniques observed' : `${cells.length} technique${cells.length === 1 ? '' : 's'} observed`}`}
              data-test-subj={`wamMitreColumn-${tactic}`}
            >
              <header className="wamMitreColumn__header">
                <span className="wamMitreColumn__name" title={tactic}>{tactic}</span>
                <span className="wamMitreColumn__count">
                  {loading ? ' ' : empty ? 'None observed' : `${cells.length} technique${cells.length === 1 ? '' : 's'}`}
                </span>
              </header>
              {empty ? (
                <div className="wamMitreColumn__gap" aria-hidden="true" />
              ) : (
                <ul className="wamMitreColumn__cells">
                  {cells.map((technique) => {
                    const key = `${tactic}:${technique.id}`;
                    const named = technique.name !== technique.id;
                    return (
                      <li key={technique.id}>
                        <EuiPopover
                          className="wamMitreCellPopover"
                          isOpen={openKey === key}
                          closePopover={() => setOpenKey((current) => (current === key ? null : current))}
                          panelPaddingSize="m"
                          anchorPosition="downCenter"
                          button={
                            <button
                              type="button"
                              className={`wamMitreCell wamMitreCell--s${coverageShade(technique.total, max)}`}
                              title={`${technique.id}${named ? ` ${technique.name}` : ''}`}
                              aria-label={`${technique.id}${named ? ` ${technique.name}` : ''}, ${technique.total.toLocaleString()} ${units}, ${tactic}`}
                              aria-haspopup="dialog"
                              aria-expanded={openKey === key}
                              onClick={() => setOpenKey((current) => (current === key ? null : key))}
                              data-test-subj="wamMitreCell"
                            >
                              <span className="wamMitreCell__top">
                                <span className="wamMitreCell__id">{technique.id}</span>
                                <span className="wamMitreCell__count">{technique.total.toLocaleString()}</span>
                              </span>
                              <span className="wamMitreCell__name">{named ? technique.name : ' '}</span>
                            </button>
                          }
                        >
                          <TechniqueDetail technique={technique} units={units} queueHref={queueHref(technique)} />
                        </EuiPopover>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
};

const MatrixLegend: React.FC<{ max: number; units: string }> = ({ max, units }) => (
  <div className="wamMitreLegend" data-test-subj="wamMitreLegend">
    <span className="wamMitreLegend__label">Fewer {units}</span>
    <span className="wamMitreLegend__scale" aria-hidden="true">
      {Array.from({ length: COVERAGE_SHADE_STEPS }, (_, i) => (
        <span key={i} className={`wamMitreLegend__swatch wamMitreCell--s${i + 1}`} />
      ))}
    </span>
    <span className="wamMitreLegend__label">More</span>
    <span className="wamMitreLegend__note">
      Shade follows the {units} per technique in this period (log scale, 1 to {Math.max(1, max).toLocaleString()}). The number in each cell is the exact count.
    </span>
  </div>
);

interface TableRow extends MitreCoverageTechnique {
  tacticsText: string;
  fpRate: number | null;
}

type SortField = 'id' | 'tacticsText' | 'total' | 'open' | 'fpRate' | 'lastSeen';

/** Sort rows by one column; rows without a value (no closed records, never seen) go last in both directions. */
export function sortCoverageRows<T extends { id: string }>(rows: T[], field: string, direction: 'asc' | 'desc'): T[] {
  const sign = direction === 'asc' ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = (a as any)[field];
    const y = (b as any)[field];
    const xMissing = x == null || x === '';
    const yMissing = y == null || y === '';
    if (xMissing || yMissing) return xMissing === yMissing ? String(a.id).localeCompare(String(b.id)) : xMissing ? 1 : -1;
    const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
    return order !== 0 ? order * sign : String(a.id).localeCompare(String(b.id));
  });
}

const TABLE_PAGE_SIZES = [10, 25, 50];

export const MitreCoverageTable: React.FC<{ techniques: MitreCoverageTechnique[] }> = ({ techniques }) => {
  const [sort, setSort] = useState<{ field: SortField; direction: 'asc' | 'desc' }>({ field: 'total', direction: 'desc' });
  const [page, setPage] = useState({ index: 0, size: 10 });
  const rows = useMemo<TableRow[]>(
    () => techniques.map((technique) => ({ ...technique, tacticsText: technique.tactics.join(', '), fpRate: falsePositiveRate(technique) })),
    [techniques]
  );
  const sorted = useMemo(() => sortCoverageRows(rows, sort.field, sort.direction), [rows, sort]);
  const pageCount = Math.max(1, Math.ceil(sorted.length / page.size));
  const pageIndex = Math.min(page.index, pageCount - 1);
  const items = sorted.slice(pageIndex * page.size, (pageIndex + 1) * page.size);

  return (
    <EuiBasicTable<TableRow>
      className="wamMitreTable"
      data-test-subj="wamMitreTable"
      items={items}
      itemId="id"
      columns={[
        {
          field: 'id',
          name: 'Technique',
          sortable: true,
          render: (id: string, row: TableRow) => (
            <span title={row.name !== id ? `${id} ${row.name}` : id}>
              <strong>{id}</strong>
              {row.name !== id ? ` ${row.name}` : ''}
            </span>
          ),
        },
        { field: 'tacticsText', name: 'Tactics', sortable: true, render: (text: string) => text || '-' },
        { field: 'total', name: 'Total', sortable: true, width: '90px', align: 'right', render: (n: number) => n.toLocaleString() },
        { field: 'open', name: 'Open', sortable: true, width: '90px', align: 'right', render: (n: number) => n.toLocaleString() },
        { field: 'fpRate', name: 'FP rate', sortable: true, width: '100px', align: 'right', render: (rate: number | null) => pct(rate) },
        {
          field: 'lastSeen',
          name: 'Last seen',
          sortable: true,
          width: '190px',
          render: (ts: string | null) => formatAbsolute(ts),
        },
      ]}
      sorting={{ sort }}
      pagination={{ pageIndex, pageSize: page.size, totalItemCount: sorted.length, pageSizeOptions: TABLE_PAGE_SIZES }}
      onChange={(criteria: any) => {
        if (criteria?.sort) setSort({ field: criteria.sort.field as SortField, direction: criteria.sort.direction });
        if (criteria?.page) setPage({ index: criteria.page.index, size: criteria.page.size });
      }}
    />
  );
};

export const MitreCoverageTab: React.FC<Props> = ({ apiService, from, to }) => {
  const terms = useTerminology();
  const [data, setData] = useState<MitreCoverageResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const generation = useRef(0);

  const load = useCallback(async () => {
    const current = ++generation.current;
    setLoading(true);
    setError(null);
    try {
      const result = await apiService.fetchMitreCoverage(from, to);
      if (current !== generation.current) return;
      setData(result);
    } catch (e: any) {
      if (current !== generation.current) return;
      setData(null);
      setError(e?.body?.message || e?.message || 'The coverage request failed.');
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }, [apiService, from, to]);

  useEffect(() => {
    load();
    return () => {
      generation.current += 1;
    };
  }, [load]);

  const queueHref = useCallback(
    (technique: MitreCoverageTechnique) => apiService.appUrl(queueLinkPath({ q: techniqueQuery(technique.id), from, to })),
    [apiService, from, to]
  );

  const intro = (
    <>
      <EuiSpacer size="m" />
      <EuiTitle size="xs"><h3>ATT&amp;CK coverage</h3></EuiTitle>
      <EuiText size="xs" color="subdued">
        MITRE ATT&amp;CK techniques on the {terms.units} that occurred in the selected period. This shows what was detected, not which
        rules are installed. {terms.Units} with several techniques count under each of them.
      </EuiText>
      <EuiSpacer size="s" />
    </>
  );

  if (error) {
    return (
      <div className="wamMitreCoverage" data-test-subj="wamMitreCoverage">
        {intro}
        <EuiCallOut title="ATT&CK coverage could not be loaded" color="danger" iconType="alert" size="s" data-test-subj="wamMitreError">
          <p>{error}</p>
          <EuiButton size="s" color="danger" onClick={load} data-test-subj="wamMitreRetry">Try again</EuiButton>
        </EuiCallOut>
      </div>
    );
  }

  if (data && !loading && data.totals.recordsWithMitre === 0) {
    return (
      <div className="wamMitreCoverage" data-test-subj="wamMitreCoverage">
        {intro}
        <EuiEmptyPrompt
          iconType="securitySignal"
          titleSize="s"
          title={<h4>No ATT&amp;CK-mapped {terms.units} in this period</h4>}
          body={
            <p>
              None of the {data.totals.recordsTotal.toLocaleString()} {terms.units} in this period carries a MITRE technique. Coverage
              reflects the detections seen in the period, not the rules installed: a technique appears here once a rule mapped to it fires.
            </p>
          }
          data-test-subj="wamMitreEmpty"
        />
      </div>
    );
  }

  const techniques = data?.techniques || [];
  const totals = data?.totals;
  const busiest = techniques[0];
  const max = busiest?.total ?? 0;
  const mappedPct = totals && totals.recordsTotal > 0 ? (totals.recordsWithMitre / totals.recordsTotal) * 100 : null;
  const unplaced = techniques.filter((technique) => technique.tactics.length === 0).length;
  const pending = loading || !data;

  return (
    <div className="wamMitreCoverage" data-test-subj="wamMitreCoverage">
      {intro}
      <EuiFlexGroup gutterSize="s" wrap className="wamReportStats wamMitreStats">
        <EuiFlexItem style={{ minWidth: 180 }}>
          <EuiPanel paddingSize="m" hasShadow={false} hasBorder>
            <EuiStat
              title={totals ? totals.techniques.toLocaleString() : '-'}
              description="Techniques observed"
              titleSize="m"
              isLoading={pending}
              data-test-subj="wamMitreStatTechniques"
            />
            <EuiText size="xs" color="subdued">{data?.truncated ? `Estimate; the ${data.limit} busiest are shown` : 'Techniques and sub-techniques'}</EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 180 }}>
          <EuiPanel paddingSize="m" hasShadow={false} hasBorder>
            <EuiStat
              title={totals ? `${totals.tactics} of ${ATTACK_TACTICS.length}` : '-'}
              description="Tactics touched"
              titleSize="m"
              isLoading={pending}
              data-test-subj="wamMitreStatTactics"
            />
            <EuiText size="xs" color="subdued">Enterprise tactics with a detection</EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 180 }}>
          <EuiPanel paddingSize="m" hasShadow={false} hasBorder>
            <EuiStat
              title={mappedPct != null ? `${mappedPct.toFixed(mappedPct > 0 && mappedPct < 10 ? 1 : 0)}%` : '-'}
              description={
                <>
                  With a MITRE mapping{' '}
                  <EuiIconTip
                    type="questionInCircle"
                    content={`Share of the ${terms.units} in the period whose rule carries at least one MITRE technique.`}
                  />
                </>
              }
              titleSize="m"
              isLoading={pending}
              data-test-subj="wamMitreStatMapped"
            />
            <EuiText size="xs" color="subdued">
              {totals ? `${totals.recordsWithMitre.toLocaleString()} of ${totals.recordsTotal.toLocaleString()} ${terms.units}` : ' '}
            </EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 180 }}>
          <EuiPanel paddingSize="m" hasShadow={false} hasBorder>
            <EuiStat
              title={busiest ? busiest.id : '-'}
              description="Busiest technique"
              titleSize="m"
              isLoading={pending}
              data-test-subj="wamMitreStatBusiest"
            />
            <EuiText size="xs" color="subdued" className="wamMitreStats__sub">
              <span title={busiest ? busiest.name : undefined}>
                {busiest ? `${busiest.total.toLocaleString()} ${terms.units}${busiest.name !== busiest.id ? `, ${busiest.name}` : ''}` : ' '}
              </span>
            </EuiText>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>

      {data?.truncated ? (
        <>
          <EuiSpacer size="m" />
          <EuiCallOut
            size="s"
            color="warning"
            iconType="iInCircle"
            title={`Showing the ${data.limit} busiest of about ${data.totals.techniques.toLocaleString()} techniques`}
            data-test-subj="wamMitreTruncated"
          >
            Narrow the period to see the rest. The tiles count every technique; the matrix and the table list only the ones shown.
          </EuiCallOut>
        </>
      ) : null}

      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m" hasShadow={false} hasBorder className="wamMitrePanel">
        <MitreMatrix techniques={techniques} loading={pending} units={terms.units} queueHref={queueHref} />
        <EuiSpacer size="s" />
        <MatrixLegend max={max} units={terms.units} />
        {unplaced > 0 ? (
          <EuiText size="xs" color="subdued" data-test-subj="wamMitreUnplaced">
            {unplaced.toLocaleString()} technique{unplaced === 1 ? ' has' : 's have'} no enterprise tactic and {unplaced === 1 ? 'is' : 'are'} listed in the table only.
          </EuiText>
        ) : null}
      </EuiPanel>

      <EuiSpacer size="l" />
      <EuiTitle size="xxs"><h4>Techniques</h4></EuiTitle>
      <EuiText size="xs" color="subdued">
        The same data as a list. FP rate is the share of the technique&apos;s closed {terms.units} that were closed as false positive.
      </EuiText>
      <EuiSpacer size="s" />
      {pending ? (
        <EuiText size="s" color="subdued">Loading techniques...</EuiText>
      ) : (
        <MitreCoverageTable techniques={techniques} />
      )}
    </div>
  );
};
