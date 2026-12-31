import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiBasicTable,
  EuiButton,
  EuiButtonGroup,
  EuiButtonIcon,
  EuiCallOut,
  EuiCheckbox,
  EuiCodeBlock,
  EuiComboBox,
  EuiConfirmModal,
  EuiFieldNumber,
  EuiFieldText,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutFooter,
  EuiFlyoutHeader,
  EuiFormRow,
  EuiPanel,
  EuiSelect,
  EuiSpacer,
  EuiSwitch,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
  EuiToolTip,
  EuiStat,
  EuiLink,
} from '@elastic/eui';
import {
  ALERT_STATUSES,
  ASSET_CRITICALITIES,
  AssetCriticality,
  CASE_SEVERITIES,
  CorrelationEntity,
  CorrelationEntityExpression,
  CorrelationEntityPredicate,
  CorrelationRule,
  CorrelationRuleConcurrency,
  CorrelationRuleCreateRequest,
  CorrelationRulePreview,
  CorrelationRulePreviewRequest,
  CorrelationRuleRevision,
  MatchMode,
  canonicalDomain,
  canonicalHash,
  canonicalUrl,
  TaskList,
  DISPOSITIONS,
  DISPOSITION_LABELS,
  RULE_NOTIFY_MAX_CHANNELS,
  ENRICHMENT_VERDICTS,
  RULE_BACKFILL_WINDOW_HOURS,
} from '../../common';
import type { EnrichmentVerdict, RuleBackfillRun, RuleBackfillStatusResponse } from '../../common';
import { formatRelative, statusLabel } from '../design';
import { bandFromLevel, representativeLevel } from '../../common/severity';
import { useTerminology } from '../terminology';
import { AlertsApiService, AutomationDlqItem, AutomationHealth, AutomationSettings } from '../services/api';
import { NotifyChannelOption, NotifyChannelsState, RuleNotifyChannels } from './rule_notify_channels';
import { SettingsPageHeader } from './settings_page';
import { QueueEmptyPrompt } from './queue_chrome';
import { capabilityAdminHelp, capabilityGranted } from '../permissions';

interface Props {
  apiService: AlertsApiService;
  onToast: (title: string, color: 'success' | 'danger' | 'primary', text?: string) => void;
}

type Stage = 'basics' | 'match' | 'trigger' | 'actions' | 'safety' | 'preview' | 'history';

const ASSET_CRITICALITY_FLOOR_OPTIONS: Array<{ value: string; text: string }> = [
  { value: '', text: 'Any asset' },
  ...ASSET_CRITICALITIES.map((value) => ({ value, text: `${value.charAt(0).toUpperCase()}${value.slice(1)} or higher` })),
];

type EditorRule = Partial<CorrelationRule>;

const VERDICT_OPTIONS = ENRICHMENT_VERDICTS.map((verdict) => ({ label: verdict }));
const BACKFILL_WINDOW_OPTIONS = RULE_BACKFILL_WINDOW_HOURS.map((hours) => ({
  value: String(hours),
  text: hours === 1 ? 'Last hour' : hours % 24 === 0 && hours > 24 ? `Last ${hours / 24} days` : `Last ${hours} hours`,
}));
const BACKFILL_POLL_MS = 3000;
const backfillActive = (run: RuleBackfillRun | null | undefined) => run?.state === 'queued' || run?.state === 'running';

const STAGES: Array<{ id: Stage; label: string }> = [
  { id: 'basics', label: '1. Basics' },
  { id: 'match', label: '2. Match' },
  { id: 'trigger', label: '3. Trigger' },
  { id: 'actions', label: '4. Actions' },
  { id: 'safety', label: '5. Safety' },
  { id: 'history', label: 'History' },
  { id: 'preview', label: '6. Preview' },
];

const ENTITY_LABEL: Record<string, string> = {
  srcip: 'Source IP',
  dstip: 'Destination IP',
  user: 'Source user',
  dstuser: 'Destination user',
  process: 'Process',
  srcport: 'Source port',
  dstport: 'Destination port',
  hash: 'File hash',
  domain: 'Domain',
  url: 'URL',
};

const ENTITY_OPTIONS = (['srcip', 'dstip', 'srcport', 'dstport', 'user', 'dstuser', 'process', 'hash', 'domain', 'url'] as CorrelationEntity[])
  .map((entity) => ({ value: entity, text: ENTITY_LABEL[entity] }));
const ADMIN_DOCS = 'https://documentation.wazuh.com/current/user-manual/user-administration/index.html';
const ADMIN_HELP = capabilityAdminHelp('rules.manage');
const OPERATE_HELP = 'The queue and dead-letter controls need the "Operate the automation queue" capability.';
const MAX_ENTITY_GROUPS = 5;
const MAX_ENTITY_PREDICATES = 5;
let nextLocalId = 0;
const localId = (prefix: string) => `${prefix}-${Date.now()}-${++nextLocalId}`;
const emptyExpression = (): CorrelationEntityExpression => ({ version: 1, groups: [] });
const legacyExpression = (rule: any): CorrelationEntityExpression => rule.trigger?.entityExpression || (rule.trigger?.entity || rule.entity ? {
  version: 1,
  groups: [{ id: localId('group'), order: 0, predicates: [{ id: localId('predicate'), order: 0, entity: rule.trigger?.entity || rule.entity, operator: 'exists' }] }],
} : emptyExpression());

const normalizeForEdit = (rule: any): EditorRule => {
  const trigger = rule.trigger?.type
    ? { ...rule.trigger, entityExpression: legacyExpression(rule) }
    : rule.entity
    ? { type: 'burst', entityExpression: legacyExpression(rule), windowMinutes: rule.windowMinutes, threshold: rule.threshold }
    : { type: 'per_alert', entityExpression: emptyExpression() };
  const period = trigger.type === 'burst' ? Number(trigger.windowMinutes || 10) : 0;
  const match = (trigger.type === 'per_alert'
    ? { ...(rule.match || {}), ruleGroupsMode: 'any', ruleIdsMode: 'any', agentNamesMode: 'any' }
    : rule.match || {}) as CorrelationRule['match'];
  return {
    ...rule,
    enabled: rule.enabled === true,
    revision: Number(rule.revision || 1),
    priority: Number(rule.priority ?? 100),
    sortOrder: Number(rule.sortOrder ?? 0),
    processingMode: rule.processingMode || 'continue',
    match,
    schemaVersion: 2,
    trigger: {
      ...trigger,
      routing: trigger.routing || 'separate_by_group',
      cooldown: trigger.cooldown || { durationMinutes: period },
      rearm: trigger.rearm || (trigger.type === 'burst'
        ? { type: 'after_quiet_period', quietPeriodMinutes: period }
        : { type: 'immediate', quietPeriodMinutes: 0 }),
    },
    actions: {
      createCase: !!(rule.actions?.createCase ?? rule.entity),
      caseSeverity: rule.actions?.caseSeverity ?? rule.caseSeverity ?? 'medium',
      setStatus: rule.actions?.setStatus ?? null,
      disposition: rule.actions?.setStatus === 'closed' ? rule.actions?.disposition ?? null : null,
      assignTo: rule.actions?.assignTo ?? null,
      applyTaskListId: rule.actions?.applyTaskListId ?? null,
      notify: Array.isArray(rule.actions?.notify?.channelIds) && rule.actions.notify.channelIds.length
        ? { channelIds: rule.actions.notify.channelIds.map(String) }
        : null,
    },
    preconditions: {
      statuses: rule.preconditions?.statuses,
      assignment: rule.preconditions?.assignment || 'unassigned',
    },
    safety: {
      acknowledgeMatchAll: rule.safety?.acknowledgeMatchAll === true,
      ...(rule.safety?.maxActionsPerRun == null ? {} : { maxActionsPerRun: rule.safety.maxActionsPerRun }),
      ...(rule.safety?.maxCasesPerRun == null ? {} : { maxCasesPerRun: rule.safety.maxCasesPerRun }),
      ...(rule.safety?.rateLimit == null ? {} : { rateLimit: rule.safety.rateLimit }),
    },
  };
};

const emptyRule = (): EditorRule => ({
  name: '',
  enabled: false,
  priority: 100,
  sortOrder: 0,
  processingMode: 'continue',
  match: {},
  schemaVersion: 2,
  trigger: {
    type: 'per_alert',
    entityExpression: emptyExpression(),
    routing: 'separate_by_group',
    cooldown: { durationMinutes: 0 },
    rearm: { type: 'immediate', quietPeriodMinutes: 0 },
  },
  actions: { createCase: false, caseSeverity: 'medium', setStatus: null, assignTo: null, notify: null },
  preconditions: { assignment: 'unassigned' },
  safety: { acknowledgeMatchAll: false },
});

const EDITABLE: Array<keyof CorrelationRule> = [
  'name',
  'enabled',
  'priority',
  'sortOrder',
  'processingMode',
  'match',
  'trigger',
  'actions',
  'preconditions',
  'safety',
];
const cleanPayload = (rule: EditorRule): Partial<CorrelationRule> => {
  const payload: any = {};
  for (const key of EDITABLE) if ((rule as any)[key] !== undefined) payload[key] = (rule as any)[key];
  return payload;
};

const toOpts = (values?: string[]) => (values || []).map((label) => ({ label }));
const concurrencyOf = (rule: Pick<CorrelationRule, 'revision' | 'if_seq_no' | 'if_primary_term'>): CorrelationRuleConcurrency => ({
  revision: rule.revision,
  if_seq_no: rule.if_seq_no,
  if_primary_term: rule.if_primary_term,
});

const isConflict = (error: any) =>
  error?.body?.statusCode === 409 || error?.statusCode === 409 || error?.response?.status === 409;
/**
 * A 409 that means "someone else changed the rule" (stale revision / concurrency token), which
 * the editor answers by reloading the server copy. Other rule 409s (entity groups changed on an
 * enabled rule, preview required, enabled-rule capacity, deleted rule) explain a refused edit and
 * must surface their message instead of discarding the user's edits.
 */
const isStaleConflict = (error: any) => isConflict(error) && /stale/i.test(String(error?.body?.message || error?.message || ''));
const entityGroupsChanged = (current: any, next: any): boolean =>
  JSON.stringify(current?.trigger?.entityExpression?.groups || []) !== JSON.stringify(next?.trigger?.entityExpression?.groups || []);

// Wazuh 5.0 findings carry a severity label, not a rule level. The rule still
// stores a numeric floor (`match.minLevel`); each option is its band's lowest level.
const MIN_SEVERITY_OPTIONS = [
  { value: '', text: 'Any' },
  { value: '0', text: 'Low and above' },
  { value: '4', text: 'Medium and above' },
  { value: '7', text: 'High and above' },
  { value: '12', text: 'Critical' },
];

const ModeToggle: React.FC<{
  idPrefix: string;
  value: MatchMode;
  isBurst: boolean;
  onChange: (mode: MatchMode) => void;
}> = ({ idPrefix, value, isBurst, onChange }) => (
  <EuiToolTip content={isBurst ? 'Any matches one listed value; All requires co-occurrence on the same entity.' : 'All is unavailable for per-alert rules because one alert cannot provide entity-window co-occurrence.'}>
    <span>
      <EuiButtonGroup
        legend="Match mode"
        buttonSize="compressed"
        idSelected={`${idPrefix}-${isBurst ? value : 'any'}`}
        options={[
          { id: `${idPrefix}-any`, label: 'Any of' },
          { id: `${idPrefix}-all`, label: 'All of', isDisabled: !isBurst },
        ]}
        onChange={(id) => onChange(id.endsWith('-all') && isBurst ? 'all' : 'any')}
      />
    </span>
  </EuiToolTip>
);

export const RulesView: React.FC<Props> = ({ apiService, onToast }) => {
  const labelSeverity = useTerminology().wazuhMajor === 5;
  const [rules, setRules] = useState<CorrelationRule[]>([]);
  const [loading, setLoading] = useState(true);
  // Rule editing needs `rules.manage`; the queue and dead-letter controls need `automation.operate`.
  const [canAdminister, setCanAdminister] = useState(false);
  const [canOperate, setCanOperate] = useState(false);
  const [capabilitiesLoaded, setCapabilitiesLoaded] = useState(false);
  const [editing, setEditing] = useState<EditorRule | null>(null);
  const [stage, setStage] = useState<Stage>('basics');
  const [saving, setSaving] = useState(false);
  const [preview, setPreview] = useState<CorrelationRulePreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [previewFingerprint, setPreviewFingerprint] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<CorrelationRule | null>(null);
  const [analysts, setAnalysts] = useState<string[]>([]);
  const [taskLists, setTaskLists] = useState<TaskList[]>([]);
  const [notifyChannels, setNotifyChannels] = useState<NotifyChannelOption[]>([]);
  const [notifyChannelsState, setNotifyChannelsState] = useState<NotifyChannelsState>('loading');
  const [revisions, setRevisions] = useState<CorrelationRuleRevision[]>([]);
  const [revisionsLoading, setRevisionsLoading] = useState(false);
  const [rollingBack, setRollingBack] = useState<number | null>(null);
  const [confirmRollback, setConfirmRollback] = useState<number | null>(null);
  const [automation, setAutomation] = useState<AutomationHealth | null>(null);
  const [automationError, setAutomationError] = useState<string | null>(null);
  const [automationLoading, setAutomationLoading] = useState(true);
  const [automationSettings, setAutomationSettings] = useState<AutomationSettings | null>(null);
  const [savingAutomation, setSavingAutomation] = useState(false);
  const [dlqItems, setDlqItems] = useState<AutomationDlqItem[]>([]);
  const [dlqCursors, setDlqCursors] = useState<Array<string | undefined>>([undefined]);
  const [dlqPage, setDlqPage] = useState(0);
  const [dlqNextCursor, setDlqNextCursor] = useState<string | null>(null);
  const [dlqLoading, setDlqLoading] = useState(false);
  const [mutatingDlq, setMutatingDlq] = useState<string | null>(null);
  const healthGeneration = useRef(0);
  // Run on existing records (v3.1).
  const [backfillRule, setBackfillRule] = useState<CorrelationRule | null>(null);
  const [backfillStatus, setBackfillStatus] = useState<RuleBackfillStatusResponse | null>(null);
  const [backfillHours, setBackfillHours] = useState<number>(24);
  const [backfillStarting, setBackfillStarting] = useState(false);
  const [backfillError, setBackfillError] = useState<string | null>(null);
  // null = unknown (the settings are readable by administrators only).
  const [autoEnrichmentEnabled, setAutoEnrichmentEnabled] = useState<boolean | null>(null);

  const loadAutomationHealth = useCallback(async () => {
    const generation = ++healthGeneration.current;
    setAutomationLoading(true);
    setAutomationError(null);
    try {
      const [health, settings] = await Promise.all([
        apiService.fetchAutomationQueue(),
        apiService.fetchAutomationSettings(),
      ]);
      if (generation !== healthGeneration.current) return;
      setAutomation(health);
      setAutomationSettings(settings);
    } catch (error: any) {
      if (generation === healthGeneration.current) setAutomationError(error?.body?.message || error.message);
    } finally {
      if (generation === healthGeneration.current) setAutomationLoading(false);
    }
  }, [apiService]);

  const loadDlqPage = useCallback(async (page: number, cursor?: string) => {
    try {
      setDlqLoading(true);
      const result = await apiService.fetchAutomationDlq(25, cursor);
      setDlqItems(result.items || []);
      setDlqPage(page);
      setDlqNextCursor(result.nextCursor);
    } catch (error: any) {
      onToast('Failed to load automation dead letters', 'danger', error?.body?.message || error.message);
    } finally {
      setDlqLoading(false);
    }
  }, [apiService, onToast]);

  const load = useCallback(async () => {
    try {
      setLoading(true);
      const response = await apiService.fetchRules();
      setRules((response?.rules || []).map((rule) => normalizeForEdit(rule) as CorrelationRule));
    } catch (error: any) {
      onToast('Failed to load rules', 'danger', error?.body?.message || error.message);
    } finally {
      setLoading(false);
    }
  }, [apiService, onToast]);

  useEffect(() => {
    load();
    apiService.fetchUsers().then(setAnalysts).catch(() => setAnalysts([]));
    // TaskLists (step 2.2) for the create-case action; every task list is listed so an
    // existing selection of a now-disabled one stays visible (the server skips it at apply time).
    apiService.fetchTaskLists().then((response) => setTaskLists(response.taskLists)).catch(() => setTaskLists([]));
    apiService
      .fetchNotificationSettings()
      .then((response) => {
        setNotifyChannels((response.channels || []).map((channel) => ({ id: channel.id, name: channel.name, kind: channel.kind, enabled: channel.enabled })));
        setNotifyChannelsState('ready');
      })
      .catch(() => setNotifyChannelsState('error'));
    apiService
      .fetchSystemCapabilities()
      .then((capabilities: any) => {
        setCanAdminister(capabilityGranted(capabilities, 'rules.manage'));
        setCanOperate(capabilityGranted(capabilities, 'automation.operate'));
      })
      .catch(() => {
        setCanAdminister(false);
        setCanOperate(false);
      })
      .then(() => setCapabilitiesLoaded(true));
    loadAutomationHealth();
    loadDlqPage(0);
    return () => { healthGeneration.current += 1; };
  }, [apiService, load, loadAutomationHealth, loadDlqPage]);

  // Whether automatic enrichment is on, read once when a rule under edit
  // first carries a verdict condition (the Match stage warns when it is off).
  const editingHasVerdicts = !!editing?.match?.enrichmentVerdicts?.length;
  useEffect(() => {
    if (!editingHasVerdicts || !canAdminister || autoEnrichmentEnabled !== null) return;
    let cancelled = false;
    apiService
      .fetchEnrichmentSettings()
      .then((settings) => { if (!cancelled) setAutoEnrichmentEnabled(settings.auto?.enabled === true); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [apiService, editingHasVerdicts, canAdminister, autoEnrichmentEnabled]);

  const retryDlqEvent = async (eventId: string) => {
    try {
      setMutatingDlq(eventId);
      await apiService.retryAutomationDlqEvent(eventId);
      onToast('Automation event queued for retry', 'success', eventId);
      await loadAutomationHealth();
      await loadDlqPage(dlqPage, dlqCursors[dlqPage]);
    } catch (error: any) {
      onToast('Automation retry failed', 'danger', error?.body?.message || error.message);
    } finally {
      setMutatingDlq(null);
    }
  };

  const resolveDlqEvent = async (item: AutomationDlqItem) => {
    try {
      setMutatingDlq(item.id);
      await apiService.resolveAutomationDlqEvent(item.id);
      onToast('Dead letter resolved', 'success', item.event_id);
      await loadAutomationHealth();
      await loadDlqPage(dlqPage, dlqCursors[dlqPage]);
    } catch (error: any) {
      onToast('Failed to resolve dead letter', 'danger', error?.body?.message || error.message);
    } finally {
      setMutatingDlq(null);
    }
  };

  const saveQueueSettings = async (settings: AutomationSettings) => {
    if (!canOperate) return;
    try {
      setSavingAutomation(true);
      const saved = await apiService.saveAutomationSettings(settings);
      setAutomationSettings(saved);
      await loadAutomationHealth();
      onToast(saved.paused ? 'Automation queue paused' : 'Automation queue resumed', 'success');
    } catch (error: any) {
      onToast('Failed to update automation queue', 'danger', error?.body?.message || error.message);
    } finally {
      setSavingAutomation(false);
    }
  };

  const fingerprint = (rule: EditorRule) => JSON.stringify(cleanPayload({ ...rule, enabled: false }));
  /** True when the saved rule under edit is enabled on the server (the list's copy). */
  const wasEnabled = (rule: EditorRule) => !!rule.id && !!rules.find((item) => item.id === rule.id)?.enabled;
  const isMatchAll = (rule: EditorRule) => {
    const match = rule.match || {};
    return (
      !match.ruleGroups?.length &&
      !match.ruleIds?.length &&
      !match.agentNames?.length &&
      match.minLevel == null &&
      match.minAssetCriticality == null &&
      !match.enrichmentVerdicts?.length
    );
  };

  const normalizedPredicateValue = (predicate: CorrelationEntityPredicate) => {
    if (predicate.operator === 'exists') return '';
    const value = String(predicate.value || '').trim();
    if (predicate.entity === 'user' || predicate.entity === 'dstuser' || predicate.entity === 'process') return value.toLowerCase();
    if (predicate.entity === 'srcport' || predicate.entity === 'dstport') {
      return /^\d+$/.test(value) && Number(value) <= 65535 ? String(Number(value)) : '';
    }
    if (predicate.entity === 'srcip' || predicate.entity === 'dstip') {
      const ipv4 = value.split('.');
      if (ipv4.length === 4 && ipv4.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)) return ipv4.map(Number).join('.');
      if (value.includes(':') && /^[0-9a-f:]+$/i.test(value)) return value.toLowerCase();
      return '';
    }
    if (predicate.entity === 'hash') return canonicalHash(value) || '';
    if (predicate.entity === 'domain') return canonicalDomain(value) || '';
    if (predicate.entity === 'url') return canonicalUrl(value)?.url || (value.startsWith('/') ? value : '');
    return value;
  };

  const expressionErrors = (rule: EditorRule): string[] => {
    const groups = rule.trigger?.entityExpression?.groups || [];
    const predicates = groups.reduce<CorrelationEntityPredicate[]>((all, group) => all.concat(group.predicates || []), []);
    const errors: string[] = [];
    if (groups.length > MAX_ENTITY_GROUPS) errors.push('Use no more than five OR groups.');
    if (predicates.length > MAX_ENTITY_PREDICATES) errors.push('Use no more than five entity predicates in total.');
    groups.forEach((group, index) => {
      if (!group.predicates.length) errors.push(`Group ${index + 1} needs at least one predicate.`);
    });
    const seen = new Set<string>();
    predicates.forEach((predicate) => {
      const normalized = normalizedPredicateValue(predicate);
      if (predicate.operator === 'equals' && !normalized) errors.push(`${ENTITY_LABEL[predicate.entity]} needs a valid, non-blank value.`);
      const key = `${predicate.entity}:${predicate.operator}:${normalized}`;
      if (seen.has(key)) errors.push(`Duplicate predicate: ${ENTITY_LABEL[predicate.entity]} ${predicate.operator === 'exists' ? 'exists' : `equals ${normalized}`}.`);
      seen.add(key);
    });
    return Array.from(new Set(errors));
  };

  const ruleErrors = (rule: EditorRule): string[] => {
    const errors = expressionErrors(rule);
    if (!rule.name?.trim()) errors.unshift('Give the rule a name.');
    const actions = rule.actions || ({} as any);
    const trigger = rule.trigger || ({} as any);
    const notifyCount = actions.notify?.channelIds?.length || 0;
    if (!actions.createCase && !actions.setStatus && !(actions.assignTo && String(actions.assignTo).trim()) && !notifyCount) errors.push('Pick at least one action: create case, set status, assign to an analyst, or notify channels.');
    if (notifyCount > RULE_NOTIFY_MAX_CHANNELS) errors.push(`Notify at most ${RULE_NOTIFY_MAX_CHANNELS} channels.`);
    if (trigger.type === 'burst') {
      if (!Number.isInteger(trigger.threshold) || trigger.threshold < 2 || trigger.threshold > 1000) errors.push('Burst threshold must be an integer from 2 to 1,000.');
      if (!Number.isInteger(trigger.windowMinutes) || trigger.windowMinutes < 1 || trigger.windowMinutes > 1440) errors.push('Burst window must be an integer from 1 to 1,440 minutes.');
      if (!Number.isInteger(trigger.cooldown?.durationMinutes) || trigger.cooldown.durationMinutes < 1 || trigger.cooldown.durationMinutes > 10080) errors.push('Burst cooldown must be an integer from 1 to 10,080 minutes.');
      if (!Number.isInteger(trigger.rearm?.quietPeriodMinutes) || trigger.rearm.quietPeriodMinutes < 1 || trigger.rearm.quietPeriodMinutes > 10080) errors.push('Quiet period must be an integer from 1 to 10,080 minutes.');
    }
    if (trigger.type === 'burst' && rule.match?.enrichmentVerdicts?.length) errors.push('Remove the enrichment verdict condition or use an every-matching-alert trigger.');
    if (isMatchAll(rule) && !rule.safety?.acknowledgeMatchAll) errors.push('Acknowledge that this rule matches every alert.');
    // Step 12.3: the preview gate guards activation only (the server gates the same
    // disabled -> enabled transition); an enabled rule's edit saves as a new revision.
    if (rule.enabled && !wasEnabled(rule) && previewFingerprint !== fingerprint(rule)) errors.push('Preview the current rule successfully before enabling it.');
    // Mirrors the server's requireDisabledEntityGroupEdit 409 so the editor says why instead of reloading the server copy.
    if (rule.id && wasEnabled(rule) && entityGroupsChanged(rules.find((item) => item.id === rule.id), rule)) errors.push('Disable the rule before changing its entity groups.');
    return Array.from(new Set(errors));
  };

  const localValidate = (rule: EditorRule): string | null => {
    return ruleErrors(rule)[0] || null;
  };

  const update = (patch: Partial<EditorRule>) => setEditing((current) => (current ? { ...current, ...patch } : current));
  const updateMatch = (patch: Partial<CorrelationRule['match']>) =>
    setEditing((current) =>
      current
        ? {
            ...current,
            match: { ...(current.match || {}), ...patch },
            safety: { ...(current.safety || { acknowledgeMatchAll: false }), acknowledgeMatchAll: false },
          }
        : current
    );
  const updateTrigger = (patch: Partial<CorrelationRule['trigger']>) =>
    setEditing((current) =>
      current ? { ...current, trigger: { ...(current.trigger || { type: 'per_alert' }), ...patch } as any } : current
    );
  const updateExpression = (expression: CorrelationEntityExpression) => updateTrigger({ entityExpression: expression });
  const addEntityGroup = () => {
    const expression = editing?.trigger?.entityExpression || emptyExpression();
    if (expression.groups.length >= MAX_ENTITY_GROUPS) return;
    updateExpression({ ...expression, groups: [...expression.groups, { id: localId('group'), order: expression.groups.length, predicates: [] }] });
  };
  const removeEntityGroup = (groupId: string) => {
    const groups = (editing?.trigger?.entityExpression?.groups || []).filter((group) => group.id !== groupId)
      .map((group, order) => ({ ...group, order }));
    updateExpression({ version: 1, groups });
  };
  const addPredicate = (groupId: string) => {
    const expression = editing?.trigger?.entityExpression || emptyExpression();
    const total = expression.groups.reduce((count, group) => count + group.predicates.length, 0);
    if (total >= MAX_ENTITY_PREDICATES) return;
    updateExpression({ ...expression, groups: expression.groups.map((group) => group.id === groupId ? {
      ...group,
      predicates: [...group.predicates, { id: localId('predicate'), order: group.predicates.length, entity: 'srcip', operator: 'equals', value: '' }],
    } : group) });
  };
  const updatePredicate = (groupId: string, predicateId: string, patch: Partial<CorrelationEntityPredicate>) => {
    const expression = editing?.trigger?.entityExpression || emptyExpression();
    updateExpression({ ...expression, groups: expression.groups.map((group) => group.id === groupId ? {
      ...group,
      predicates: group.predicates.map((predicate) => predicate.id === predicateId ? { ...predicate, ...patch } : predicate),
    } : group) });
  };
  const removePredicate = (groupId: string, predicateId: string) => {
    const expression = editing?.trigger?.entityExpression || emptyExpression();
    updateExpression({ ...expression, groups: expression.groups.map((group) => group.id === groupId ? {
      ...group,
      predicates: group.predicates.filter((predicate) => predicate.id !== predicateId).map((predicate, order) => ({ ...predicate, order })),
    } : group) });
  };
  const updateActions = (patch: Partial<CorrelationRule['actions']>) =>
    setEditing((current) =>
      current ? { ...current, actions: { ...(current.actions || { createCase: false }), ...patch } as any } : current
    );

  const updatePreconditions = (patch: Partial<NonNullable<CorrelationRule['preconditions']>>) =>
    setEditing((current) =>
      current ? { ...current, preconditions: { ...(current.preconditions || {}), ...patch } } : current
    );
  const updateSafety = (patch: Partial<NonNullable<CorrelationRule['safety']>>) =>
    setEditing((current) =>
      current
        ? {
            ...current,
            safety: { ...(current.safety || { acknowledgeMatchAll: false }), ...patch },
          }
        : current
    );

  const loadRevisions = async (id: string) => {
    try {
      setRevisionsLoading(true);
      const all: CorrelationRuleRevision[] = [];
      let page = 1;
      while (page) {
        const response = await apiService.fetchRuleRevisions(id, page, 100);
        all.push(...response.revisions);
        page = response.nextPage || 0;
      }
      setRevisions(all);
    } catch (error: any) {
      setRevisions([]);
      onToast('Failed to load rule history', 'danger', error?.body?.message || error.message);
    } finally {
      setRevisionsLoading(false);
    }
  };

  const refreshAfterConflict = async (id: string, keepEditor: boolean) => {
    await load();
    if (keepEditor) {
      try {
        const current = await apiService.fetchRule(id);
        setEditing(normalizeForEdit(current));
        setPreview(null);
        setPreviewFingerprint(null);
        loadRevisions(id);
      } catch (error) {
        setEditing(null);
      }
    }
    onToast('Rule changed on the server', 'primary', 'The latest version was loaded. Review it before trying again.');
  };

  const openBackfill = (rule: CorrelationRule) => {
    setBackfillRule(rule);
    setBackfillStatus(null);
    setBackfillError(null);
    setBackfillHours(24);
  };

  const closeBackfill = () => {
    setBackfillRule(null);
    setBackfillStatus(null);
    setBackfillError(null);
  };

  const startBackfill = async () => {
    if (!backfillRule || !canAdminister) return;
    try {
      setBackfillStarting(true);
      setBackfillError(null);
      setBackfillStatus(await apiService.startRuleBackfill(backfillRule.id, { hours: backfillHours }));
    } catch (error: any) {
      setBackfillError(error?.body?.message || error?.message || 'The run could not be started.');
    } finally {
      setBackfillStarting(false);
    }
  };

  // Load the rule's last run when the dialog opens, then poll while a run is
  // queued or running; polling stops when it is done or the dialog closes.
  const backfillRuleId = backfillRule?.id;
  const backfillRunning = backfillActive(backfillStatus?.run);
  useEffect(() => {
    if (!backfillRuleId) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const poll = async () => {
      try {
        const status = await apiService.fetchRuleBackfill(backfillRuleId);
        if (cancelled) return;
        setBackfillStatus(status);
        // The state change may already have replaced this effect (first load,
        // or the run just ended); only a still-current effect keeps polling.
        if (!cancelled && backfillActive(status.run)) timer = setTimeout(poll, BACKFILL_POLL_MS);
      } catch (error: any) {
        if (!cancelled) setBackfillError(error?.body?.message || error?.message || 'The run status could not be loaded.');
      }
    };
    if (backfillStatus === null) poll();
    else if (backfillRunning) timer = setTimeout(poll, BACKFILL_POLL_MS);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
    // `backfillStatus` itself is left out on purpose: the effect restarts when
    // a run starts or ends, not on every poll result.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apiService, backfillRuleId, backfillRunning, backfillStatus === null]);

  const openEditor = (rule?: CorrelationRule) => {
    setEditing(rule ? normalizeForEdit(rule) : emptyRule());
    setStage('basics');
    setPreview(null);
    setPreviewFingerprint(null);
    setRevisions([]);
    if (rule) loadRevisions(rule.id);
  };

  const toggleEnabled = async (rule: CorrelationRule) => {
    if (!canAdminister) return;
    if (!rule.enabled) {
      openEditor(rule);
      setStage('preview');
      onToast('Preview required before activation', 'primary');
      return;
    }
    try {
      const updated = await apiService.updateRule(rule.id, { enabled: false }, concurrencyOf(rule));
      setRules((current) => current.map((item) => (item.id === rule.id ? updated : item)));
      onToast('Rule disabled', 'success');
    } catch (error: any) {
      if (isConflict(error)) {
        await refreshAfterConflict(rule.id, false);
        return;
      }
      onToast('Failed to update rule', 'danger', error?.body?.message || error.message);
    }
  };

  const runPreview = async () => {
    if (!editing || !canAdminister) return;
    if (!editing.id || !editing.revision) {
      onToast('Save the disabled draft before previewing it', 'primary');
      return;
    }
    const validationRule = { ...editing, enabled: false };
    const error = localValidate(validationRule);
    if (error) {
      onToast(error, 'danger');
      return;
    }
    try {
      setPreviewing(true);
      const result = await apiService.previewRule({
        ...cleanPayload(editing),
        id: editing.id,
        revision: editing.revision,
        enabled: false,
        lookbackHours: 24,
      } as CorrelationRulePreviewRequest);
      setPreview(result);
      setPreviewFingerprint(fingerprint(editing));
    } catch (error: any) {
      setPreview(null);
      setPreviewFingerprint(null);
      onToast('Preview failed', 'danger', error?.body?.message || error.message);
    } finally {
      setPreviewing(false);
    }
  };

  const save = async () => {
    if (!editing || !canAdminister) return;
    const error = localValidate(editing);
    if (error) {
      onToast(error, 'danger');
      return;
    }
    try {
      setSaving(true);
      const payload = {
        ...cleanPayload(editing),
        name: editing.name!.trim(),
        ...(!editing.id ? { enabled: false } : {}),
      };
      if (editing.id) await apiService.updateRule(editing.id, payload as Partial<CorrelationRuleCreateRequest>, concurrencyOf(editing as CorrelationRule));
      else await apiService.createRule(payload as CorrelationRuleCreateRequest);
      if (editing.id && editing.enabled && wasEnabled(editing)) onToast('Rule updated', 'success', `Revision ${Number(editing.revision || 1) + 1} is live; the rule stays enabled.`);
      else onToast(editing.id && editing.enabled ? 'Rule saved and enabled' : 'Draft rule saved', 'success');
      setEditing(null);
      await load();
    } catch (error: any) {
      if (editing.id && isStaleConflict(error)) {
        await refreshAfterConflict(editing.id, true);
        return;
      }
      onToast('Failed to save rule', 'danger', error?.body?.message || error.message);
    } finally {
      setSaving(false);
    }
  };

  const doDelete = async () => {
    if (!confirmDelete || !canAdminister) return;
    try {
      await apiService.deleteRule(confirmDelete.id, concurrencyOf(confirmDelete));
      onToast('Rule deleted', 'success');
      setConfirmDelete(null);
      await load();
    } catch (error: any) {
      if (isConflict(error)) {
        setConfirmDelete(null);
        await refreshAfterConflict(confirmDelete.id, false);
        return;
      }
      onToast('Failed to delete rule', 'danger', error?.body?.message || error.message);
    }
  };

  const rollback = async (targetRevision: number) => {
    if (!editing?.id || !canAdminister) return;
    try {
      setRollingBack(targetRevision);
      const updated = await apiService.rollbackRule(
        editing.id,
        targetRevision,
        concurrencyOf(editing as CorrelationRule)
      );
      setEditing(normalizeForEdit(updated));
      setPreview(null);
      setPreviewFingerprint(null);
      await load();
      await loadRevisions(updated.id);
      onToast(`Rolled back to revision ${targetRevision}`, 'success');
    } catch (error: any) {
      if (isConflict(error)) {
        await refreshAfterConflict(editing.id, true);
        return;
      }
      onToast('Failed to roll back rule', 'danger', error?.body?.message || error.message);
    } finally {
      setRollingBack(null);
    }
  };

  const columns = [
    {
      field: 'enabled',
      name: 'State',
      width: '76px',
      render: (_enabled: boolean, rule: CorrelationRule) => (
        <EuiToolTip content={canAdminister ? (rule.enabled ? 'Disable rule' : 'Open preview before enabling') : ADMIN_HELP}>
          <span>
            <EuiSwitch
              showLabel={false}
              label={`${rule.enabled ? 'Disable' : 'Enable'} ${rule.name}`}
              checked={rule.enabled}
              disabled={!canAdminister}
              onChange={() => toggleEnabled(rule)}
              compressed
            />
          </span>
        </EuiToolTip>
      ),
    },
    { field: 'name', name: 'Rule', sortable: true, render: (name: string, rule: any) => <div className="wamRuleIdentity"><strong>{name}</strong><EuiText size="xs" color="subdued">Revision {rule.revision} · priority {rule.priority ?? 100} / order {rule.sortOrder ?? 0}<br />Owner: {rule.created_by || 'Unavailable'}</EuiText></div> },
    {
      name: 'Trigger',
      render: (rule: CorrelationRule) => {
        const trigger = rule.trigger || ({ type: 'per_alert' } as any);
        const groups = trigger.entityExpression?.groups?.length || 0;
        return trigger.type === 'burst'
          ? `>=${trigger.threshold} in ${trigger.windowMinutes}m · ${groups} entity group${groups === 1 ? '' : 's'}`
          : `Every matching alert · ${groups || 'no'} entity group${groups === 1 ? '' : 's'}`;
      },
    },
    {
      name: 'Actions',
      render: (rule: CorrelationRule) => {
        const actions = rule.actions || ({} as any);
        const taskListName = actions.applyTaskListId ? taskLists.find((taskList) => taskList.id === actions.applyTaskListId)?.name || actions.applyTaskListId : null;
        return [actions.createCase ? `Case (${actions.caseSeverity})` : null, actions.createCase && taskListName ? `Task list: ${taskListName}` : null, actions.setStatus ? `Status: ${statusLabel(actions.setStatus)}` : null, actions.setStatus === 'closed' && actions.disposition ? `Disposition: ${(DISPOSITION_LABELS as Record<string, string>)[actions.disposition] || actions.disposition}` : null, actions.assignTo ? `Assign: ${actions.assignTo}` : null, actions.notify?.channelIds?.length ? `Notify: ${actions.notify.channelIds.length} channel${actions.notify.channelIds.length === 1 ? '' : 's'}` : null].filter(Boolean).join(', ') || 'None';
      },
    },
    { field: 'lastFired', name: 'Last fired', render: (value: string | null, rule: CorrelationRule) => value ? `${formatRelative(value)} · ${Number(rule.matchCount || 0).toLocaleString()} matched` : 'Never' },
    {
      name: 'Manage',
      width: '116px',
      render: (rule: CorrelationRule) => (
        <EuiFlexGroup gutterSize="xs" responsive={false}>
          <EuiFlexItem grow={false}>
            <EuiToolTip content={!canAdminister ? ADMIN_HELP : rule.enabled ? 'Run on existing records…' : 'Enable the rule to run it on existing records'}><span><EuiButtonIcon iconType="play" aria-label={`Run ${rule.name} on existing records`} data-test-subj={`wamRuleBackfill-${rule.id}`} disabled={!canAdminister || !rule.enabled} onClick={() => openBackfill(rule)} /></span></EuiToolTip>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiToolTip content={canAdminister ? 'Edit rule' : ADMIN_HELP}><span><EuiButtonIcon iconType="pencil" aria-label={`Edit ${rule.name}`} disabled={!canAdminister} onClick={() => openEditor(rule)} /></span></EuiToolTip>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiToolTip content={canAdminister ? 'Delete rule' : ADMIN_HELP}><span><EuiButtonIcon iconType="trash" color="danger" aria-label={`Delete ${rule.name}`} disabled={!canAdminister} onClick={() => setConfirmDelete(rule)} /></span></EuiToolTip>
          </EuiFlexItem>
        </EuiFlexGroup>
      ),
    },
  ];

  const actions = editing?.actions || ({ createCase: false } as any);
  const trigger = editing?.trigger || ({ type: 'per_alert' } as any);
  const isBurst = trigger.type === 'burst';
  const previewIsCurrent = !!editing && previewFingerprint === fingerprint(editing);
  const editingWasEnabled = !!editing && wasEnabled(editing);
  const firedRules = rules.filter((rule) => rule.lastFired).sort((a, b) => String(b.lastFired).localeCompare(String(a.lastFired)));
  const editorStages = editing?.id ? STAGES : STAGES.filter((item) => item.id !== 'history');
  const currentStageIndex = editorStages.findIndex((item) => item.id === stage);
  const automationPaused = automation?.paused === true;
  const expression = trigger.entityExpression || emptyExpression();
  const predicateCount = expression.groups.reduce((count, group) => count + group.predicates.length, 0);
  const currentErrors = editing ? ruleErrors(editing) : [];
  const expressionSummary = expression.groups.length ? expression.groups.map((group) => `(${group.predicates.map((predicate) => {
    const value = predicate.operator === 'exists' ? 'is present' : `equals "${normalizedPredicateValue(predicate) || '...'}"`;
    return `${ENTITY_LABEL[predicate.entity]} ${value}`;
  }).join(' AND ') || 'add a predicate'})`).join(' OR ') : 'Any entity values (no trigger predicates)';

  const matchField = (label: string, key: 'ruleGroups' | 'ruleIds' | 'agentNames', modeKey: 'ruleGroupsMode' | 'ruleIdsMode' | 'agentNamesMode', placeholder: string) => (
    <EuiFormRow label={label} fullWidth labelAppend={<ModeToggle idPrefix={key} value={(editing?.match?.[modeKey] as MatchMode) || 'any'} isBurst={isBurst} onChange={(mode) => updateMatch({ [modeKey]: mode } as any)} />}>
      <EuiComboBox
        fullWidth
        placeholder={placeholder}
        selectedOptions={toOpts(editing?.match?.[key])}
        onChange={(selected) => updateMatch({ [key]: selected.map((option) => option.label) } as any)}
        onCreateOption={(value) => updateMatch({ [key]: [...(editing?.match?.[key] || []), value] } as any)}
      />
    </EuiFormRow>
  );

  return (
    <div className="wamSettingsPage wamAutomationRules" data-test-subj="wamAutomationRules">
      <SettingsPageHeader
        title="Automation rules"
        description="Rules evaluate incoming alerts in match, trigger, and action stages. New rules remain draft until an administrator previews the current definition and explicitly enables it."
        actions={
          <EuiToolTip content={canAdminister ? 'Create a disabled draft rule' : ADMIN_HELP}>
            <span><EuiButton size="s" iconType="plusInCircle" fill disabled={!canAdminister} onClick={() => openEditor()}>New rule</EuiButton></span>
          </EuiToolTip>
        }
      />
      {!capabilitiesLoaded || !canAdminister ? (
        <>
          <EuiCallOut
            size="s"
            color="primary"
            iconType="lock"
            title={capabilitiesLoaded ? 'Automation rules are read only for your role' : 'Checking automation permissions'}
          >
            {capabilitiesLoaded && <p>{ADMIN_HELP} Rules and runtime state remain visible, but the editor, preview and every rule change are locked.{canOperate ? '' : ` ${OPERATE_HELP}`} <EuiLink href={ADMIN_DOCS} target="_blank" external>Manage Wazuh users and roles</EuiLink>.</p>}
          </EuiCallOut>
          <EuiSpacer size="m" />
        </>
      ) : null}

      <EuiPanel hasBorder hasShadow={false} paddingSize="m" className="wamAutomationHealth">
        <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s" wrap>
          <EuiFlexItem grow={false}><EuiTitle size="xs"><h4>Automation runtime</h4></EuiTitle></EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiToolTip content={automationPaused ? 'The automation queue is paused. Enabled rules remain enabled, but queued ingestion-time work waits.' : 'Queue processing is running. Individual disabled rules still do not receive new work.'}>
              <EuiBadge color={automationError ? 'warning' : automationPaused ? 'warning' : 'success'}>{automationError ? 'Health unavailable' : automationPaused ? 'Queue paused' : 'Queue running'}</EuiBadge>
            </EuiToolTip>
          </EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={() => { loadAutomationHealth(); loadDlqPage(dlqPage, dlqCursors[dlqPage]); }} isLoading={automationLoading || dlqLoading}>Refresh runtime</EuiButton></EuiFlexItem>
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        {automationError ? <EuiCallOut size="s" color="warning" title="Automation health could not be loaded">{automationError}</EuiCallOut> : (
          <EuiFlexGroup gutterSize="s" wrap className="wamAutomationStats">
            <EuiFlexItem><EuiStat titleSize="s" title={automation?.lag ?? '—'} description="Queue lag" /></EuiFlexItem>
            <EuiFlexItem><EuiStat titleSize="s" title={automation?.retries ?? '—'} description="Scheduled retries" titleColor={automation?.retries ? 'warning' : 'default'} /></EuiFlexItem>
            <EuiFlexItem><EuiStat titleSize="s" title={automation?.dlq ?? '—'} description="Dead letters" titleColor={automation?.dlq ? 'danger' : 'success'} /></EuiFlexItem>
            <EuiFlexItem><EuiStat titleSize="s" title={automation?.oldestAgeSeconds == null ? '—' : `${automation.oldestAgeSeconds}s`} description="Oldest queued" /></EuiFlexItem>
          </EuiFlexGroup>
        )}
        {!loading && <EuiText size="xs" color="subdued" className="wamAutomationRuleCounters" data-test-subj="wamAutomationRuleCounters"><p>Rules fired: {firedRules.length ? firedRules.map((rule) => `${rule.name} (${Number(rule.matchCount || 0).toLocaleString()} matched, ${formatRelative(rule.lastFired as string)})`).join(' · ') : 'none yet'}.</p></EuiText>}
        {automation && <EuiText size="xs" color="subdued"><p>Queue states: {Object.keys(automation.states || {}).length ? Object.entries(automation.states).map(([state, count]) => `${state} ${count}`).join(' · ') : 'none'}. Admission is {automation.admissionOpen ? 'open' : 'closed'}; deferred: {automation.deferred.toLocaleString()}. Disabling a rule stops new work for that rule. Pausing the queue preserves enabled rules and delays already-admitted ingestion-time work.</p></EuiText>}
        {automationSettings && (
          <EuiPanel paddingSize="s" hasBorder hasShadow={false} className="wamAutomationSettings">
            <EuiFlexGroup gutterSize="m" alignItems="flexEnd" wrap>
              <EuiFlexItem grow={false}>
                <EuiToolTip content={automationSettings.paused ? 'Resume durable queue processing. This is not a historical replay.' : 'Pause queue processing without disabling individual rules.'}>
                  <span><EuiSwitch label="Process automation queue" checked={!automationSettings.paused} disabled={!canOperate || savingAutomation} onChange={() => saveQueueSettings({ ...automationSettings, paused: !automationSettings.paused })} /></span>
                </EuiToolTip>
              </EuiFlexItem>
              <EuiFlexItem grow={false}><EuiFormRow label="Active backlog cap"><EuiFieldNumber min={1} max={1000000} value={automationSettings.maxBacklog} disabled={!canOperate} onChange={(event) => setAutomationSettings({ ...automationSettings, maxBacklog: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiFormRow label="Deferred cap"><EuiFieldNumber min={1} max={5000000} value={automationSettings.maxDeferred} disabled={!canOperate} onChange={(event) => setAutomationSettings({ ...automationSettings, maxDeferred: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiButton size="s" disabled={!canOperate || !Number.isInteger(automationSettings.maxBacklog) || automationSettings.maxBacklog < 1 || automationSettings.maxBacklog > 1000000 || !Number.isInteger(automationSettings.maxDeferred) || automationSettings.maxDeferred < 1 || automationSettings.maxDeferred > 5000000} isLoading={savingAutomation} onClick={() => saveQueueSettings(automationSettings)}>Save queue settings</EuiButton></EuiFlexItem>
            </EuiFlexGroup>
          </EuiPanel>
        )}
        <EuiSpacer size="s" />
        <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s">
          <EuiFlexItem><EuiTitle size="xxs"><h4>Dead-letter queue</h4></EuiTitle></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">Page {dlqPage + 1}</EuiText></EuiFlexItem>
        </EuiFlexGroup>
        {dlqItems.length > 0 && (
          <EuiBasicTable
            items={dlqItems}
            itemId="id"
            loading={dlqLoading}
            columns={[
              { field: 'event_id', name: 'Event' },
              { field: 'stage', name: 'Stage', render: (value: string) => value || 'Unavailable' },
              { field: 'attempts', name: 'Attempts', render: (value: number) => value == null ? 'Unavailable' : value },
              { field: 'error', name: 'Error', render: (value: AutomationDlqItem['error']) => typeof value === 'string' ? value : value?.message || 'Unavailable' },
              { name: 'Actions', render: (item: AutomationDlqItem) => <EuiFlexGroup gutterSize="xs" responsive={false}><EuiFlexItem grow={false}><EuiToolTip content="Return this ingestion-time event to the durable queue with its captured ruleset snapshot."><span><EuiButton size="s" disabled={!canOperate || mutatingDlq !== null} isLoading={mutatingDlq === item.event_id} onClick={() => retryDlqEvent(item.event_id)}>Retry</EuiButton></span></EuiToolTip></EuiFlexItem><EuiFlexItem grow={false}><EuiToolTip content="Remove this dead letter without executing it. This is not a replay."><span><EuiButton size="s" color="danger" disabled={!canOperate || mutatingDlq !== null} isLoading={mutatingDlq === item.id} onClick={() => resolveDlqEvent(item)}>Resolve</EuiButton></span></EuiToolTip></EuiFlexItem></EuiFlexGroup> },
            ] as any}
          />
        )}
        {!dlqLoading && dlqItems.length === 0 && <EuiText size="s" color="subdued"><p>No dead letters on this page.</p></EuiText>}
        <EuiFlexGroup justifyContent="flexEnd" gutterSize="s" responsive={false}>
          <EuiFlexItem grow={false}><EuiButton size="s" disabled={dlqPage === 0 || dlqLoading} onClick={() => loadDlqPage(dlqPage - 1, dlqCursors[dlqPage - 1])}>Previous</EuiButton></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton size="s" disabled={!dlqNextCursor || dlqLoading} onClick={() => { const cursor = dlqNextCursor || undefined; setDlqCursors((current) => { const next = current.slice(); next[dlqPage + 1] = cursor; return next; }); loadDlqPage(dlqPage + 1, cursor); }}>Next</EuiButton></EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />

      <EuiPanel hasBorder hasShadow={false} paddingSize="m" className="wamAutomationRulesPanel">
        <EuiTitle size="xs"><h4>Rules</h4></EuiTitle>
        <EuiSpacer size="s" />
        {rules.length === 0 && !loading ? (
          <QueueEmptyPrompt
            title="No automation rules yet"
            body="Create a disabled draft, define its scope and supported actions, then preview its exact saved revision before activation."
            headingLevel="h3"
            testSubj="wamRulesEmpty"
            actions={<EuiToolTip content={canAdminister ? 'Create a disabled draft rule' : ADMIN_HELP}><span><EuiButton size="s" fill disabled={!canAdminister} onClick={() => openEditor()}>New rule</EuiButton></span></EuiToolTip>}
          />
        ) : (
          <div style={{ overflowX: 'auto' }}><EuiBasicTable items={rules} itemId="id" columns={columns as any} loading={loading} tableLayout="auto" /></div>
        )}
      </EuiPanel>

      {editing && (
        <EuiFlyout onClose={() => setEditing(null)} size="90vw" aria-labelledby="rule-editor" className="wamRuleFlyout">
          <EuiFlyoutHeader hasBorder>
            <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
              <EuiFlexItem>
                <EuiTitle size="s"><h2 id="rule-editor">{editing.id ? `Edit ${editing.name}` : 'New automation rule'}</h2></EuiTitle>
              </EuiFlexItem>
              <EuiFlexItem grow={false}><EuiBadge color={editing.enabled ? 'success' : 'hollow'}>{editing.enabled ? 'Enabled' : 'Draft'}</EuiBadge></EuiFlexItem>
            </EuiFlexGroup>
          </EuiFlyoutHeader>
          <EuiFlyoutBody>
            <div style={{ overflowX: 'auto' }}>
              <EuiTabs size="s">
                {editorStages.map((item) => <EuiTab key={item.id} isSelected={stage === item.id} onClick={() => setStage(item.id)}>{item.label}</EuiTab>)}
              </EuiTabs>
            </div>
            <EuiSpacer size="l" />

            {stage === 'basics' && (
              <>
                <EuiTitle size="xs"><h3>Basics</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>Name the rule and control activation. New rules are always initialized as disabled drafts.</p></EuiText>
                <EuiSpacer size="m" />
                <EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={editing.name || ''} onChange={(event) => update({ name: event.target.value })} placeholder="Authentication failures per host" /></EuiFormRow>
                <EuiFlexGroup gutterSize="m">
                  <EuiFlexItem><EuiFormRow label="Priority" helpText="Lower priorities run first."><EuiFieldNumber min={0} max={1000} value={editing.priority ?? 100} onChange={(event) => update({ priority: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                  <EuiFlexItem><EuiFormRow label="Sort order" helpText="Breaks ties between rules with the same priority."><EuiFieldNumber min={0} max={1000000} value={editing.sortOrder ?? 0} onChange={(event) => update({ sortOrder: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                </EuiFlexGroup>
                <EuiPanel paddingSize="m" hasBorder hasShadow={false}>
                  <EuiSwitch
                    label={editing.id ? 'Enabled' : 'Enabled after save'}
                    checked={!!editing.enabled}
                    disabled={!editing.id}
                    onChange={(event) => {
                      // Only the disabled -> enabled transition is preview-gated; an enabled rule can be switched off and back on freely.
                      if (event.target.checked && !editingWasEnabled && !previewIsCurrent) {
                        setStage('preview');
                        onToast('Preview the current definition before enabling', 'primary');
                        return;
                      }
                      update({ enabled: event.target.checked });
                    }}
                  />
                  <EuiText size="xs" color="subdued"><p>{!editing.id ? 'New rules are always saved as disabled drafts. Reopen the saved rule to enable it after preview.' : editingWasEnabled ? 'This rule is enabled; switch it off to disable it on save. Entity groups can only change while it is disabled.' : 'Activation is blocked until a successful preview matches the current material definition.'}</p></EuiText>
                </EuiPanel>
              </>
            )}

            {stage === 'match' && (
              <>
                <EuiTitle size="xs"><h3>Match</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>All populated condition groups must match. Within a group, Any or All controls listed values.</p></EuiText>
                <EuiSpacer size="m" />
                {matchField('Rule groups', 'ruleGroups', 'ruleGroupsMode', 'e.g. authentication_failed, pam')}
                {matchField('Rule IDs', 'ruleIds', 'ruleIdsMode', 'e.g. 5710, 5716')}
                {matchField('Agents', 'agentNames', 'agentNamesMode', 'Any agent')}
                {labelSeverity ? (
                  <EuiFormRow label="Minimum severity" helpText="Findings at or above this severity match. Any also includes informational findings.">
                    <EuiSelect
                      options={MIN_SEVERITY_OPTIONS}
                      value={editing.match?.minLevel == null ? '' : String(representativeLevel(bandFromLevel(editing.match.minLevel)) ?? '')}
                      onChange={(event) => updateMatch({ minLevel: event.target.value === '' ? undefined : Number(event.target.value) })}
                      aria-label="Minimum severity"
                      data-test-subj="wamRuleMinSeverity"
                    />
                  </EuiFormRow>
                ) : (
                  <EuiFormRow label="Minimum level" helpText="Wazuh rule level, 0 to 16. Leave empty for any level."><EuiFieldNumber min={0} max={16} value={editing.match?.minLevel ?? ''} onChange={(event) => updateMatch({ minLevel: event.target.value === '' ? undefined : Number(event.target.value) })} /></EuiFormRow>
                )}
                <EuiFormRow
                  label="Minimum asset criticality"
                  helpText="Criticality stamped on the alert from Settings > Assets (agent name, glob, group or label). Alerts of agents that match no asset entry never meet a floor."
                >
                  <EuiSelect
                    options={ASSET_CRITICALITY_FLOOR_OPTIONS}
                    value={editing.match?.minAssetCriticality ?? ''}
                    onChange={(event) => updateMatch({ minAssetCriticality: (event.target.value || null) as AssetCriticality | null })}
                    aria-label="Minimum asset criticality"
                    data-test-subj="wamRuleMinAssetCriticality"
                  />
                </EuiFormRow>
                <EuiFormRow
                  label="Enrichment verdict"
                  fullWidth
                  isInvalid={isBurst && !!editing.match?.enrichmentVerdicts?.length}
                  error={isBurst && editing.match?.enrichmentVerdicts?.length ? 'Only every-matching-alert triggers support this condition. Clear it or change the trigger.' : undefined}
                  helpText="The record's worst verdict (stored lookups or a native threat-intel match) must be one of these. A record that has no verdict when it arrives is evaluated once, when a lookup stores one. Not available for correlated bursts."
                >
                  <EuiComboBox
                    fullWidth
                    placeholder="Any verdict, or none"
                    options={VERDICT_OPTIONS}
                    selectedOptions={toOpts(editing.match?.enrichmentVerdicts || undefined)}
                    isDisabled={isBurst && !editing.match?.enrichmentVerdicts?.length}
                    onChange={(selected) => updateMatch({ enrichmentVerdicts: selected.length ? (selected.map((option) => option.label) as EnrichmentVerdict[]) : null })}
                    aria-label="Enrichment verdict"
                    data-test-subj="wamRuleEnrichmentVerdicts"
                  />
                </EuiFormRow>
                {!!editing.match?.enrichmentVerdicts?.length && autoEnrichmentEnabled === false && (
                  <>
                    <EuiCallOut size="s" color="warning" iconType="alert" title="Automatic enrichment is off" data-test-subj="wamRuleVerdictAutoOff">Only records an analyst looks up by hand, or that arrive with a native verdict, can match. Turn on automatic enrichment under Settings &gt; Enrichment to look up new records as they arrive.</EuiCallOut>
                    <EuiSpacer size="m" />
                  </>
                )}
                {!isBurst && <EuiCallOut size="s" color="primary" iconType="iInCircle" title="All-of is disabled for per-alert triggers">All-of means co-occurrence on the same entity within a burst window. Live per-alert evaluation behaves as Any, so the editor does not offer a misleading All selection.</EuiCallOut>}
                {isMatchAll(editing) && (
                  <>
                    <EuiSpacer size="m" />
                     <EuiCallOut size="s" color="warning" iconType="alert" title="This definition matches every alert"><EuiCheckbox id="match-all-ack" label="I understand this rule has no match restrictions" checked={editing.safety?.acknowledgeMatchAll === true} onChange={(event) => updateSafety({ acknowledgeMatchAll: event.target.checked })} /></EuiCallOut>
                  </>
                )}
                <EuiSpacer size="m" />
                <EuiCallOut size="s" color="primary" title="Estimated breadth unavailable">Use Preview for a bounded 24-hour simulation of the exact saved revision.</EuiCallOut>
              </>
            )}

            {stage === 'trigger' && (
              <>
                <EuiTitle size="xs"><h3>Trigger</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>Predicates are explicitly ANDed inside each card. Cards are ORed. At most five cards and five predicates total are allowed.</p></EuiText>
                <EuiSpacer size="m" />
                <EuiButtonGroup
                  legend="Trigger type"
                  idSelected={isBurst ? 'trigger-burst' : 'trigger-per-alert'}
                  options={[{ id: 'trigger-per-alert', label: 'Every matching alert' }, { id: 'trigger-burst', label: 'Correlated burst' }]}
                  onChange={(id) => {
                    if (id === 'trigger-burst') updateTrigger({
                      type: 'burst', threshold: trigger.threshold || 3, windowMinutes: trigger.windowMinutes || 10,
                      cooldown: { durationMinutes: trigger.cooldown?.durationMinutes || 10 },
                      rearm: { type: 'after_quiet_period', quietPeriodMinutes: trigger.rearm?.quietPeriodMinutes || 10 },
                    });
                    else {
                      updateTrigger({ type: 'per_alert', threshold: undefined, windowMinutes: undefined, cooldown: { durationMinutes: 0 }, rearm: { type: 'immediate', quietPeriodMinutes: 0 } });
                      updateMatch({ ruleGroupsMode: 'any', ruleIdsMode: 'any', agentNamesMode: 'any' });
                    }
                  }}
                />
                <EuiSpacer size="l" />
                <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s">
                  <EuiFlexItem><EuiTitle size="xxs"><h4>Entity expression</h4></EuiTitle><EuiText size="xs" color="subdued">{expression.groups.length}/{MAX_ENTITY_GROUPS} OR groups; {predicateCount}/{MAX_ENTITY_PREDICATES} predicates</EuiText></EuiFlexItem>
                  <EuiFlexItem grow={false}><EuiButton size="s" iconType="plusInCircle" disabled={expression.groups.length >= MAX_ENTITY_GROUPS || predicateCount >= MAX_ENTITY_PREDICATES} onClick={addEntityGroup}>Add OR group</EuiButton></EuiFlexItem>
                </EuiFlexGroup>
                <EuiSpacer size="s" />
                {expression.groups.map((group, groupIndex) => (
                  <React.Fragment key={group.id}>
                    {groupIndex > 0 && <div className="wamRuleOperator"><EuiBadge color="accent">OR</EuiBadge></div>}
                    <EuiPanel hasBorder hasShadow={false} paddingSize="m" className="wamEntityGroup">
                      <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s">
                        <EuiFlexItem><EuiTitle size="xxs"><h4>Group {groupIndex + 1}: all predicates must match (AND)</h4></EuiTitle></EuiFlexItem>
                        <EuiFlexItem grow={false}><EuiButtonIcon iconType="trash" color="danger" aria-label={`Remove group ${groupIndex + 1}`} onClick={() => removeEntityGroup(group.id)} /></EuiFlexItem>
                      </EuiFlexGroup>
                      {group.predicates.map((predicate, predicateIndex) => (
                        <React.Fragment key={predicate.id}>
                          {predicateIndex > 0 && <div className="wamRuleOperator"><EuiBadge color="hollow">AND</EuiBadge></div>}
                          <EuiFlexGroup gutterSize="s" alignItems="flexEnd" className="wamPredicateRow">
                            <EuiFlexItem><EuiFormRow label="Entity"><EuiSelect fullWidth options={ENTITY_OPTIONS} value={predicate.entity} onChange={(event) => updatePredicate(group.id, predicate.id, { entity: event.target.value as CorrelationEntity })} /></EuiFormRow></EuiFlexItem>
                            <EuiFlexItem><EuiFormRow label="Operator"><EuiSelect fullWidth options={[{ value: 'equals', text: 'Equals' }, { value: 'exists', text: 'Is present' }]} value={predicate.operator} onChange={(event) => updatePredicate(group.id, predicate.id, { operator: event.target.value as any, ...(event.target.value === 'exists' ? { value: undefined } : {}) })} /></EuiFormRow></EuiFlexItem>
                            <EuiFlexItem grow={2}><EuiFormRow label="Value" helpText={predicate.operator === 'equals' ? 'Required. Normalized before matching and identity-key construction.' : 'No value required. The observed entity value becomes the identity; missing fields do not match.'}><EuiFieldText fullWidth disabled={predicate.operator === 'exists'} value={predicate.value || ''} placeholder={predicate.entity === 'dstport' ? '22' : 'Required value'} onChange={(event) => updatePredicate(group.id, predicate.id, { value: event.target.value })} /></EuiFormRow></EuiFlexItem>
                            <EuiFlexItem grow={false}><EuiButtonIcon iconType="cross" aria-label={`Remove predicate ${predicateIndex + 1}`} onClick={() => removePredicate(group.id, predicate.id)} /></EuiFlexItem>
                          </EuiFlexGroup>
                        </React.Fragment>
                      ))}
                      <EuiSpacer size="s" />
                      <EuiButton size="s" iconType="plusInCircle" disabled={predicateCount >= MAX_ENTITY_PREDICATES} onClick={() => addPredicate(group.id)}>Add AND predicate</EuiButton>
                    </EuiPanel>
                  </React.Fragment>
                ))}
                {!expression.groups.length && <EuiCallOut size="s" color="primary" title="No entity predicates">Every alert that passes Match qualifies. Add an OR group to require normalized entity values. Agent restrictions belong on Match; Agent may still be referenced here when it is part of the correlation identity.</EuiCallOut>}
                <EuiSpacer size="m" />
                <EuiPanel color="subdued" paddingSize="m" hasShadow={false} className="wamRuleSummary"><EuiText size="s"><strong>Reads as:</strong> {expressionSummary}</EuiText></EuiPanel>
                <EuiSpacer size="s" />
                <EuiToolTip content="IP addresses are canonicalized, ports are numeric (0-65535), and users/processes are lowercased. An absent entity never becomes an 'unknown' bucket. If multiple OR groups match one alert, actions run once while all matching-group provenance is retained."><span className="wamHelpText">Normalization, missing values, and provenance</span></EuiToolTip>
                {expressionErrors(editing).map((error) => <EuiCallOut key={error} size="s" color="danger" iconType="alert" title={error} />)}
                {isBurst && (
                  <>
                    <EuiSpacer size="l" />
                    <EuiFlexGroup gutterSize="m">
                      <EuiFlexItem><EuiFormRow label="Threshold"><EuiFieldNumber min={2} max={1000} value={trigger.threshold} onChange={(event) => updateTrigger({ threshold: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                      <EuiFlexItem><EuiFormRow label="Window (minutes)"><EuiFieldNumber min={1} max={1440} value={trigger.windowMinutes} onChange={(event) => updateTrigger({ windowMinutes: Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                    </EuiFlexGroup>
                    <EuiFormRow label="Case routing" helpText="Applies only when the case action is selected."><EuiSelect fullWidth options={[
                      { value: 'separate_by_group', text: 'Separate by entity group (recommended)' },
                      { value: 'consolidate_overlapping', text: 'Consolidate overlapping bursts' },
                      { value: 'one_per_rule', text: 'One active case per rule (advanced)' },
                    ]} value={trigger.routing || 'separate_by_group'} onChange={(event) => updateTrigger({ routing: event.target.value as any })} /></EuiFormRow>
                    {trigger.routing === 'one_per_rule' && <EuiCallOut size="s" color="warning" title="Advanced routing can mix unrelated activity">All entity groups and values update one active rule case, which can grow large and blur incident boundaries.</EuiCallOut>}
                    <EuiSpacer size="m" />
                    <EuiFlexGroup gutterSize="m">
                      <EuiFlexItem><EuiFormRow label="Cooldown (minutes)" helpText="Suppresses repeated firings for the same resolved group/key."><EuiFieldNumber min={1} max={10080} value={trigger.cooldown?.durationMinutes} onChange={(event) => updateTrigger({ cooldown: { durationMinutes: Number(event.target.value) } })} /></EuiFormRow></EuiFlexItem>
                      <EuiFlexItem><EuiFormRow label="Rearm after quiet (minutes)" helpText="A sustained burst stays disarmed until this quiet period passes."><EuiFieldNumber min={1} max={10080} value={trigger.rearm?.quietPeriodMinutes} onChange={(event) => updateTrigger({ rearm: { type: 'after_quiet_period', quietPeriodMinutes: Number(event.target.value) } })} /></EuiFormRow></EuiFlexItem>
                    </EuiFlexGroup>
                    <EuiText size="xs" color="subdued"><p>Threshold and sliding window apply independently to each resolved OR group/key. Cooldown limits repeated firings; quiet-period rearm prevents a sustained burst from repeatedly creating work. Existing active deduplicated cases may still be extended.</p></EuiText>
                  </>
                )}
                {!isBurst && <EuiCallOut size="s" color="primary" title="Immediate per-alert evaluation">There is no threshold, correlation window, cooldown, or quiet-period control. Each newly ingested alert that passes Match and the entity expression runs once.</EuiCallOut>}
              </>
            )}

            {stage === 'actions' && (
              <>
                <EuiTitle size="xs"><h3>Actions</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>Choose at least one action: set status, assign, create a case, or notify channels bound in Settings &gt; Notifications. Actions combine freely.</p></EuiText>
                <EuiSpacer size="m" />
                <EuiFlexGroup gutterSize="m">
                  <EuiFlexItem><EuiFormRow label="Set status" helpText="Applies to every matching alert or the alerts in a firing burst."><EuiSelect fullWidth options={[{ value: '', text: 'No change' }, ...ALERT_STATUSES.map((status) => ({ value: status, text: statusLabel(status) }))]} value={actions.setStatus || ''} onChange={(event) => updateActions({ setStatus: (event.target.value || null) as any })} /></EuiFormRow></EuiFlexItem>
                  {actions.setStatus === 'closed' && (
                    <EuiFlexItem><EuiFormRow label="Disposition" helpText="Recorded on every alert the rule closes (step 2.4)."><EuiSelect fullWidth data-test-subj="wamRuleDisposition" options={[{ value: '', text: 'None' }, ...DISPOSITIONS.map((value) => ({ value, text: DISPOSITION_LABELS[value] }))]} value={actions.disposition || ''} onChange={(event) => updateActions({ disposition: (event.target.value || null) as any })} /></EuiFormRow></EuiFlexItem>
                  )}
                  <EuiFlexItem><EuiFormRow label="Assign to"><EuiSelect fullWidth options={[{ value: '', text: 'No assignment' }, ...analysts.map((analyst) => ({ value: analyst, text: analyst }))]} value={actions.assignTo || ''} onChange={(event) => updateActions({ assignTo: event.target.value || null })} /></EuiFormRow></EuiFlexItem>
                </EuiFlexGroup>
                <EuiSpacer size="s" />
                <RuleNotifyChannels
                  channels={notifyChannels}
                  state={notifyChannelsState}
                  selected={actions.notify?.channelIds || []}
                  onChange={(channelIds) => updateActions({ notify: channelIds.length ? { channelIds } : null })}
                />
                <EuiSpacer size="m" />
                <EuiPanel color={actions.createCase ? 'primary' : 'subdued'} paddingSize="m" hasBorder hasShadow={false}>
                  <EuiSwitch label="Create or update a deduplicated case" checked={!!actions.createCase} onChange={(event) => updateActions({ createCase: event.target.checked, ...(event.target.checked ? {} : { applyTaskListId: null }) })} />
                  <EuiText size="xs" color="subdued"><p>Later alerts with the same rule and normalized entity-group identity extend the active case. Closed or archived cases are not silently reopened.</p></EuiText>
                  {actions.createCase && <><EuiSpacer size="m" /><EuiFlexGroup gutterSize="m"><EuiFlexItem grow={false}><EuiFormRow label="Case severity"><EuiSelect options={CASE_SEVERITIES.map((severity) => ({ value: severity, text: severity.charAt(0).toUpperCase() + severity.slice(1) }))} value={actions.caseSeverity} onChange={(event) => updateActions({ caseSeverity: event.target.value as any })} /></EuiFormRow></EuiFlexItem><EuiFlexItem><EuiFormRow label="Apply task list" helpText={taskLists.length ? 'Its tasks are added when this rule creates a new case; extending an existing case adds nothing.' : 'No task lists defined (Settings > Task lists).'}><EuiSelect fullWidth data-test-subj="wamRuleTaskList" disabled={!taskLists.length && !actions.applyTaskListId} options={[{ value: '', text: 'No task list' }, ...taskLists.map((taskList) => ({ value: taskList.id, text: `${taskList.name}${taskList.enabled ? '' : ' (disabled)'}` })), ...(actions.applyTaskListId && !taskLists.some((taskList) => taskList.id === actions.applyTaskListId) ? [{ value: actions.applyTaskListId, text: `${actions.applyTaskListId} (missing)` }] : [])]} value={actions.applyTaskListId || ''} onChange={(event) => updateActions({ applyTaskListId: event.target.value || null })} /></EuiFormRow></EuiFlexItem></EuiFlexGroup></>}
                </EuiPanel>
                <EuiSpacer size="l" />
                <EuiTitle size="xxs"><h4>Preconditions and processing</h4></EuiTitle>
                <EuiText size="xs" color="subdued"><p>Limit actions to alerts in the expected workflow state, then choose whether lower-priority rules may continue.</p></EuiText>
                <EuiFormRow label="Allowed statuses" helpText="Leave all unchecked to allow every status.">
                  <EuiFlexGroup gutterSize="m" responsive={false} wrap>
                    {ALERT_STATUSES.map((status) => {
                      const selected = editing.preconditions?.statuses || [];
                      return <EuiFlexItem key={status} grow={false}><EuiCheckbox id={`precondition-${status}`} label={statusLabel(status)} checked={selected.includes(status)} onChange={(event) => updatePreconditions({ statuses: event.target.checked ? [...selected, status] : selected.filter((item) => item !== status) })} /></EuiFlexItem>;
                    })}
                  </EuiFlexGroup>
                </EuiFormRow>
                <EuiFlexGroup gutterSize="m">
                  <EuiFlexItem><EuiFormRow label="Assignment precondition"><EuiSelect fullWidth options={[{ value: 'unassigned', text: 'Only unassigned alerts' }, { value: 'any', text: 'Any assignment' }]} value={editing.preconditions?.assignment || 'unassigned'} onChange={(event) => updatePreconditions({ assignment: event.target.value as any })} /></EuiFormRow></EuiFlexItem>
                  <EuiFlexItem><EuiFormRow label="After this rule"><EuiSelect fullWidth options={[{ value: 'continue', text: 'Continue processing' }, { value: 'stop', text: 'Stop processing' }]} value={editing.processingMode || 'continue'} onChange={(event) => update({ processingMode: event.target.value as any })} /></EuiFormRow></EuiFlexItem>
                </EuiFlexGroup>
              </>
            )}

            {stage === 'safety' && (
              <>
                <EuiTitle size="xs"><h3>Safety</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>Bound the work a rule may perform in one run and across a time window.</p></EuiText>
                <EuiSpacer size="m" />
                <EuiFlexGroup gutterSize="m">
                  <EuiFlexItem><EuiFormRow label="Maximum actions per run"><EuiFieldNumber min={1} max={10000} value={editing.safety?.maxActionsPerRun ?? ''} placeholder="No cap" onChange={(event) => updateSafety({ maxActionsPerRun: event.target.value === '' ? undefined : Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                  <EuiFlexItem><EuiFormRow label="Maximum cases per run"><EuiFieldNumber min={1} max={10000} value={editing.safety?.maxCasesPerRun ?? ''} placeholder="No cap" onChange={(event) => updateSafety({ maxCasesPerRun: event.target.value === '' ? undefined : Number(event.target.value) })} /></EuiFormRow></EuiFlexItem>
                </EuiFlexGroup>
                <EuiPanel paddingSize="m" hasBorder hasShadow={false}>
                  <EuiSwitch label="Rate limit executions" checked={!!editing.safety?.rateLimit} onChange={(event) => updateSafety({ rateLimit: event.target.checked ? { maxExecutions: 100, windowMinutes: 60 } : null as any })} />
                  {editing.safety?.rateLimit && <><EuiSpacer size="m" /><EuiFlexGroup gutterSize="m"><EuiFlexItem><EuiFormRow label="Maximum executions"><EuiFieldNumber min={1} max={100000} value={editing.safety.rateLimit.maxExecutions} onChange={(event) => updateSafety({ rateLimit: { ...editing.safety!.rateLimit!, maxExecutions: Number(event.target.value) } })} /></EuiFormRow></EuiFlexItem><EuiFlexItem><EuiFormRow label="Window (minutes)"><EuiFieldNumber min={1} max={10080} value={editing.safety.rateLimit.windowMinutes} onChange={(event) => updateSafety({ rateLimit: { ...editing.safety!.rateLimit!, windowMinutes: Number(event.target.value) } })} /></EuiFormRow></EuiFlexItem></EuiFlexGroup></>}
                </EuiPanel>
                <EuiSpacer size="m" />
                <EuiCallOut color="primary" iconType="iInCircle" title="Match-all acknowledgment is definition-bound">The acknowledgment is cleared whenever any match condition changes. Match-all rules cannot be previewed or saved until acknowledged again.</EuiCallOut>
              </>
            )}

            {stage === 'preview' && (
              <>
                <EuiTitle size="xs"><h3>Preview and activation</h3></EuiTitle>
                 <EuiText size="s" color="subdued"><p>Save a disabled draft, then run a bounded historical simulation for exact saved revision {editing.revision || '—'}. Preview is read-only: it never mutates historical alerts, cases, queue work, or correlation state.</p></EuiText>
                <EuiSpacer size="m" />
                 <EuiToolTip content={!editing.id ? 'Save the disabled draft first' : canAdminister ? 'Simulate this saved revision over the last 24 hours' : ADMIN_HELP}><span><EuiButton iconType="inspect" onClick={runPreview} isLoading={previewing} disabled={!canAdminister || !editing.id}>Preview last 24 hours</EuiButton></span></EuiToolTip>
                <EuiSpacer size="m" />
                {!preview && <EuiCallOut color="warning" iconType="alert" title="Activation gate not satisfied">A successful preview of this exact definition is required before Enabled can be selected.</EuiCallOut>}
                {preview && !previewIsCurrent && <EuiCallOut color="warning" iconType="alert" title="Preview is stale">The rule changed after this preview. Run it again before activation.</EuiCallOut>}
                {preview && previewIsCurrent && (
                  <EuiCallOut color="success" iconType="check" title={`Preview passed: ${preview.matchingAlerts.toLocaleString()} matching alert${preview.matchingAlerts === 1 ? '' : 's'}`}>
                    <p>Saved revision {editing.revision}; historical interval: last {preview.lookbackHours} hours{preview.triggerType === 'burst' ? `; ${preview.windowMinutes}-minute sliding correlation window` : '; immediate per-alert trigger'}.</p>
                    <p>{preview.triggerType === 'burst' ? `${preview.triggeringEntities.length} resolved groups/keys cross the threshold. ` : ''}{preview.casesCreated ?? preview.wouldOpenCases} cases would be created; {preview.casesExtended || 0} active deduplicated cases would be extended; {preview.statusChanges || 0} status changes, {preview.assignments || 0} assignments and {preview.notifications || 0} notifications are planned{preview.notificationsSkipped ? ` (${preview.notificationsSkipped} notification target${preview.notificationsSkipped === 1 ? '' : 's'} would be skipped: unknown or disabled channel, or notifications disabled)` : ''}.</p>
                    {preview.triggeringEntities.slice(0, 8).map((item) => <EuiBadge key={item.entity} color="hollow" style={{ marginRight: 4 }}>{item.entity} ({item.count})</EuiBadge>)}
                  </EuiCallOut>
                )}
                {preview && previewIsCurrent && preview.enrichmentCondition && (
                  <>
                    <EuiSpacer size="m" />
                    <EuiCallOut size="s" color="primary" iconType="iInCircle" title="Only stored verdicts are counted" data-test-subj="wamRulePreviewVerdictNote">This preview counts records that already carry one of the chosen verdicts ({preview.enrichmentCondition.verdicts.join(', ')}). Records nobody has looked up yet are not counted, although they can match after enrichment.</EuiCallOut>
                  </>
                )}
                <EuiSpacer size="m" />
                 <EuiCallOut size="s" color="primary" title="Bounded simulation">Preview uses the live normalized evaluator and runtime planner, including sliding windows, deduplication/routing, preconditions, conflict policy, and safety/rate caps. {preview ? `${(preview.sampledAlerts || 0).toLocaleString()} of ${(preview.totalAlerts ?? preview.sampledAlerts ?? 0).toLocaleString()} candidate alerts sampled in ${preview.queryTimeMs || 0} ms. ${preview.truncated ? 'Results are truncated and do not represent the complete candidate set.' : 'Results were not truncated.'}` : 'The result reports sampled and total candidates plus truncation explicitly.'}</EuiCallOut>
                {preview && <>
                  <EuiSpacer size="m" />
                  <EuiFlexGroup gutterSize="s" wrap className="wamPreviewStats">
                    <EuiFlexItem><EuiStat titleSize="s" title={preview.matchingAlerts.toLocaleString()} description="Matching alerts" /></EuiFlexItem>
                    <EuiFlexItem><EuiStat titleSize="s" title={(preview.missingEntities || 0).toLocaleString()} description={`Missing entities (${((preview.missingEntityRate || 0) * 100).toFixed(1)}%)`} titleColor={preview.missingEntities ? 'warning' : 'default'} /></EuiFlexItem>
                    <EuiFlexItem><EuiStat titleSize="s" title={(preview.notifications || 0).toLocaleString()} description="Notifications" data-test-subj="wamRulePreviewNotifications" /></EuiFlexItem>
                    <EuiFlexItem><EuiStat titleSize="s" title={(preview.skips || 0).toLocaleString()} description="Precondition/planner skips" /></EuiFlexItem>
                    <EuiFlexItem><EuiStat titleSize="s" title={(preview.skippedBySafety || 0).toLocaleString()} description="Skipped by safety caps" titleColor={preview.skippedBySafety ? 'warning' : 'default'} /></EuiFlexItem>
                    <EuiFlexItem><EuiStat titleSize="s" title={(preview.conflicts || []).length.toLocaleString()} description="Conflicts" titleColor={preview.conflicts?.length ? 'warning' : 'default'} /></EuiFlexItem>
                  </EuiFlexGroup>
                  {preview.rateLimited && <EuiCallOut size="s" color="warning" title="Rate cap reached">Some otherwise eligible executions are omitted by the configured rate limit.</EuiCallOut>}
                  {!!preview.conflicts?.length && <EuiCallOut size="s" color="warning" title="Representative conflicts"><EuiCodeBlock language="json" fontSize="s" paddingSize="s" overflowHeight={180} transparentBackground>{JSON.stringify(preview.conflicts.slice(0, 5), null, 2)}</EuiCodeBlock></EuiCallOut>}
                  <EuiSpacer size="m" />
                  <EuiTitle size="xxs"><h4>Representative alerts</h4></EuiTitle>
                  {preview.representativeAlerts?.length ? <div className="wamRepresentativeAlerts">{preview.representativeAlerts.map((alert) => <EuiBadge key={alert.id} color="hollow">{alert.id} · {alert.timestamp || 'timestamp unavailable'}</EuiBadge>)}</div> : <EuiText size="xs" color="subdued"><p>No representative alerts were returned.</p></EuiText>}
                  <EuiText size="xs" color="subdued"><p>Case routing effect: {trigger.routing === 'separate_by_group' ? 'independent active cases per entity group and normalized tuple (recommended)' : trigger.routing === 'consolidate_overlapping' ? 'only bursts with overlapping alert sets in this window are consolidated' : 'all bursts update one active rule case; unrelated activity may mix'}. Preview samples are illustrative; deterministic provenance retains every matching group even when an alert satisfies more than one.</p></EuiText>
                </>}
                <EuiSpacer size="m" />
                <EuiPanel paddingSize="m" hasBorder hasShadow={false}>
                  <EuiSwitch label="Enable after save" checked={!!editing.enabled} disabled={!editing.id || (!editingWasEnabled && !previewIsCurrent)} onChange={(event) => update({ enabled: event.target.checked })} />
                  <EuiText size="xs" color="subdued"><p>{!editing.id ? 'Step 1: save the first disabled draft. Step 2: reopen it and preview its exact saved revision. Step 3: review impact, select Enable after save, then save.' : editingWasEnabled ? 'This rule is enabled: edits save as a new revision without a preview (entity groups still need the rule disabled first). Switch this off to disable it on save.' : previewIsCurrent ? 'The exact saved revision passed preview. Review impact, select this switch, then use Save and enable.' : 'Save any edits first, then preview the exact saved revision to unlock activation.'}</p></EuiText>
                </EuiPanel>
              </>
            )}

            {stage === 'history' && editing.id && (
              <>
                <EuiTitle size="xs"><h3>Revision history</h3></EuiTitle>
                <EuiText size="s" color="subdued"><p>Rollback creates a new revision from the selected snapshot; it does not erase history.</p></EuiText>
                <EuiSpacer size="m" />
                <EuiBasicTable
                  items={revisions}
                  loading={revisionsLoading}
                  itemId="revision"
                  columns={[
                    { field: 'revision', name: 'Revision' },
                    { field: 'change_type', name: 'Change' },
                    { field: 'changed_by', name: 'Changed by' },
                    { field: 'changed_at', name: 'Changed', render: (value: string) => formatRelative(value) },
                    { name: 'Action', render: (item: CorrelationRuleRevision) => <EuiButton size="s" disabled={!canAdminister || item.revision === editing.revision || rollingBack !== null} isLoading={rollingBack === item.revision} onClick={() => setConfirmRollback(item.revision)}>Rollback</EuiButton> },
                  ] as any}
                />
              </>
            )}
          </EuiFlyoutBody>
          <EuiFlyoutFooter>
            <EuiFlexGroup justifyContent="spaceBetween" alignItems="center" responsive={false}>
              <EuiFlexItem grow={false}><EuiButton onClick={() => setEditing(null)}>Cancel</EuiButton></EuiFlexItem>
              <EuiFlexItem grow={false}>
                <EuiFlexGroup gutterSize="s" responsive={false}>
                   {currentStageIndex > 0 && <EuiFlexItem grow={false}><EuiButton onClick={() => setStage(editorStages[currentStageIndex - 1].id)}>Back</EuiButton></EuiFlexItem>}
                    {currentStageIndex < editorStages.length - 1 ? <EuiFlexItem grow={false}><EuiButton fill onClick={() => setStage(editorStages[currentStageIndex + 1].id)}>Next</EuiButton></EuiFlexItem> : <EuiFlexItem grow={false}><EuiToolTip content={currentErrors[0] || (canAdminister ? 'Persist this definition' : ADMIN_HELP)}><span><EuiButton fill onClick={save} isLoading={saving} disabled={!canAdminister || currentErrors.length > 0}>Save {editing.enabled ? (editingWasEnabled ? 'changes' : 'and enable') : 'draft'}</EuiButton></span></EuiToolTip></EuiFlexItem>}
                </EuiFlexGroup>
              </EuiFlexItem>
            </EuiFlexGroup>
          </EuiFlyoutFooter>
        </EuiFlyout>
      )}

      {confirmDelete && canAdminister && (
        <EuiConfirmModal title={`Delete "${confirmDelete.name}"?`} onCancel={() => setConfirmDelete(null)} onConfirm={doDelete} cancelButtonText="Cancel" confirmButtonText="Delete" buttonColor="danger">
          <p>Existing cases are kept. New alerts will no longer be acted on by this rule.</p>
        </EuiConfirmModal>
      )}

      {backfillRule && canAdminister && (() => {
        const run = backfillStatus?.run || null;
        const active = backfillActive(run);
        const gate = backfillStatus?.precondition;
        const estimate = backfillStatus?.previewEstimate;
        return (
          <EuiConfirmModal
            title={`Run "${backfillRule.name}" on existing records`}
            onCancel={closeBackfill}
            onConfirm={startBackfill}
            cancelButtonText="Close"
            confirmButtonText={active ? 'Running…' : 'Run on existing records'}
            confirmButtonDisabled={!backfillStatus || active || backfillStarting || gate?.allowed !== true}
            data-test-subj="wamRuleBackfillModal"
          >
            <EuiText size="s">
              <p>The rule is evaluated over records that are already in the queue, oldest first, and acts on the ones that match: the same actions, audit entries, case routing, notifications and safety caps as for new records.</p>
              <p>A record the rule has already evaluated is never acted on twice, so a run can be repeated. Only this rule runs; other rules, their priority and stop settings are not replayed. Burst windows and cooldowns follow event time. The current status and assignee of each record decide whether its preconditions pass.</p>
            </EuiText>
            <EuiSpacer size="m" />
            <EuiFormRow label="Records from" helpText="At most 2,000 matching records per run. A longer window reports when it was cut short.">
              <EuiSelect
                options={BACKFILL_WINDOW_OPTIONS}
                value={String(backfillHours)}
                disabled={active || backfillStarting}
                onChange={(event) => setBackfillHours(Number(event.target.value))}
                aria-label="Records from"
                data-test-subj="wamRuleBackfillWindow"
              />
            </EuiFormRow>
            {estimate && (
              <EuiText size="xs" color="subdued"><p>The last preview matched {estimate.matchingAlerts.toLocaleString()} record{estimate.matchingAlerts === 1 ? '' : 's'} in {estimate.lookbackHours} hours{estimate.truncated ? ' (sample cut short)' : ''}.</p></EuiText>
            )}
            {gate && !gate.allowed && (
              <>
                <EuiSpacer size="s" />
                <EuiCallOut size="s" color="warning" iconType="alert" title="This rule cannot be run yet" data-test-subj="wamRuleBackfillBlocked">{gate.reason}</EuiCallOut>
              </>
            )}
            {backfillError && (
              <>
                <EuiSpacer size="s" />
                <EuiCallOut size="s" color="danger" iconType="alert" title="Request failed">{backfillError}</EuiCallOut>
              </>
            )}
            {run && (
              <>
                <EuiSpacer size="m" />
                <EuiCallOut
                  size="s"
                  color={run.state === 'failed' ? 'danger' : run.state === 'done' ? 'success' : 'primary'}
                  iconType={run.state === 'done' ? 'check' : run.state === 'failed' ? 'alert' : 'clock'}
                  title={run.state === 'queued' ? 'Run queued' : run.state === 'running' ? 'Run in progress' : run.state === 'done' ? 'Last run finished' : 'Last run stopped early'}
                  data-test-subj="wamRuleBackfillRun"
                >
                  <p>Revision {run.ruleRevision}, last {run.hours} hour{run.hours === 1 ? '' : 's'}, requested by {run.requestedBy} {formatRelative(run.requestedAt)}{run.finishedAt ? `, finished ${formatRelative(run.finishedAt)}` : ''}.</p>
                  <p>{run.counts.matched.toLocaleString()} matched and queued, {run.counts.processed.toLocaleString()} processed{active ? '' : `: ${run.counts.acted.toLocaleString()} acted on, ${run.counts.skipped.toLocaleString()} skipped`}{run.counts.failed ? `, ${run.counts.failed.toLocaleString()} failed` : ''}{run.counts.alreadyQueued ? `; ${run.counts.alreadyQueued.toLocaleString()} were queued by an earlier run of this revision` : ''}.</p>
                  {run.truncated && <p>The window held more matching records than the cap of {run.maxRecords.toLocaleString()}. The oldest were processed; run a shorter window for the rest.</p>}
                  {run.waiting && <p>{run.waiting}</p>}
                  {run.error && <p>{run.error}</p>}
                </EuiCallOut>
              </>
            )}
          </EuiConfirmModal>
        );
      })()}

      {confirmRollback !== null && editing?.id && canAdminister && (
        <EuiConfirmModal title={`Roll back to revision ${confirmRollback}?`} onCancel={() => setConfirmRollback(null)} onConfirm={() => { const revision = confirmRollback; setConfirmRollback(null); rollback(revision); }} cancelButtonText="Cancel" confirmButtonText="Roll back" buttonColor="danger">
          <p>The selected snapshot will become a new revision. Review and preview the restored definition before leaving it enabled.</p>
        </EuiConfirmModal>
      )}
    </div>
  );
};
