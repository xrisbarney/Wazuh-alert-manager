import { createHash } from 'crypto';
import {
  ALERT_STATUSES,
  ASSET_CRITICALITIES,
  CASE_SEVERITIES,
  DISPOSITIONS,
  ENRICHMENT_VERDICTS,
  NOTIFICATION_CHANNEL_ID_PATTERN,
  RULE_NOTIFY_MAX_CHANNELS,
} from '../../common';
import { isAssetCriticality } from './assets/matcher';
import { validateEntityExpression } from './entity_expression';
import { isTaskListId } from './task_lists';
import { CANONICAL_RULE_SCHEMA_VERSION, canonicalizeRuleSchema } from './rule_schema_migration';

export const DEFAULT_RULE_PRIORITY = 100;
export const DEFAULT_RULE_SORT_ORDER = 0;

const DEFINITION_FIELDS = [
  'schemaVersion',
  'name',
  'priority',
  'sortOrder',
  'processingMode',
  'match',
  'trigger',
  'actions',
  'preconditions',
  'safety',
] as const;

export const emptyRuleCounters = () => ({
  matchedAlerts: 0,
  triggeredEntities: 0,
  actionsAttempted: 0,
  actionsSucceeded: 0,
  actionsSkipped: 0,
  actionsConflicted: 0,
  actionsFailed: 0,
  casesCreated: 0,
  casesExtended: 0,
  evidenceLinksWritten: 0,
});

const cleanArray = (value: unknown): string[] | undefined => {
  if (!Array.isArray(value)) return undefined;
  const result = Array.from(new Set(value.map(String).map((item) => item.trim()).filter(Boolean)));
  return result.length ? result : undefined;
};

const mergeObject = (current: any, patch: any, key: string) =>
  patch[key] === undefined ? current[key] : { ...(current[key] || {}), ...(patch[key] || {}) };

/** Merge a partial edit without losing sibling fields in nested rule sections. */
export function mergeRulePatch(current: any, patch: any): any {
  return {
    ...current,
    ...patch,
    match: mergeObject(current, patch, 'match'),
    trigger: {
      ...mergeObject(current, patch, 'trigger'),
      cooldown:
        patch.trigger?.cooldown === undefined
          ? current.trigger?.cooldown
          : { ...(current.trigger?.cooldown || {}), ...(patch.trigger.cooldown || {}) },
      rearm:
        patch.trigger?.rearm === undefined
          ? current.trigger?.rearm
          : { ...(current.trigger?.rearm || {}), ...(patch.trigger.rearm || {}) },
    },
    actions: mergeObject(current, patch, 'actions'),
    preconditions: mergeObject(current, patch, 'preconditions'),
    safety: {
      ...mergeObject(current, patch, 'safety'),
      rateLimit:
        patch.safety?.rateLimit === undefined
          ? current.safety?.rateLimit
          : patch.safety.rateLimit === null
          ? null
          : { ...(current.safety?.rateLimit || {}), ...patch.safety.rateLimit },
    },
  };
}

/**
 * The channel ids of a rule's `notify` action (step 1.4), or an empty list.
 * Tolerates the un-normalised read shape (stored rules are never normalised on
 * read): a missing / null action and a non-array `channelIds` give [].
 */
export function ruleNotifyChannelIds(rule: { actions?: any } | null | undefined): string[] {
  const ids = rule?.actions?.notify?.channelIds;
  if (!Array.isArray(ids)) return [];
  return Array.from(new Set(ids.map((id: unknown) => String(id ?? '').trim()).filter(Boolean)));
}

function normalizeNotifyAction(notify: unknown): { notify?: any } {
  if (notify === undefined || notify === null) return {};
  if (typeof notify !== 'object' || Array.isArray(notify)) return { notify };
  const ids = (notify as any).channelIds;
  if (!Array.isArray(ids)) return { notify: { ...(notify as any) } };
  const channelIds = cleanArray(ids);
  return channelIds ? { notify: { channelIds } } : {};
}

function validateNotifyAction(notify: unknown): string[] {
  if (notify === undefined) return [];
  if (!notify || typeof notify !== 'object' || Array.isArray(notify) || !Array.isArray((notify as any).channelIds)) {
    return ['Notify channels must be an object with a channelIds list.'];
  }
  const ids: unknown[] = (notify as any).channelIds;
  const errors: string[] = [];
  if (ids.length < 1 || ids.length > RULE_NOTIFY_MAX_CHANNELS) {
    errors.push(`Notify channels must name between 1 and ${RULE_NOTIFY_MAX_CHANNELS} channel ids.`);
  }
  const malformed = ids.filter((id) => typeof id !== 'string' || !NOTIFICATION_CHANNEL_ID_PATTERN.test(id));
  if (malformed.length) {
    errors.push(
      `Notify channel id(s) ${malformed.map((id) => JSON.stringify(String(id))).join(', ')} are not valid channel ids (1-64 lowercase letters, digits, "-" or "_").`
    );
  }
  return errors;
}

/** Canonical write representation. This is intentionally never applied on reads. */
export function normalizeRule(input: any): any {
  const legacyActions = input.actions ? {} : { createCase: true, caseSeverity: input.caseSeverity };
  const actions = { ...legacyActions, ...(input.actions || {}) };
  const canonical = canonicalizeRuleSchema(input);
  const trigger = canonical.trigger;
  const match = input.match || {};
  const preconditions = input.preconditions || {};
  const safety = input.safety || {};
  // Enrichment verdicts (v3.1): trimmed and de-duplicated like the other
  // lists. The key is only written when the list is non-empty, so a rule
  // without the condition keeps the fingerprint it had before the field
  // existed (stored preview approvals stay valid).
  const enrichmentVerdicts = cleanArray(match.enrichmentVerdicts);

  return {
    ...canonical,
    name: typeof input.name === 'string' ? input.name.trim() : input.name,
    enabled: input.enabled === true,
    priority: input.priority ?? DEFAULT_RULE_PRIORITY,
    sortOrder: input.sortOrder ?? DEFAULT_RULE_SORT_ORDER,
    processingMode: input.processingMode || 'continue',
    match: {
      ruleGroups: cleanArray(match.ruleGroups),
      ruleGroupsMode: match.ruleGroupsMode || 'any',
      ruleIds: cleanArray(match.ruleIds),
      ruleIdsMode: match.ruleIdsMode || 'any',
      agentNames: cleanArray(match.agentNames),
      agentNamesMode: match.agentNamesMode || 'any',
      ...(match.minLevel == null ? {} : { minLevel: match.minLevel }),
      ...(match.minAssetCriticality == null ? {} : { minAssetCriticality: match.minAssetCriticality }),
      ...(enrichmentVerdicts ? { enrichmentVerdicts } : {}),
    },
    trigger,
    actions: {
      createCase: actions.createCase === true,
      ...(actions.caseSeverity == null ? {} : { caseSeverity: actions.caseSeverity }),
      ...(actions.setStatus == null ? { setStatus: null } : { setStatus: actions.setStatus }),
      // Disposition (step 2.4) only travels with a close: the editor hides the
      // select for any other status, so a stale value is dropped, not refused.
      ...(actions.setStatus === 'closed' && actions.disposition != null && actions.disposition !== ''
        ? { disposition: actions.disposition }
        : {}),
      assignTo: typeof actions.assignTo === 'string' ? actions.assignTo.trim() || null : actions.assignTo ?? null,
      // TaskList applied when the rule creates a new case (step 2.2). An empty
      // string clears it, and so does turning the create case action off (a
      // stale selection must not block the save); anything else is kept
      // verbatim so validation can refuse it.
      ...(actions.applyTaskListId == null || actions.applyTaskListId === '' || actions.createCase !== true
        ? {}
        : { applyTaskListId: typeof actions.applyTaskListId === 'string' ? actions.applyTaskListId.trim() : actions.applyTaskListId }),
      // Notify channels (step 1.4): the ids are trimmed and de-duplicated; an
      // empty selection (the editor cleared the combo box) means no action, so
      // the key is dropped. Any other shape is kept verbatim for validation.
      ...normalizeNotifyAction(actions.notify),
    },
    preconditions: {
      statuses: cleanArray(preconditions.statuses),
      assignment: preconditions.assignment || 'unassigned',
    },
    safety: {
      acknowledgeMatchAll: safety.acknowledgeMatchAll === true,
      ...(safety.maxActionsPerRun == null ? {} : { maxActionsPerRun: safety.maxActionsPerRun }),
      ...(safety.maxCasesPerRun == null ? {} : { maxCasesPerRun: safety.maxCasesPerRun }),
      ...(safety.rateLimit == null ? {} : { rateLimit: { ...safety.rateLimit } }),
    },
  };
}

export interface RuleValidationResult {
  rule: any;
  errors: string[];
}

function canonicalJson(value: any): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Stable identity for material behavior. Activation state and storage metadata are deliberately excluded. */
export function ruleDefinitionFingerprint(input: any): string {
  const normalized = normalizeRule(input);
  const definition: any = {};
  for (const field of DEFINITION_FIELDS) definition[field] = normalized[field];
  return createHash('sha256').update(canonicalJson(definition)).digest('hex');
}

export function normalizeAndValidateRule(input: any): RuleValidationResult {
  const rule = normalizeRule(input);
  const errors: string[] = [];
  const actions = rule.actions;
  const trigger = rule.trigger;
  const match = rule.match;

  if (rule.schemaVersion !== CANONICAL_RULE_SCHEMA_VERSION) errors.push('Rule schema version must be 2.');
  if (!rule.name || rule.name.length > 200) errors.push('Name must contain between 1 and 200 characters.');
  if (!Number.isInteger(rule.priority) || rule.priority < 0 || rule.priority > 1000) {
    errors.push('Priority must be an integer between 0 and 1000.');
  }
  if (!Number.isInteger(rule.sortOrder) || rule.sortOrder < 0 || rule.sortOrder > 1000000) {
    errors.push('Sort order must be an integer between 0 and 1000000.');
  }
  if (!['continue', 'stop'].includes(rule.processingMode)) errors.push('Processing mode must be continue or stop.');
  if (!['per_alert', 'burst'].includes(trigger.type)) errors.push('Trigger type must be per_alert or burst.');
  errors.push(...validateEntityExpression(trigger.entityExpression));
  if (!['separate_by_group', 'consolidate_overlapping', 'one_per_rule'].includes(trigger.routing)) {
    errors.push('Case routing must be separate_by_group, consolidate_overlapping, or one_per_rule.');
  }
  if (!actions.createCase && !actions.setStatus && !actions.assignTo && !actions.notify) {
    errors.push('Select at least one action: create case, set status, assign to an analyst, or notify channels.');
  }
  errors.push(...validateNotifyAction(actions.notify));
  if (trigger.type === 'per_alert' && [match.ruleGroupsMode, match.ruleIdsMode, match.agentNamesMode].includes('all')) {
    errors.push('All match mode is only supported by burst rules.');
  }
  if (trigger.type === 'burst') {
    if (!Number.isInteger(trigger.threshold) || trigger.threshold < 2 || trigger.threshold > 1000) {
      errors.push('The burst trigger threshold must be an integer between 2 and 1000.');
    }
    if (!Number.isInteger(trigger.windowMinutes) || trigger.windowMinutes < 1 || trigger.windowMinutes > 1440) {
      errors.push('The burst trigger window must be an integer between 1 and 1440 minutes.');
    }
  }
  if (actions.createCase && !CASE_SEVERITIES.includes(actions.caseSeverity)) {
    errors.push('The create case action needs a valid case severity.');
  }
  if (actions.setStatus != null && !ALERT_STATUSES.includes(actions.setStatus)) errors.push('Set status is invalid.');
  if (actions.disposition !== undefined && !DISPOSITIONS.includes(actions.disposition)) {
    errors.push('Disposition must be one of true_positive, false_positive, benign, duplicate or undetermined.');
  }
  if (actions.applyTaskListId !== undefined) {
    if (!isTaskListId(actions.applyTaskListId)) {
      errors.push('Apply task list must be a task list id (1-64 letters, digits, "-" or "_").');
    } else if (!actions.createCase) {
      errors.push('Apply task list requires the create case action.');
    }
  }
  if (match.minAssetCriticality != null && !isAssetCriticality(match.minAssetCriticality)) {
    errors.push(`Minimum asset criticality must be one of ${ASSET_CRITICALITIES.join(', ')}.`);
  }
  if (match.enrichmentVerdicts?.length) {
    const unknown = match.enrichmentVerdicts.filter((verdict: string) => !(ENRICHMENT_VERDICTS as readonly string[]).includes(verdict));
    if (unknown.length) errors.push(`Enrichment verdicts must be any of ${ENRICHMENT_VERDICTS.join(', ')}.`);
    // A burst counts records inside an event-time window, but a verdict
    // arrives after the record (a lookup, minutes or days later), so the
    // window would be counted over a moving set. v1 keeps the condition to
    // per-alert triggers, where "evaluate once, when the verdict exists" is exact.
    if (trigger.type === 'burst') errors.push('The enrichment verdict condition is only supported by every-matching-alert triggers.');
  }
  const hasMatch = !!(
    match.enrichmentVerdicts?.length ||
    match.ruleGroups?.length ||
    match.ruleIds?.length ||
    match.agentNames?.length ||
    match.minLevel != null ||
    match.minAssetCriticality != null
  );
  if (!hasMatch && !rule.safety.acknowledgeMatchAll) {
    errors.push('Matching all alerts requires safety.acknowledgeMatchAll=true.');
  }
  if (rule.preconditions.statuses?.some((status: string) => !ALERT_STATUSES.includes(status as any))) {
    errors.push('One or more precondition statuses are invalid.');
  }
  if (!['any', 'unassigned'].includes(rule.preconditions.assignment)) {
    errors.push('Assignment precondition must be any or unassigned.');
  }
  for (const [name, value] of [
    ['Maximum actions per run', rule.safety.maxActionsPerRun],
    ['Maximum cases per run', rule.safety.maxCasesPerRun],
  ] as Array<[string, any]>) {
    if (value != null && (!Number.isInteger(value) || value < 1 || value > 10000)) {
      errors.push(`${name} must be an integer between 1 and 10000.`);
    }
  }
  if (rule.safety.rateLimit) {
    const { maxExecutions, windowMinutes } = rule.safety.rateLimit;
    if (!Number.isInteger(maxExecutions) || maxExecutions < 1 || maxExecutions > 100000) {
      errors.push('Rate limit maxExecutions must be an integer between 1 and 100000.');
    }
    if (!Number.isInteger(windowMinutes) || windowMinutes < 1 || windowMinutes > 10080) {
      errors.push('Rate limit windowMinutes must be an integer between 1 and 10080.');
    }
  }
  const cooldown = trigger.cooldown?.durationMinutes;
  const rearm = trigger.rearm;
  if (trigger.type === 'per_alert') {
    if (cooldown !== 0) errors.push('Every matching alert triggers must use a zero-minute cooldown.');
    if (rearm?.type !== 'immediate' || rearm?.quietPeriodMinutes !== 0) {
      errors.push('Every matching alert triggers must rearm immediately with a zero-minute quiet period.');
    }
  } else {
    if (!Number.isInteger(cooldown) || cooldown < 1 || cooldown > 10080) {
      errors.push('Burst cooldown must be an integer between 1 and 10080 minutes.');
    }
    if (
      rearm?.type !== 'after_quiet_period' ||
      !Number.isInteger(rearm.quietPeriodMinutes) ||
      rearm.quietPeriodMinutes < 1 ||
      rearm.quietPeriodMinutes > 10080
    ) {
      errors.push('Burst rearm must use an after_quiet_period interval between 1 and 10080 minutes.');
    }
  }
  return { rule, errors };
}
