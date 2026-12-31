/**
 * Plugin capabilities: the one list of what a signed-in user may be allowed to
 * do, the groups they are shown in, and the fixed presets.
 *
 * Authorization has two layers. OpenSearch index permissions decide which data
 * a user can read and write (routes act as the signed-in user). On top of
 * that, every state-changing route (and a few administrative reads) needs a
 * capability from this list (see server/routes/capability_guard.ts). An
 * administrator assigns capabilities to OpenSearch Security role names in the
 * access policy (Settings > Access); the four preset roles below are fixed in
 * code so nobody can lock the deployment out of its own settings.
 *
 * Lifecycle management (sync settings, lifecycle policy, rollover, retirement,
 * restore, purge, archived cases, evidence holds) is deliberately NOT a
 * capability: it stays tied to the `all_access` /
 * `index_management_full_access` security roles.
 */

export const CAPABILITY_GROUPS = [
  { id: 'findings', label: 'Findings' },
  { id: 'cases', label: 'Cases' },
  { id: 'intelligence', label: 'Intelligence' },
  { id: 'automation', label: 'Automation' },
  { id: 'settings', label: 'Settings' },
  { id: 'administration', label: 'Administration' },
] as const;

export type CapabilityGroupId = typeof CAPABILITY_GROUPS[number]['id'];

export const CAPABILITIES = [
  {
    id: 'alerts.triage',
    group: 'findings',
    label: 'Triage findings',
    description: 'Change status (except closing), assign, link related records and add findings to a case.',
  },
  {
    id: 'alerts.close',
    group: 'findings',
    label: 'Close findings',
    description: 'Close a finding and set its disposition, one at a time or in bulk.',
  },
  {
    id: 'comments.write',
    group: 'findings',
    label: 'Write comments',
    description: 'Add comments to findings and cases, and delete their own.',
  },
  {
    id: 'cases.create',
    group: 'cases',
    label: 'Create cases',
    description: 'Open a new case, optionally from selected findings.',
  },
  {
    id: 'cases.edit',
    group: 'cases',
    label: 'Edit cases',
    description: 'Change title, description, severity, assignee and status (except closing); link and unlink findings.',
  },
  {
    id: 'cases.close',
    group: 'cases',
    label: 'Close cases',
    description: 'Close a case with a disposition, which also closes its linked findings.',
  },
  {
    id: 'cases.tasks',
    group: 'cases',
    label: 'Manage case tasks',
    description: 'Add, tick, edit and remove their own tasks, and apply a task list to a case.',
  },
  {
    id: 'cases.attachments',
    group: 'cases',
    label: 'Manage case attachments',
    description: 'Add links and files to a case, and remove their own.',
  },
  {
    id: 'enrichment.lookup',
    group: 'intelligence',
    label: 'Run enrichment lookups',
    description: 'Look up or refresh an indicator against the configured threat-intelligence sources.',
  },
  {
    id: 'ai.analyze',
    group: 'intelligence',
    label: 'Run AI analysis',
    description: 'Generate an AI analysis of a finding or a case.',
  },
  {
    id: 'rules.manage',
    group: 'automation',
    label: 'Manage automation rules',
    description: 'Create, edit, preview, enable, roll back and delete rules, and run a rule on existing records.',
  },
  {
    id: 'automation.operate',
    group: 'automation',
    label: 'Operate the automation queue',
    description: 'Pause the queue, change its limits, and retry or resolve dead-letter events.',
  },
  {
    id: 'settings.taskLists',
    group: 'settings',
    label: 'Task lists',
    description: 'Create, edit and delete the reusable task lists.',
  },
  {
    id: 'settings.sla',
    group: 'settings',
    label: 'SLA policy',
    description: 'Change SLA targets and escalations, and recalculate due dates.',
  },
  {
    id: 'settings.notifications',
    group: 'settings',
    label: 'Notifications',
    description: 'Manage channels and bindings, send a test, retry deliveries and see full delivery errors.',
  },
  {
    id: 'settings.enrichment',
    group: 'settings',
    label: 'Enrichment sources',
    description: 'Configure threat-intelligence sources and automatic enrichment, and test a source.',
  },
  {
    id: 'settings.ai',
    group: 'settings',
    label: 'AI provider',
    description: 'Configure the AI provider, model and API key.',
  },
  {
    id: 'settings.assets',
    group: 'settings',
    label: 'Asset criticality',
    description: 'Define asset criticality rules and preview how they match.',
  },
  {
    id: 'settings.reports',
    group: 'settings',
    label: 'Report schedules',
    description: 'Create and edit scheduled reports, and run one now.',
  },
  {
    id: 'content.moderate',
    group: 'administration',
    label: 'Moderate content',
    description: "Delete other people's comments, attachments and tasks.",
  },
  {
    id: 'access.manage',
    group: 'administration',
    label: 'Manage access',
    description: 'Edit this access policy: which role holds which capability.',
  },
  {
    id: 'system.maintain',
    group: 'administration',
    label: 'System maintenance',
    description: 'Run maintenance jobs such as the case evidence backfill, and see internal diagnostics.',
  },
] as const;

export type CapabilityId = typeof CAPABILITIES[number]['id'];

export interface CapabilityDefinition {
  id: CapabilityId;
  group: CapabilityGroupId;
  label: string;
  description: string;
}

export const ALL_CAPABILITY_IDS: readonly CapabilityId[] = CAPABILITIES.map((capability) => capability.id);

const CAPABILITY_ID_SET: ReadonlySet<string> = new Set<string>(ALL_CAPABILITY_IDS);

export function isCapabilityId(value: unknown): value is CapabilityId {
  return typeof value === 'string' && CAPABILITY_ID_SET.has(value);
}

export function capabilityLabel(id: CapabilityId): string {
  return CAPABILITIES.find((capability) => capability.id === id)?.label ?? id;
}

/** `ids` in catalogue order, without duplicates or unknown ids. */
export function sortCapabilities(ids: Iterable<string>): CapabilityId[] {
  const wanted = new Set<string>(ids);
  return ALL_CAPABILITY_IDS.filter((id) => wanted.has(id));
}

export const ROLE_ALL_ACCESS = 'all_access';
export const ROLE_PLUGIN_ADMIN = 'wazuh_alert_manager_admin';
export const ROLE_PLUGIN_ANALYST = 'wazuh_alert_manager_analyst';
export const ROLE_PLUGIN_READ_ONLY = 'wazuh_alert_manager_readonly';

/**
 * Exactly what a signed-in user without an administrator role could do before
 * capabilities existed: every state-changing route that had no administrator
 * or lifecycle check.
 */
export const ANALYST_CAPABILITIES: readonly CapabilityId[] = [
  'alerts.triage',
  'alerts.close',
  'comments.write',
  'cases.create',
  'cases.edit',
  'cases.close',
  'cases.tasks',
  'cases.attachments',
  'enrichment.lookup',
  'ai.analyze',
];

export interface AccessPreset {
  role: string;
  label: string;
  description: string;
  capabilities: readonly CapabilityId[];
}

/** Fixed in code: these roles cannot be edited or removed in the access policy. */
export const ACCESS_PRESETS: readonly AccessPreset[] = [
  {
    role: ROLE_ALL_ACCESS,
    label: 'Cluster administrator',
    description: 'The OpenSearch superuser role. Holds every capability.',
    capabilities: ALL_CAPABILITY_IDS,
  },
  {
    role: ROLE_PLUGIN_ADMIN,
    label: 'Plugin administrator',
    description: 'Holds every capability without cluster-wide rights.',
    capabilities: ALL_CAPABILITY_IDS,
  },
  {
    role: ROLE_PLUGIN_ANALYST,
    label: 'Analyst',
    description: 'Triage, cases, comments, enrichment lookups and AI analysis.',
    capabilities: ANALYST_CAPABILITIES,
  },
  {
    role: ROLE_PLUGIN_READ_ONLY,
    label: 'Read-only',
    description: 'View and export only. Overrides every other role except the two administrator presets.',
    capabilities: [],
  },
];

export const ACCESS_PRESET_ROLES: readonly string[] = ACCESS_PRESETS.map((preset) => preset.role);

export function presetForRole(role: string): AccessPreset | undefined {
  return ACCESS_PRESETS.find((preset) => preset.role === role);
}

export const ACCESS_DEFAULT_MODES = ['analyst', 'readonly'] as const;
export type AccessDefaultMode = typeof ACCESS_DEFAULT_MODES[number];

export const ACCESS_POLICY_DOC_ID = 'access_policy';
export const ACCESS_POLICY_UPDATED_ACTION = 'access_policy_updated';
export const ACCESS_POLICY_MAX_ROLES = 50;
export const ACCESS_POLICY_ROLE_NAME_MAX = 128;
export const ACCESS_POLICY_CACHE_TTL_MS = 30 * 1000;
/**
 * OpenSearch Security role names: letters, digits and `_ - . : @ /` (no
 * whitespace, no wildcards), starting with a letter, digit or underscore.
 */
export const ACCESS_POLICY_ROLE_NAME_PATTERN = /^[A-Za-z0-9_][A-Za-z0-9_.:@/-]*$/;

export interface AccessPolicy {
  /** Custom security role name -> capabilities. Preset roles never appear here. */
  roles: Record<string, CapabilityId[]>;
  /** What a signed-in user whose roles match no preset and no custom role may do. */
  defaultAccess: AccessDefaultMode;
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_ACCESS_POLICY: AccessPolicy = Object.freeze({ roles: Object.freeze({}), defaultAccess: 'analyst' }) as AccessPolicy;

/** Why a role name cannot be a custom role, or `null` when it can. Shared by the server validation and the Access page. */
export function accessRoleNameProblem(name: string): string | null {
  if (!name) return 'Enter a security role name.';
  if (name.length > ACCESS_POLICY_ROLE_NAME_MAX) return `A role name can be at most ${ACCESS_POLICY_ROLE_NAME_MAX} characters.`;
  if (!ACCESS_POLICY_ROLE_NAME_PATTERN.test(name)) {
    return 'A role name may contain letters, digits and _ - . : @ / only, without spaces.';
  }
  if (ACCESS_PRESET_ROLES.includes(name)) return `"${name}" is a preset role; its capabilities are fixed.`;
  if (name === '__proto__' || name === 'constructor' || name === 'prototype') return `"${name}" cannot be used as a role name.`;
  return null;
}

/**
 * The capabilities of a set of security role names under a policy: the union
 * over every matched role (presets and custom roles); when no role matches,
 * the `defaultAccess` set. One exception keeps the meaning the read-only role
 * always had: a user mapped to `wazuh_alert_manager_readonly` holds nothing,
 * whatever else is mapped, unless also mapped to an administrator preset.
 * `trusted` is false for an identity the Security plugin did not name, which
 * can never match a role.
 */
export function capabilitiesForRoles(
  securityRoles: readonly string[],
  policy: AccessPolicy,
  trusted: boolean = true
): CapabilityId[] {
  // The read-only preset is a restriction, not a grant: as before capabilities
  // existed, it wins over everything except the two administrator presets.
  if (
    trusted &&
    securityRoles.includes(ROLE_PLUGIN_READ_ONLY) &&
    !securityRoles.includes(ROLE_ALL_ACCESS) &&
    !securityRoles.includes(ROLE_PLUGIN_ADMIN)
  ) {
    return [];
  }
  const granted = new Set<string>();
  let matched = false;
  if (trusted) {
    for (const role of securityRoles) {
      const preset = presetForRole(role);
      if (preset) {
        matched = true;
        for (const id of preset.capabilities) granted.add(id);
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(policy.roles, role)) {
        matched = true;
        for (const id of policy.roles[role] || []) granted.add(id);
      }
    }
  }
  if (!matched && policy.defaultAccess === 'analyst') {
    for (const id of ANALYST_CAPABILITIES) granted.add(id);
  }
  return sortCapabilities(granted);
}

/** GET/PUT /system/access-policy. */
export interface AccessPolicyResponse {
  policy: AccessPolicy;
  presets: readonly AccessPreset[];
  catalogue: readonly CapabilityDefinition[];
  groups: ReadonlyArray<{ id: CapabilityGroupId; label: string }>;
  limits: { maxRoles: number; roleNameMaxLength: number };
}

/** GET /system/capabilities. */
export interface SystemCapabilitiesResponse {
  /** The capabilities this user holds. */
  capabilities: CapabilityId[];
  /** Holds every capability. */
  isPluginAdmin: boolean;
  /** Holds no capability. */
  readOnly: boolean;
  /** `all_access` or `index_management_full_access`; not a capability. */
  canManageLifecycle: boolean;
  authorizationSource: 'security_plugin' | 'anonymous';
}
