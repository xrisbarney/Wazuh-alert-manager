import { META_INDEX } from '../../common/constants';
import {
  ACCESS_DEFAULT_MODES,
  ACCESS_POLICY_CACHE_TTL_MS,
  ACCESS_POLICY_DOC_ID,
  ACCESS_POLICY_MAX_ROLES,
  AccessPolicy,
  CapabilityId,
  DEFAULT_ACCESS_POLICY,
  accessRoleNameProblem,
  capabilitiesForRoles,
  isCapabilityId,
  sortCapabilities,
} from '../../common/capabilities';
import { assertManagedWriteTarget } from './index_namespace';
import { typedError } from './plugin_settings';
import type { TrustedIdentity } from './identity';

/**
 * Access policy settings document (`access_policy` in META_INDEX): which
 * capabilities each custom OpenSearch Security role holds, and what a user
 * with no listed role may do. The preset roles are fixed in
 * common/capabilities.ts and are never stored.
 *
 * Authorization reads it through `getAccessPolicy` with the INTERNAL user
 * client, so a user cannot evade the policy by lacking read access to the
 * meta index. The validated policy is cached per process for
 * ACCESS_POLICY_CACHE_TTL_MS (30 s); a save refreshes the cache of this
 * process and other dashboard replicas converge within the TTL.
 *
 * Failure handling is fail-closed. A missing document (or meta index) is the
 * default policy, which is today's behaviour. A read that fails for any other
 * reason answers the last policy this process read; with nothing cached it
 * answers a policy without custom roles whose unlisted users get nothing, so
 * an outage can only narrow what the preset roles do not already grant.
 */

function bad(message: string): never {
  throw typedError(message, 400);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function emptyRoles(): Record<string, CapabilityId[]> {
  return {};
}

/** Validate a policy sent by an administrator. Throws a 400 TypedError naming the first problem. */
export function validateAccessPolicy(input: unknown): AccessPolicy {
  if (!isPlainObject(input)) bad('The access policy must be an object.');
  const defaultAccess = input.defaultAccess === undefined ? DEFAULT_ACCESS_POLICY.defaultAccess : input.defaultAccess;
  if (typeof defaultAccess !== 'string' || !(ACCESS_DEFAULT_MODES as readonly string[]).includes(defaultAccess)) {
    bad(`defaultAccess must be one of ${ACCESS_DEFAULT_MODES.join(', ')}.`);
  }
  const rawRoles = input.roles === undefined || input.roles === null ? {} : input.roles;
  if (!isPlainObject(rawRoles)) bad('roles must be an object of role name to capability list.');
  const names = Object.keys(rawRoles);
  if (names.length > ACCESS_POLICY_MAX_ROLES) bad(`At most ${ACCESS_POLICY_MAX_ROLES} custom roles can be configured.`);
  const roles = emptyRoles();
  for (const name of names) {
    const problem = accessRoleNameProblem(name);
    if (problem) bad(`Role "${name.slice(0, 64)}": ${problem}`);
    const list = rawRoles[name];
    if (!Array.isArray(list)) bad(`Role "${name}": capabilities must be a list.`);
    for (const id of list) {
      if (!isCapabilityId(id)) bad(`Role "${name}": unknown capability "${String(id).slice(0, 64)}".`);
    }
    roles[name] = sortCapabilities(list as string[]);
  }
  return { roles, defaultAccess: defaultAccess as AccessPolicy['defaultAccess'] };
}

/**
 * Read a stored document leniently: entries this build does not understand
 * (a capability added by a newer replica, a malformed role) are dropped
 * instead of failing the read, so they can never grant anything.
 */
export function normaliseStoredAccessPolicy(source: unknown): AccessPolicy {
  const input = isPlainObject(source) ? source : {};
  const roles = emptyRoles();
  if (isPlainObject(input.roles)) {
    for (const name of Object.keys(input.roles).slice(0, ACCESS_POLICY_MAX_ROLES)) {
      if (accessRoleNameProblem(name)) continue;
      const list = input.roles[name];
      roles[name] = sortCapabilities(Array.isArray(list) ? list.filter(isCapabilityId) : []);
    }
  }
  const policy: AccessPolicy = {
    roles,
    // An unreadable value narrows rather than widens.
    defaultAccess: input.defaultAccess === undefined || input.defaultAccess === 'analyst' ? 'analyst' : 'readonly',
  };
  if (typeof input.updated_at === 'string') policy.updated_at = input.updated_at;
  if (typeof input.updated_by === 'string') policy.updated_by = input.updated_by;
  return policy;
}

function clonePolicy(policy: AccessPolicy): AccessPolicy {
  return JSON.parse(JSON.stringify(policy));
}

/** The stored policy, or the default when there is no document. Throws on a storage failure. */
export async function loadAccessPolicy(client: any): Promise<AccessPolicy> {
  try {
    const res: any = await client.get({ index: META_INDEX, id: ACCESS_POLICY_DOC_ID });
    return normaliseStoredAccessPolicy(res?.body?._source);
  } catch (e: any) {
    if ((e?.meta?.statusCode || e?.statusCode) === 404) return clonePolicy(DEFAULT_ACCESS_POLICY);
    throw e;
  }
}

/** Validate and store a full replacement of the policy, then refresh this process's cache. */
export async function saveAccessPolicy(client: any, input: unknown, options: { updatedBy: string }): Promise<AccessPolicy> {
  if (!options?.updatedBy) throw new Error('Saving the access policy requires an actor.');
  const next = validateAccessPolicy(input);
  const body: AccessPolicy & { source: string } = {
    ...next,
    updated_at: new Date().toISOString(),
    updated_by: options.updatedBy,
    source: 'workbench',
  };
  await client.index({ index: assertManagedWriteTarget(META_INDEX), id: ACCESS_POLICY_DOC_ID, body, refresh: 'wait_for' });
  const saved = normaliseStoredAccessPolicy(body);
  primeAccessPolicyCache(saved);
  return saved;
}

interface PolicyCache {
  policy: AccessPolicy;
  expiresAt: number;
}

let cache: PolicyCache | null = null;
let inFlight: Promise<AccessPolicy> | null = null;
/** Bumped by every invalidate/prime so a read that overlaps a save cannot install the pre-save document. */
let generation = 0;

export interface AccessPolicyLogger {
  warn?(message: string): void;
}

/** No custom roles, unlisted users get nothing: what authorization uses when the policy cannot be read at all. */
export const UNREADABLE_ACCESS_POLICY: AccessPolicy = Object.freeze({ roles: Object.freeze({}), defaultAccess: 'readonly' }) as AccessPolicy;

/**
 * The cached policy for authorization. Never throws (see the fail-closed note
 * at the top of this file). `client` must be the internal user client.
 */
export async function getAccessPolicy(client: any, logger?: AccessPolicyLogger): Promise<AccessPolicy> {
  if (cache && cache.expiresAt > Date.now()) return cache.policy;
  if (inFlight) return inFlight;
  const startedAt = generation;
  const read = (async () => {
    try {
      if (!client || typeof client.get !== 'function') throw new Error('no internal OpenSearch client is available');
      const policy = await loadAccessPolicy(client);
      if (generation !== startedAt) return cache ? cache.policy : policy;
      cache = { policy, expiresAt: Date.now() + ACCESS_POLICY_CACHE_TTL_MS };
      return policy;
    } catch (e: any) {
      logger?.warn?.(
        `wazuh-alert-manager access: could not read ${ACCESS_POLICY_DOC_ID}, using ${cache ? 'the last policy read' : 'the preset roles only'}: ${e?.message || String(e)}`
      );
      return cache ? cache.policy : UNREADABLE_ACCESS_POLICY;
    }
  })();
  inFlight = read;
  try {
    return await read;
  } finally {
    if (inFlight === read) inFlight = null;
  }
}

/** Drop the process-local cache so the next `getAccessPolicy` re-reads the document. */
export function invalidateAccessPolicyCache(): void {
  cache = null;
  inFlight = null;
  generation += 1;
}

/** Seed the cache (after a save, or in tests) without a read. */
export function primeAccessPolicyCache(policy: AccessPolicy, ttlMs: number = ACCESS_POLICY_CACHE_TTL_MS): void {
  cache = { policy: clonePolicy(policy), expiresAt: Date.now() + ttlMs };
  inFlight = null;
  generation += 1;
}

/** The capabilities `identity` holds under `policy`. An identity the Security plugin did not name matches no role. */
export function resolveCapabilities(identity: TrustedIdentity, policy: AccessPolicy): CapabilityId[] {
  const trusted = identity.source === 'security_plugin';
  return capabilitiesForRoles(trusted ? identity.securityRoles : [], policy, trusted);
}
