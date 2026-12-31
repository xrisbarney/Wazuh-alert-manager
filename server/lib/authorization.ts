import { RequestHandlerContext, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import { trustedIdentity, TrustedIdentity } from './identity';
import {
  ALL_CAPABILITY_IDS,
  ANALYST_CAPABILITIES,
  CapabilityId,
  ROLE_ALL_ACCESS,
  ROLE_PLUGIN_ADMIN,
  capabilityLabel,
} from '../../common/capabilities';
import { getAccessPolicy, resolveCapabilities } from './access_policy';

// Authorization has two layers.
//
// 1. OpenSearch index permissions: routes act as the signed-in user.
// 2. Plugin capabilities (common/capabilities.ts): every state-changing route,
//    and a few administrative reads, needs a capability. The capabilities of a
//    request are the union over the user's effective OpenSearch Security roles
//    of the fixed presets below plus the custom roles of the access policy
//    document (server/lib/access_policy.ts); a user whose roles match nothing
//    gets the policy's `defaultAccess` set. server/routes/capability_guard.ts
//    enforces this centrally from one route table.
//
// These are OpenSearch Security roles, not usernames or IdP/LDAP group names.
// Wazuh maps internal users, SAML groups and LDAP/AD groups (backend roles) to
// these effective roles. We intentionally evaluate the mapped result returned
// by the Security plugin so deployments do not need plugin-specific mappings.
//
// The presets: `all_access` and `wazuh_alert_manager_admin` hold every
// capability, `wazuh_alert_manager_analyst` the analyst set and
// `wazuh_alert_manager_readonly` none. install.sh creates the three plugin
// roles with the index permissions they need.
const ADMIN_SECURITY_ROLES = new Set([ROLE_ALL_ACCESS, ROLE_PLUGIN_ADMIN]);
// Lifecycle management is deliberately NOT a capability and NOT widened to the
// plugin admin role: it stays a role-name check.
const LIFECYCLE_SECURITY_ROLES = new Set([ROLE_ALL_ACCESS, 'index_management_full_access']);

export const READ_ONLY_MESSAGE =
  'Your role has read-only access to Wazuh alert manager. This action needs an analyst or administrator role.';

/**
 * Role-name check: `all_access` or `wazuh_alert_manager_admin`. Both presets
 * hold every capability, so this is a sufficient (not a necessary) condition
 * for any capability. Authorization decisions go through `requestAccess` /
 * `hasCapability`; this remains as the fallback of `requirePluginAdmin` for a
 * call that did not pass the capability guard.
 */
export function isPluginAdmin(identity: TrustedIdentity): boolean {
  return (
    identity.source === 'security_plugin' &&
    identity.securityRoles.some((role) => ADMIN_SECURITY_ROLES.has(role))
  );
}

export function canManageLifecycle(identity: TrustedIdentity): boolean {
  return (
    identity.source === 'security_plugin' &&
    identity.securityRoles.some((role) => LIFECYCLE_SECURITY_ROLES.has(role))
  );
}

export interface RequestAccess {
  identity: TrustedIdentity;
  capabilities: ReadonlySet<CapabilityId>;
  /** Holds every capability. */
  isAdmin: boolean;
  /** Holds no capability. */
  readOnly: boolean;
}

export function accessFor(identity: TrustedIdentity, capabilities: readonly CapabilityId[]): RequestAccess {
  const held = new Set<CapabilityId>(capabilities);
  return {
    identity,
    capabilities: held,
    isAdmin: ALL_CAPABILITY_IDS.every((id) => held.has(id)),
    readOnly: held.size === 0,
  };
}

function isRequestObject(request: unknown): request is object {
  return typeof request === 'object' && request !== null;
}

// Keyed by the request object: one policy lookup and one resolution per
// request, never shared between requests.
const accessByRequest = new WeakMap<object, Promise<RequestAccess>>();

async function resolveAccess(context: RequestHandlerContext, request: OpenSearchDashboardsRequest): Promise<RequestAccess> {
  const identity = await trustedIdentity(context, request);
  // The INTERNAL user reads the policy: a caller without read access to the
  // meta index is still subject to it.
  const internal = (context as any)?.core?.opensearch?.client?.asInternalUser;
  const logger = (context as any)?.wazuhAlertManager?.logger;
  const policy = await getAccessPolicy(internal, logger);
  return accessFor(identity, resolveCapabilities(identity, policy));
}

/** The identity and capabilities of this request, resolved once per request object. */
export function requestAccess(context: RequestHandlerContext, request: OpenSearchDashboardsRequest): Promise<RequestAccess> {
  if (!isRequestObject(request)) return resolveAccess(context, request);
  let pending = accessByRequest.get(request);
  if (!pending) {
    pending = resolveAccess(context, request);
    accessByRequest.set(request, pending);
  }
  return pending;
}

export async function hasCapability(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest,
  capability: CapabilityId
): Promise<boolean> {
  return (await requestAccess(context, request)).capabilities.has(capability);
}

/** The 403 text for missing capabilities; names their labels so an administrator knows what to grant. */
export function missingCapabilityMessage(missing: readonly CapabilityId[]): string {
  const labels = missing.map((id) => `"${capabilityLabel(id)}"`);
  const list = labels.length > 1 ? `${labels.slice(0, -1).join(', ')} and ${labels[labels.length - 1]}` : labels[0];
  return `This action needs the ${list} ${labels.length > 1 ? 'capabilities' : 'capability'}. An administrator can grant ${labels.length > 1 ? 'them' : 'it'} to one of your roles under Settings > Access.`;
}

export async function requireCapability(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest,
  capability: CapabilityId
): Promise<TrustedIdentity> {
  const access = await requestAccess(context, request);
  if (!access.capabilities.has(capability)) {
    const error: any = new Error(access.readOnly ? READ_ONLY_MESSAGE : missingCapabilityMessage([capability]));
    error.statusCode = 403;
    throw error;
  }
  return access.identity;
}

// Requests the capability guard authorized against an ADMINISTRATIVE
// requirement. Set only by `markGuardAuthorized`, only after the capability
// check of the request's own route passed.
const guardAuthorized = new WeakSet<object>();
const ANALYST_SET: ReadonlySet<string> = new Set<string>(ANALYST_CAPABILITIES);

/**
 * Called by the capability guard after it checked `required` for this request.
 * The request is remembered as authorized for the handler's own
 * `requirePluginAdmin` call only when the requirement contains a capability
 * outside the analyst set: a route gated on an analyst-level capability can
 * never satisfy an administrator check through this marker.
 */
export function markGuardAuthorized(request: unknown, required: readonly CapabilityId[]): void {
  if (!isRequestObject(request)) return;
  if (required.some((id) => !ANALYST_SET.has(id))) guardAuthorized.add(request);
}

/**
 * The administrator check inside a route handler. Behind the capability guard
 * the route's own capability (for example `rules.manage`) IS the administrator
 * permission for that route, so a request the guard authorized passes. A call
 * that did not come through the guard (a handler invoked directly, a route
 * with no administrative capability in the table) falls back to the role-name
 * check, which only the two all-capability presets satisfy.
 */
export async function requirePluginAdmin(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest
): Promise<TrustedIdentity> {
  const identity = await trustedIdentity(context, request);
  if (isRequestObject(request) && guardAuthorized.has(request)) return identity;
  if (!isPluginAdmin(identity)) {
    const error: any = new Error('Administrator permission is required for this operation.');
    error.statusCode = 403;
    throw error;
  }
  return identity;
}

export async function requireLifecycleManager(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest
): Promise<TrustedIdentity> {
  const identity = await trustedIdentity(context, request);
  if (!canManageLifecycle(identity)) {
    const error: any = new Error(
      'Lifecycle management requires the Wazuh/OpenSearch all_access or index_management_full_access role.'
    );
    error.statusCode = 403;
    throw error;
  }
  return identity;
}
