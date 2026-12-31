import { RequestHandlerContext, OpenSearchDashboardsRequest } from '../../../../src/core/server';

export interface TrustedIdentity {
  name: string;
  roles: string[];
  securityRoles: string[];
  backendRoles: string[];
  // 'security_plugin' means the OpenSearch Security plugin named this user and
  // the identity is trustworthy for attribution AND authorisation. 'anonymous'
  // means we could not establish who this is - safe to display, NEVER safe to
  // authorise a privileged or destructive action on.
  source: 'security_plugin' | 'anonymous';
}

/**
 * Resolves the acting user's identity from the OpenSearch Security plugin only.
 *
 * It deliberately NEVER reads a request header (x-forwarded-user and the like):
 * a request header is client-controlled, so honouring it would let any
 * authenticated dashboard user attribute an action to another person - and an
 * audit record that can be forged is worse than none, because it will be
 * believed. When the security plugin cannot name the user, `source` is
 * 'anonymous' and any caller making an authorisation decision must refuse.
 */
export async function trustedIdentity(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest
): Promise<TrustedIdentity> {
  // The central read-only guard (server/routes/read_only_guard.ts) resolves the
  // identity before the handler runs; reuse that answer instead of asking the
  // Security plugin a second time for the same request.
  const known = isRequestObject(request) ? resolvedIdentities.get(request) : undefined;
  if (known) return known;
  return lookupIdentity(context);
}

// Keyed by the request object, so an entry lives exactly as long as its request
// and can never leak one caller's identity into another request.
const resolvedIdentities = new WeakMap<object, Promise<TrustedIdentity>>();

function isRequestObject(request: unknown): request is object {
  return typeof request === 'object' && request !== null;
}

/**
 * Same as `trustedIdentity`, and additionally remembers the answer for this
 * request object so later `trustedIdentity` calls in the same request (the
 * route handler's own admin check or audit attribution) cost no extra
 * `/_plugins/_security/api/account` round trip.
 */
export function trustedIdentityOnce(
  context: RequestHandlerContext,
  request: OpenSearchDashboardsRequest
): Promise<TrustedIdentity> {
  if (!isRequestObject(request)) return lookupIdentity(context);
  let pending = resolvedIdentities.get(request);
  if (!pending) {
    pending = lookupIdentity(context);
    resolvedIdentities.set(request, pending);
  }
  return pending;
}

async function lookupIdentity(context: RequestHandlerContext): Promise<TrustedIdentity> {
  try {
    const client = context.core.opensearch.client.asCurrentUser;
    const res: any = await client.transport.request({
      method: 'GET',
      path: '/_plugins/_security/api/account',
    });
    const name = res?.body?.user_name || res?.body?.username;
    if (name) {
      const assignedRoles = Array.isArray(res?.body?.roles) ? res.body.roles : [];
      const backendRoles = Array.isArray(res?.body?.backend_roles) ? res.body.backend_roles : [];
      return {
        name,
        // Wazuh installations commonly grant administrator rights through a
        // backend role while OpenSearch Security also expands mapped roles.
        // Treat both server-authenticated collections as trusted and de-dupe
        // them so authorisation behaves consistently across 4.12-4.14.
        roles: Array.from(new Set([...assignedRoles, ...backendRoles])),
        securityRoles: assignedRoles,
        backendRoles,
        source: 'security_plugin',
      };
    }
  } catch (e) {
    // Security plugin absent (e.g. a dev cluster with security disabled) or the
    // account call failed - fall through to anonymous.
  }
  return { name: 'dashboard_user', roles: [], securityRoles: [], backendRoles: [], source: 'anonymous' };
}
