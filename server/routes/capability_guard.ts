import { IRouter } from '../../../../src/core/server';
import { API_ROOT } from '../../common/constants';
import { ALL_CAPABILITY_IDS, CapabilityId } from '../../common/capabilities';
import { READ_ONLY_MESSAGE, markGuardAuthorized, missingCapabilityMessage, requestAccess } from '../lib/authorization';
import { trustedIdentityOnce } from '../lib/identity';

const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const;
type Method = typeof METHODS[number];

/**
 * Governed by the lifecycle role-name check inside the handler
 * (`requireLifecycleManager`: `all_access` / `index_management_full_access`),
 * which is deliberately not a capability. The guard only keeps what it always
 * did for these routes: a user who holds no capability at all (read-only) is
 * refused before the handler runs.
 */
export const LIFECYCLE = Symbol('lifecycle');

type Required = CapabilityId | readonly CapabilityId[];
export type RouteRequirement = Required | typeof LIFECYCLE | ((request: any) => Required);

/** `status: 'closed'` or a disposition is a close; any other field is triage. Linking to a case is triage. */
function alertBulkUpdate(request: any): CapabilityId[] {
  const body = request?.body || {};
  const closes = body.status === 'closed' || body.disposition != null || body.closureReason != null;
  const triages = (body.status != null && body.status !== 'closed') || body.caseId !== undefined || body.assignedTo !== undefined;
  const required: CapabilityId[] = [];
  if (triages || !closes) required.push('alerts.triage');
  if (closes) required.push('alerts.close');
  return required;
}

/**
 * The body schemas of `PUT /cases/{id}` and `POST /cases/bulk-update` accept
 * only `open` / `in_progress`; should a later change let them close, the close
 * needs `cases.close` here without anyone remembering to add it.
 */
function caseUpdate(request: any): CapabilityId[] {
  return request?.body?.status === 'closed' ? ['cases.edit', 'cases.close'] : ['cases.edit'];
}

/** Starting a case from a task list also adds tasks. */
function caseCreate(request: any): CapabilityId[] {
  return request?.body?.taskListId ? ['cases.create', 'cases.tasks'] : ['cases.create'];
}

const route = (method: Method, path: string) => `${method} ${API_ROOT}${path}`;

/**
 * The capability each route needs, as `<method> <path>` with the path exactly
 * as registered. EVERY non-GET route must be listed: one that is not is
 * refused unless the caller holds every capability, and
 * capability_guard.test.ts fails when a registered non-GET route is missing.
 * GET routes are listed only when the read itself is administrative; all other
 * GETs stay open and are governed by index permissions.
 */
export const ROUTE_CAPABILITIES: Readonly<Record<string, RouteRequirement>> = {
  // Findings
  [route('post', '/alerts/bulk-update')]: alertBulkUpdate,
  [route('post', '/alerts/{id}/related')]: 'alerts.triage',
  [route('post', '/comments')]: 'comments.write',
  // Own comments; someone else's additionally needs content.moderate (checked in the handler).
  [route('delete', '/comments/{id}')]: 'comments.write',

  // Cases
  [route('post', '/cases')]: caseCreate,
  [route('put', '/cases/{id}')]: caseUpdate,
  [route('post', '/cases/bulk-update')]: caseUpdate,
  [route('post', '/cases/{id}/close')]: 'cases.close',
  [route('post', '/cases/{id}/tasks')]: 'cases.tasks',
  [route('put', '/cases/{id}/tasks/{taskId}')]: 'cases.tasks',
  [route('delete', '/cases/{id}/tasks/{taskId}')]: 'cases.tasks',
  [route('post', '/cases/{id}/task-lists/{taskListId}/apply')]: 'cases.tasks',
  [route('post', '/cases/{id}/attachments')]: 'cases.attachments',
  [route('delete', '/cases/{id}/attachments/{attachmentId}')]: 'cases.attachments',

  // Intelligence
  [route('post', '/enrichment/lookup')]: 'enrichment.lookup',
  [route('post', '/enrichment/alerts/{alertId}/lookup')]: 'enrichment.lookup',
  [route('post', '/ai/analyze')]: 'ai.analyze',

  // Automation
  [route('post', '/rules')]: 'rules.manage',
  [route('put', '/rules/{id}')]: 'rules.manage',
  [route('delete', '/rules/{id}')]: 'rules.manage',
  [route('post', '/rules/preview')]: 'rules.manage',
  [route('post', '/rules/{id}/rollback/{targetRevision}')]: 'rules.manage',
  [route('post', '/rules/{id}/backfill')]: 'rules.manage',
  [route('put', '/system/automation/queue/settings')]: 'automation.operate',
  [route('post', '/system/automation/dlq/retry')]: 'automation.operate',
  [route('post', '/system/automation/dlq/resolve')]: 'automation.operate',

  // Settings
  [route('post', '/task-lists')]: 'settings.taskLists',
  [route('put', '/task-lists/{id}')]: 'settings.taskLists',
  [route('delete', '/task-lists/{id}')]: 'settings.taskLists',
  [route('put', '/sla/policy')]: 'settings.sla',
  [route('post', '/sla/backfill')]: 'settings.sla',
  [route('put', '/notifications/settings')]: 'settings.notifications',
  [route('post', '/notifications/test/{channelId}')]: 'settings.notifications',
  [route('post', '/notifications/outbox/{id}/retry')]: 'settings.notifications',
  [route('get', '/notifications/outbox/{id}')]: 'settings.notifications',
  [route('get', '/enrichment/settings')]: 'settings.enrichment',
  [route('put', '/enrichment/settings')]: 'settings.enrichment',
  [route('get', '/enrichment/auto/status')]: 'settings.enrichment',
  [route('post', '/enrichment/test/{sourceId}')]: 'settings.enrichment',
  [route('post', '/ai/settings')]: 'settings.ai',
  [route('get', '/assets/settings')]: 'settings.assets',
  [route('put', '/assets/settings')]: 'settings.assets',
  [route('get', '/assets/resolve')]: 'settings.assets',
  [route('get', '/reports/schedules')]: 'settings.reports',
  [route('put', '/reports/schedules')]: 'settings.reports',
  [route('post', '/reports/schedules/{id}/run-now')]: 'settings.reports',

  // Administration
  [route('get', '/system/access-policy')]: 'access.manage',
  [route('put', '/system/access-policy')]: 'access.manage',
  [route('post', '/cases/evidence-backfill')]: 'system.maintain',

  // Lifecycle: role-name check in the handler, not a capability.
  [route('put', '/system/sync/settings')]: LIFECYCLE,
  [route('put', '/system/lifecycle/settings')]: LIFECYCLE,
  [route('post', '/system/rollover')]: LIFECYCLE,
  [route('post', '/system/retirement/plan')]: LIFECYCLE,
  [route('post', '/system/retirement/execute')]: LIFECYCLE,
  [route('post', '/system/retirement/restore')]: LIFECYCLE,
  [route('post', '/system/retirement/purge')]: LIFECYCLE,
  [route('post', '/system/activity-retirement/execute')]: LIFECYCLE,
  [route('post', '/system/activity-retirement/purge')]: LIFECYCLE,
  [route('post', '/system/evidence-retirement/execute')]: LIFECYCLE,
  [route('post', '/system/evidence-retirement/purge')]: LIFECYCLE,
  [route('post', '/system/cases/retirement/plan')]: LIFECYCLE,
  [route('post', '/system/cases/retirement/execute')]: LIFECYCLE,
  [route('post', '/system/cases/archived/{caseId}/reopen')]: LIFECYCLE,
  [route('post', '/system/cases/archived/purge')]: LIFECYCLE,
  [route('put', '/cases/{caseId}/evidence/{alertId}/hold')]: LIFECYCLE,
  [route('delete', '/cases/{caseId}/evidence/{alertId}/hold')]: LIFECYCLE,
};

function requiredFor(requirement: Exclude<RouteRequirement, typeof LIFECYCLE>, request: any): CapabilityId[] {
  const value = typeof requirement === 'function' ? requirement(request) : requirement;
  return typeof value === 'string' ? [value] : Array.from(value);
}

/**
 * Wraps a router so every registration is checked against `table` before its
 * handler runs. Route config and validation reach the real router untouched,
 * so the `define*Routes` functions need no check of their own.
 *
 * - A listed route needs every capability of its entry (a function entry is
 *   evaluated on the validated request).
 * - A non-GET route that is not listed needs EVERY capability (fail closed).
 * - A GET route that is not listed is registered unwrapped.
 *
 * The identity and the capabilities are resolved once per request and shared
 * with the handler (`trustedIdentityOnce`, `requestAccess`).
 */
export function withCapabilityGuard(
  router: IRouter,
  table: Readonly<Record<string, RouteRequirement>> = ROUTE_CAPABILITIES
): IRouter {
  const registrars = {} as Record<Method, unknown>;
  for (const method of METHODS) registrars[method] = guardedRegistrar(router, method, table);
  // A proxy rather than a copied member list: everything else (routerPath,
  // getRoutes, handleLegacyErrors, whatever a newer OpenSearch Dashboards adds)
  // is served by the real router, bound to it. The proxy target is an empty
  // object so a frozen router cannot trip the proxy invariants.
  return new Proxy({} as IRouter, {
    get(_target, property) {
      if (typeof property === 'string' && (METHODS as readonly string[]).includes(property)) {
        return registrars[property as Method];
      }
      const value: any = Reflect.get(router as any, property, router);
      return typeof value === 'function' ? value.bind(router) : value;
    },
  });
}

function guardedRegistrar(router: IRouter, method: Method, table: Readonly<Record<string, RouteRequirement>>) {
  return (config: any, handler: any) => {
    const key = `${method} ${config?.path}`;
    const listed = Object.prototype.hasOwnProperty.call(table, key);
    if (!listed && method === 'get') return (router as any)[method](config, handler);
    const requirement: RouteRequirement = listed ? table[key] : ALL_CAPABILITY_IDS;
    return (router as any)[method](config, async (context: any, request: any, response: any) => {
      await trustedIdentityOnce(context, request);
      const access = await requestAccess(context, request);
      if (access.readOnly && method !== 'get') return response.forbidden({ body: { message: READ_ONLY_MESSAGE } });
      if (requirement !== LIFECYCLE) {
        const required = requiredFor(requirement, request);
        const missing = required.filter((id) => !access.capabilities.has(id));
        if (missing.length) {
          const message = listed
            ? missingCapabilityMessage(missing)
            : 'This action is not assigned to a capability and needs an administrator role that holds every capability.';
          return response.forbidden({ body: { message } });
        }
        markGuardAuthorized(request, required);
      }
      return handler(context, request, response);
    });
  };
}
