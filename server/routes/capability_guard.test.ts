import { API_ROOT } from '../../common';
import { ALL_CAPABILITY_IDS, ANALYST_CAPABILITIES, CapabilityId, isCapabilityId } from '../../common/capabilities';
import { READ_ONLY_MESSAGE, hasCapability, missingCapabilityMessage, requirePluginAdmin } from '../lib/authorization';
import { invalidateAccessPolicyCache, primeAccessPolicyCache } from '../lib/access_policy';
import { trustedIdentity } from '../lib/identity';
import { defineRoutes } from './index';
import { LIFECYCLE, ROUTE_CAPABILITIES, RouteRequirement, withCapabilityGuard } from './capability_guard';

type Handler = (context: any, request: any, response: any) => Promise<any>;
type Registered = { method: string; config: any; handler: Handler };

const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const;

function fakeRouter() {
  const routes: Registered[] = [];
  const router: any = {
    routerPath: '/plugin',
    getRoutes: jest.fn(() => routes),
    handleLegacyErrors: jest.fn((handler: any) => handler),
  };
  for (const method of METHODS) {
    router[method] = jest.fn((config: any, handler: Handler) => {
      routes.push({ method, config, handler });
    });
  }
  return { router, routes };
}

/** A request context whose Security account call names a user with `roles`. The policy comes from the primed cache. */
function contextFor(roles: string[] | null) {
  const request = roles
    ? jest.fn().mockResolvedValue({ body: { user_name: 'someone', roles, backend_roles: [] } })
    : jest.fn().mockRejectedValue(new Error('security plugin disabled'));
  const context: any = { core: { opensearch: { client: { asCurrentUser: { transport: { request } } } } } };
  return { context, accountCalls: request };
}

const response = {
  ok: (payload: any) => ({ status: 200, ...payload }),
  forbidden: (payload: any) => ({ status: 403, ...payload }),
};

const key = (route: Registered) => `${route.method} ${route.config.path}`;

/** A policy with one custom role per capability (`only_<id>`), so a test can hold exactly one. */
function singleCapabilityPolicy() {
  const roles: Record<string, CapabilityId[]> = {};
  for (const id of ALL_CAPABILITY_IDS) roles[`only_${id}`] = [id];
  return { roles, defaultAccess: 'analyst' as const };
}

beforeEach(() => primeAccessPolicyCache({ roles: {}, defaultAccess: 'analyst' }));
afterAll(() => invalidateAccessPolicyCache());

describe('withCapabilityGuard', () => {
  const TABLE: Record<string, RouteRequirement> = {
    'post /rules': 'rules.manage',
    'post /comments': 'comments.write',
    'put /both': ['alerts.triage', 'alerts.close'],
    'post /by-body': (request: any) => (request?.body?.close ? 'cases.close' : 'cases.edit'),
    'get /admin-read': 'settings.enrichment',
    'post /lifecycle': LIFECYCLE,
  };

  function register(method: typeof METHODS[number], path: string, handler: Handler = jest.fn(async () => response.ok({ body: { done: true } }))) {
    const { router, routes } = fakeRouter();
    const config = { path, validate: { body: 'schema' }, options: { tags: ['t'] } };
    (withCapabilityGuard(router, TABLE) as any)[method](config, handler);
    return { route: routes[0], handler: handler as jest.Mock, config, router };
  }

  test('route config and validation reach the real router untouched', () => {
    const { route, config } = register('post', '/rules');
    expect(route.method).toBe('post');
    expect(route.config).toBe(config);
  });

  test.each(['post', 'put', 'patch', 'delete'] as const)('a user with no capability gets the read-only 403 on %s before the handler runs', async (method) => {
    const { route, handler } = register(method, '/anything');
    const { context } = contextFor(['wazuh_alert_manager_readonly', 'kibana_user']);
    expect(await route.handler(context, {}, response)).toEqual({ status: 403, body: { message: READ_ONLY_MESSAGE } });
    expect(handler).not.toHaveBeenCalled();
  });

  test('a missing capability is a 403 that names its label; the handler does not run', async () => {
    const { route, handler } = register('post', '/rules');
    const { context } = contextFor(['wazuh_alert_manager_analyst']);
    const result = await route.handler(context, {}, response);
    expect(result).toEqual({ status: 403, body: { message: missingCapabilityMessage(['rules.manage']) } });
    expect(result.body.message).toContain('"Manage automation rules"');
    expect(handler).not.toHaveBeenCalled();
  });

  test('the capability can come from a custom role, a preset, or the union of several roles', async () => {
    primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage'], closer: ['alerts.close'], triager: ['alerts.triage'] }, defaultAccess: 'readonly' });
    const rules = register('post', '/rules');
    const request = { body: { a: 1 } };
    const custom = contextFor(['soc_rules']);
    expect(await rules.route.handler(custom.context, request, response)).toEqual({ status: 200, body: { done: true } });
    expect(rules.handler).toHaveBeenCalledWith(custom.context, request, response);
    expect((await rules.route.handler(contextFor(['all_access']).context, {}, response)).status).toBe(200);
    expect((await rules.route.handler(contextFor(['wazuh_alert_manager_admin']).context, {}, response)).status).toBe(200);
    // "Can create rules but cannot close cases": the same custom role is refused elsewhere.
    expect((await register('post', '/comments').route.handler(contextFor(['soc_rules']).context, {}, response)).status).toBe(403);

    const both = register('put', '/both');
    const one = await both.route.handler(contextFor(['closer']).context, {}, response);
    expect(one).toEqual({ status: 403, body: { message: missingCapabilityMessage(['alerts.triage']) } });
    expect((await both.route.handler(contextFor(['closer', 'triager']).context, {}, response)).status).toBe(200);
  });

  test('a function entry is evaluated on the request', async () => {
    primeAccessPolicyCache({ roles: { editor: ['cases.edit'] }, defaultAccess: 'readonly' });
    const { route, handler } = register('post', '/by-body');
    expect((await route.handler(contextFor(['editor']).context, { body: {} }, response)).status).toBe(200);
    const closing = await route.handler(contextFor(['editor']).context, { body: { close: true } }, response);
    expect(closing).toEqual({ status: 403, body: { message: missingCapabilityMessage(['cases.close']) } });
    expect(handler).toHaveBeenCalledTimes(1);
  });

  test('users with no listed role follow defaultAccess', async () => {
    const { route } = register('post', '/comments');
    expect((await route.handler(contextFor(['kibana_user']).context, {}, response)).status).toBe(200);
    expect((await route.handler(contextFor(null).context, {}, response)).status).toBe(200);
    primeAccessPolicyCache({ roles: {}, defaultAccess: 'readonly' });
    expect(await route.handler(contextFor(['kibana_user']).context, {}, response)).toEqual({ status: 403, body: { message: READ_ONLY_MESSAGE } });
    expect((await route.handler(contextFor(null).context, {}, response)).status).toBe(403);
    // The presets are unaffected by the default.
    expect((await route.handler(contextFor(['wazuh_alert_manager_analyst']).context, {}, response)).status).toBe(200);
  });

  test('fail closed: a non-GET route missing from the table needs every capability', async () => {
    primeAccessPolicyCache({ roles: { almost: ALL_CAPABILITY_IDS.filter((id) => id !== 'system.maintain') }, defaultAccess: 'analyst' });
    const { route, handler } = register('post', '/added-later');
    for (const roles of [['wazuh_alert_manager_analyst'], ['kibana_user'], ['almost']]) {
      const result = await route.handler(contextFor(roles).context, {}, response);
      expect(result.status).toBe(403);
      expect(result.body.message).toContain('not assigned to a capability');
    }
    expect(handler).not.toHaveBeenCalled();
    expect((await route.handler(contextFor(['wazuh_alert_manager_admin']).context, {}, response)).status).toBe(200);
  });

  test('a GET that is not listed is passed straight through; a listed GET is gated', async () => {
    const { router, routes } = fakeRouter();
    const guarded = withCapabilityGuard(router, TABLE);
    const open = jest.fn(async () => response.ok({ body: 'csv' }));
    const gated = jest.fn(async () => response.ok({ body: 'secrets' }));
    guarded.get({ path: '/export.csv', validate: false }, open as any);
    guarded.get({ path: '/admin-read', validate: false }, gated as any);

    expect(routes[0].handler).toBe(open);
    const viewer = contextFor(['wazuh_alert_manager_readonly']);
    expect(await routes[0].handler(viewer.context, {}, response)).toEqual({ status: 200, body: 'csv' });
    expect(viewer.accountCalls).not.toHaveBeenCalled();

    for (const roles of [['wazuh_alert_manager_readonly'], ['wazuh_alert_manager_analyst']]) {
      const refused = await routes[1].handler(contextFor(roles).context, {}, response);
      expect(refused).toEqual({ status: 403, body: { message: missingCapabilityMessage(['settings.enrichment']) } });
    }
    expect(gated).not.toHaveBeenCalled();
    expect((await routes[1].handler(contextFor(['all_access']).context, {}, response)).status).toBe(200);
  });

  test('a lifecycle route is left to its handler, except for a user with no capability', async () => {
    const { route, handler } = register('post', '/lifecycle');
    expect((await route.handler(contextFor(['index_management_full_access', 'wazuh_alert_manager_readonly']).context, {}, response)).status).toBe(403);
    expect(handler).not.toHaveBeenCalled();
    expect((await route.handler(contextFor(['kibana_user']).context, {}, response)).status).toBe(200);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  test('the handler reuses the identity and capabilities the guard resolved: one account lookup per request', async () => {
    let seen: any;
    let moderator: boolean | undefined;
    const { route } = register('post', '/comments', async (context: any, request: any, res: any) => {
      seen = await trustedIdentity(context, request);
      await trustedIdentity(context, request);
      moderator = await hasCapability(context, request, 'content.moderate');
      return res.ok({ body: {} });
    });
    const { context, accountCalls } = contextFor(['wazuh_alert_manager_analyst']);
    await route.handler(context, {}, response);
    expect(seen).toMatchObject({ name: 'someone', source: 'security_plugin', securityRoles: ['wazuh_alert_manager_analyst'] });
    expect(moderator).toBe(false);
    expect(accountCalls).toHaveBeenCalledTimes(1);

    // A different request object is a different caller: never served from the first one.
    const other = contextFor(['wazuh_alert_manager_readonly']);
    expect((await route.handler(other.context, {}, response)).status).toBe(403);
    expect(other.accountCalls).toHaveBeenCalledTimes(1);
  });

  describe('requirePluginAdmin inside a handler', () => {
    const adminHandler: Handler = async (context, request, res) => {
      try {
        const identity = await requirePluginAdmin(context, request);
        return res.ok({ body: { by: identity.name } });
      } catch (e: any) {
        return res.forbidden({ body: { message: e.message } });
      }
    };

    test('passes for a custom role once the guard checked the route’s administrative capability', async () => {
      primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'readonly' });
      const { route } = register('post', '/rules', adminHandler);
      expect(await route.handler(contextFor(['soc_rules']).context, {}, response)).toEqual({ status: 200, body: { by: 'someone' } });
    });

    test('the marker is per request and only set after THIS route’s check passed', async () => {
      primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'readonly' });
      const rules = register('post', '/rules', adminHandler);
      const comments = register('post', '/comments', adminHandler);
      const lifecycle = register('post', '/lifecycle', adminHandler);
      const openGet = register('get', '/open', adminHandler);

      // A request refused by the guard is never marked, even when replayed straight into the handler.
      const refused = {};
      expect((await rules.route.handler(contextFor(['wazuh_alert_manager_analyst']).context, refused, response)).status).toBe(403);
      expect((await adminHandler(contextFor(['wazuh_alert_manager_analyst']).context, refused, response)).status).toBe(403);

      // An analyst-level capability, a lifecycle route and an open GET never vouch for an administrator check.
      const analyst = contextFor(['wazuh_alert_manager_analyst']);
      expect(await comments.route.handler(analyst.context, {}, response)).toEqual({
        status: 403,
        body: { message: 'Administrator permission is required for this operation.' },
      });
      expect((await lifecycle.route.handler(contextFor(['wazuh_alert_manager_analyst']).context, {}, response)).status).toBe(403);
      expect((await openGet.route.handler(contextFor(['soc_rules']).context, {}, response)).status).toBe(403);

      // One authorized request does not authorize the next one.
      expect((await rules.route.handler(contextFor(['soc_rules']).context, {}, response)).status).toBe(200);
      expect((await adminHandler(contextFor(['soc_rules']).context, {}, response)).status).toBe(403);
    });
  });

  test('everything that is not a route method is served by the real router', () => {
    const { router } = fakeRouter();
    const guarded: any = withCapabilityGuard(router);
    expect(guarded.routerPath).toBe('/plugin');
    guarded.getRoutes();
    expect(router.getRoutes).toHaveBeenCalledTimes(1);
    const legacy = () => undefined;
    expect(guarded.handleLegacyErrors(legacy)).toBe(legacy);
  });
});

describe('ROUTE_CAPABILITIES against the routes the plugin registers', () => {
  function registered() {
    const { router, routes } = fakeRouter();
    defineRoutes(router);
    return routes;
  }

  test('every non-GET route has a table entry, so none is silently open or silently admin-only', () => {
    const routes = registered();
    const mutating = routes.filter((route) => route.method !== 'get');
    expect(mutating.length).toBeGreaterThan(40);
    const unlisted = mutating.map(key).filter((k) => !Object.prototype.hasOwnProperty.call(ROUTE_CAPABILITIES, k));
    expect(unlisted).toEqual([]);
  });

  test('every table entry names a registered route and known capabilities', () => {
    const known = new Set(registered().map(key));
    const stale = Object.keys(ROUTE_CAPABILITIES).filter((k) => !known.has(k));
    expect(stale).toEqual([]);
    for (const [name, requirement] of Object.entries(ROUTE_CAPABILITIES)) {
      if (requirement === LIFECYCLE) continue;
      const samples = typeof requirement === 'function' ? [requirement({ body: {} }), requirement({ body: { status: 'closed', taskListId: 't', caseId: 'c' } })] : [requirement];
      for (const sample of samples) {
        const ids = typeof sample === 'string' ? [sample] : Array.from(sample);
        expect({ name, n: ids.length > 0, ok: ids.every(isCapabilityId) }).toEqual({ name, n: true, ok: true });
      }
    }
  });

  test('the gated GET routes are exactly the administrative reads', () => {
    const gets = Object.keys(ROUTE_CAPABILITIES).filter((k) => k.startsWith('get ')).sort();
    expect(gets).toEqual(
      [
        `get ${API_ROOT}/assets/resolve`,
        `get ${API_ROOT}/assets/settings`,
        `get ${API_ROOT}/enrichment/auto/status`,
        `get ${API_ROOT}/enrichment/settings`,
        `get ${API_ROOT}/notifications/outbox/{id}`,
        `get ${API_ROOT}/reports/schedules`,
        `get ${API_ROOT}/system/access-policy`,
      ].sort()
    );
    const paths = registered().filter((route) => route.method === 'get').map((route) => route.config.path);
    expect(paths).toEqual(
      expect.arrayContaining([`${API_ROOT}/alerts`, `${API_ROOT}/alerts/export.csv`, `${API_ROOT}/cases/export.csv`, `${API_ROOT}/reports/export`, `${API_ROOT}/system/capabilities`])
    );
  });

  test('every state-changing route answers the read-only 403 for a viewer, with one identity lookup', async () => {
    for (const route of registered().filter((r) => r.method !== 'get')) {
      const { context, accountCalls } = contextFor(['wazuh_alert_manager_readonly']);
      const result = await route.handler(context, { params: {}, query: {}, body: {} }, response);
      expect({ route: key(route), status: result.status, body: result.body }).toEqual({
        route: key(route),
        status: 403,
        body: { message: READ_ONLY_MESSAGE },
      });
      expect(accountCalls).toHaveBeenCalledTimes(1);
    }
  });

  test('the analyst preset is refused on exactly the routes that were administrator-only', async () => {
    const refused: string[] = [];
    for (const [name, requirement] of Object.entries(ROUTE_CAPABILITIES)) {
      if (requirement === LIFECYCLE) continue;
      const value = typeof requirement === 'function' ? requirement({ body: { status: 'closed', taskListId: 't' } }) : requirement;
      const ids = typeof value === 'string' ? [value] : Array.from(value);
      if (ids.some((id) => !ANALYST_CAPABILITIES.includes(id))) refused.push(name);
    }
    const p = (method: string, path: string) => `${method} ${API_ROOT}${path}`;
    expect(refused.sort()).toEqual(
      [
        p('post', '/rules'), p('put', '/rules/{id}'), p('delete', '/rules/{id}'), p('post', '/rules/preview'),
        p('post', '/rules/{id}/rollback/{targetRevision}'), p('post', '/rules/{id}/backfill'),
        p('put', '/system/automation/queue/settings'), p('post', '/system/automation/dlq/retry'), p('post', '/system/automation/dlq/resolve'),
        p('post', '/task-lists'), p('put', '/task-lists/{id}'), p('delete', '/task-lists/{id}'),
        p('put', '/sla/policy'), p('post', '/sla/backfill'),
        p('put', '/notifications/settings'), p('post', '/notifications/test/{channelId}'), p('post', '/notifications/outbox/{id}/retry'), p('get', '/notifications/outbox/{id}'),
        p('get', '/enrichment/settings'), p('put', '/enrichment/settings'), p('get', '/enrichment/auto/status'), p('post', '/enrichment/test/{sourceId}'),
        p('post', '/ai/settings'),
        p('get', '/assets/settings'), p('put', '/assets/settings'), p('get', '/assets/resolve'),
        p('get', '/reports/schedules'), p('put', '/reports/schedules'), p('post', '/reports/schedules/{id}/run-now'),
        p('get', '/system/access-policy'), p('put', '/system/access-policy'),
        p('post', '/cases/evidence-backfill'),
      ].sort()
    );
  });

  describe('body-dependent entries', () => {
    const need = (name: string, body: any): string[] => {
      const requirement = ROUTE_CAPABILITIES[name];
      if (typeof requirement !== 'function') throw new Error(`${name} is not body-dependent`);
      const value = requirement({ body });
      return typeof value === 'string' ? [value] : Array.from(value);
    };
    const bulk = `post ${API_ROOT}/alerts/bulk-update`;

    test('POST /alerts/bulk-update: closing needs alerts.close, everything else alerts.triage, a mix needs both', () => {
      expect(need(bulk, { ids: ['a'], status: 'in_progress' })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], status: 'open' })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], assignedTo: 'bob' })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], assignedTo: null })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], caseId: 'c1' })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], caseId: null })).toEqual(['alerts.triage']);
      expect(need(bulk, { ids: ['a'], status: 'closed' })).toEqual(['alerts.close']);
      expect(need(bulk, { ids: ['a'], status: 'closed', disposition: 'false_positive', closureReason: 'noise' })).toEqual(['alerts.close']);
      expect(need(bulk, { ids: ['a'], disposition: 'false_positive' })).toEqual(['alerts.close']);
      expect(need(bulk, { ids: ['a'], status: 'closed', caseId: 'c1' })).toEqual(['alerts.triage', 'alerts.close']);
      expect(need(bulk, { ids: ['a'], status: 'closed', assignedTo: 'bob' })).toEqual(['alerts.triage', 'alerts.close']);
      // An empty body is refused by the handler; it still needs a capability to get there.
      expect(need(bulk, { ids: ['a'] })).toEqual(['alerts.triage']);
    });

    test('case updates need cases.edit, and cases.close too should they ever close', () => {
      for (const name of [`put ${API_ROOT}/cases/{id}`, `post ${API_ROOT}/cases/bulk-update`]) {
        expect(need(name, { status: 'in_progress', assignedTo: 'bob' })).toEqual(['cases.edit']);
        expect(need(name, { addAlertIds: ['a'] })).toEqual(['cases.edit']);
        expect(need(name, { status: 'closed' })).toEqual(['cases.edit', 'cases.close']);
      }
      expect(ROUTE_CAPABILITIES[`post ${API_ROOT}/cases/{id}/close`]).toBe('cases.close');
    });

    test('creating a case from a task list also needs cases.tasks', () => {
      const create = `post ${API_ROOT}/cases`;
      expect(need(create, { title: 't', alertIds: ['a'] })).toEqual(['cases.create']);
      expect(need(create, { title: 't', taskListId: null })).toEqual(['cases.create']);
      expect(need(create, { title: 't', taskListId: 'triage' })).toEqual(['cases.create', 'cases.tasks']);
    });

    test('end to end through the registered routes: a triage-only role cannot close, a close-only role cannot assign', async () => {
      primeAccessPolicyCache(singleCapabilityPolicy());
      const route = registered().find((r) => key(r) === bulk)!;
      const call = (roles: string[], body: any) => route.handler(contextFor(roles).context, { params: {}, query: {}, body }, response);
      const closing = await call(['only_alerts.triage'], { ids: ['a'], status: 'closed' });
      expect(closing).toEqual({ status: 403, body: { message: missingCapabilityMessage(['alerts.close']) } });
      const assigning = await call(['only_alerts.close'], { ids: ['a'], assignedTo: 'bob' });
      expect(assigning).toEqual({ status: 403, body: { message: missingCapabilityMessage(['alerts.triage']) } });
    });
  });

  test('each single-capability role passes the guard on its own routes only', async () => {
    primeAccessPolicyCache(singleCapabilityPolicy());
    const routes = registered();
    for (const [name, requirement] of Object.entries(ROUTE_CAPABILITIES)) {
      if (requirement === LIFECYCLE || typeof requirement === 'function') continue;
      const needed = typeof requirement === 'string' ? requirement : requirement[0];
      const other = ALL_CAPABILITY_IDS.find((id) => id !== needed)!;
      const route = routes.find((r) => key(r) === name)!;
      const refused = await route.handler(contextFor([`only_${other}`]).context, { params: {}, query: {}, body: {} }, response);
      expect({ name, status: refused.status, message: refused.body?.message }).toEqual({ name, status: 403, message: missingCapabilityMessage([needed]) });
    }
  });
});
