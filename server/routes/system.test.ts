import { ACTIVITY_WRITE_ALIAS, API_ROOT, META_INDEX, PLUGIN_VERSION, TARGET_OSD_VERSION } from '../../common';
import { ALL_CAPABILITY_IDS, ANALYST_CAPABILITIES } from '../../common/capabilities';
import { invalidateAccessPolicyCache, primeAccessPolicyCache } from '../lib/access_policy';
import { markGuardAuthorized } from '../lib/authorization';
import { defineSystemRoutes } from './system';
import { resetSavedObjectsBridgeStatus, setSavedObjectsBridgeStatus } from '../lib/saved_objects_bridge';

jest.mock('../lib/identity', () => ({ trustedIdentity: jest.fn() }));
const { trustedIdentity } = jest.requireMock('../lib/identity') as { trustedIdentity: jest.Mock };

const ANALYST = { name: 'analyst', source: 'security_plugin', roles: ['kibana_user'], securityRoles: ['kibana_user'], backendRoles: [] };
const ANONYMOUS = { name: 'dashboard_user', source: 'anonymous', roles: [], securityRoles: [], backendRoles: [] };
const ADMIN = { name: 'admin', source: 'security_plugin', roles: ['all_access'], securityRoles: ['all_access'], backendRoles: [] };

const FAILED_BRIDGE = {
  indexPatterns: 'error' as const,
  message: 'Discover/Reporting bridge failed (1 problem(s)): index-pattern/wam-cases: no permissions for [indices:data/write/index] on .kibana.',
  version: null,
  checkedAt: '2026-11-20T10:00:00.000Z',
  objects: { 'wam-alerts': 'created' as const, 'wam-cases': 'error' as const },
};

type Handler = (context: any, request: any, response: any) => Promise<any>;

function captureRoutes() {
  const handlers: Record<string, Handler> = {};
  // Keyed by path (first registration wins, as the older tests expect) and by `<method> <path>`.
  const register = (method: string) => (config: any, handler: Handler) => {
    if (!handlers[config.path]) handlers[config.path] = handler;
    handlers[`${method} ${config.path}`] = handler;
  };
  const router: any = { get: register('get'), post: register('post'), put: register('put'), delete: register('delete'), patch: register('patch') };
  defineSystemRoutes(router);
  return handlers;
}

const response = {
  ok: (payload: any) => ({ status: 200, ...payload }),
  customError: (payload: any) => ({ status: payload.statusCode, ...payload }),
  forbidden: (payload: any) => ({ status: 403, ...payload }),
  notFound: (payload: any) => ({ status: 404, ...payload }),
  badRequest: (payload: any) => ({ status: 400, ...payload }),
};

describe('GET /system/version', () => {
  beforeEach(() => {
    resetSavedObjectsBridgeStatus();
    trustedIdentity.mockReset();
    trustedIdentity.mockResolvedValue(ANALYST);
  });

  test('reports the build and the saved-objects bridge status (skipped before the bridge ran)', async () => {
    const handlers = captureRoutes();
    const result = await handlers[`${API_ROOT}/system/version`]({}, {}, response);
    expect(result.status).toBe(200);
    expect(result.headers['cache-control']).toContain('no-store');
    expect(result.body.pluginVersion).toBe(PLUGIN_VERSION);
    expect(result.body.targetOsdVersion).toBe(TARGET_OSD_VERSION);
    expect(result.body.savedObjectsBridge).toMatchObject({ indexPatterns: 'skipped', version: null, checkedAt: null, objects: {} });
    expect(typeof result.body.savedObjectsBridge.message).toBe('string');
  });

  test('gives plugin admins the detailed bridge outcome', async () => {
    trustedIdentity.mockResolvedValue(ADMIN);
    setSavedObjectsBridgeStatus(FAILED_BRIDGE);
    const handlers = captureRoutes();
    const result = await handlers[`${API_ROOT}/system/version`]({}, {}, response);
    expect(result.body.savedObjectsBridge).toEqual(FAILED_BRIDGE);
  });

  test.each([
    ['a non-admin user', ANALYST],
    ['an anonymous caller', ANONYMOUS],
  ])('redacts the error text and per-object map for %s', async (_label, identity) => {
    trustedIdentity.mockResolvedValue(identity);
    setSavedObjectsBridgeStatus(FAILED_BRIDGE);
    const handlers = captureRoutes();
    const result = await handlers[`${API_ROOT}/system/version`]({}, {}, response);
    const bridge = result.body.savedObjectsBridge;
    expect(bridge).toEqual({
      indexPatterns: 'error',
      message: expect.any(String),
      version: null,
      checkedAt: '2026-11-20T10:00:00.000Z',
      objects: {},
    });
    expect(bridge.message).not.toContain('.kibana');
    expect(bridge.message).not.toContain('no permissions');
    expect(bridge.message).not.toContain('wam-cases');
    expect(bridge.message).toContain('plugin administrator');
    // The build fields are unaffected by the redaction.
    expect(result.body.pluginVersion).toBe(PLUGIN_VERSION);
  });

  test('non-admins still learn the state when the bridge succeeded', async () => {
    setSavedObjectsBridgeStatus({ indexPatterns: 'ok', message: 'detailed: created 4, bridge version 15002', version: 15002, checkedAt: '2026-11-20T10:00:00.000Z', objects: { 'wam-alerts': 'created' } });
    const handlers = captureRoutes();
    const result = await handlers[`${API_ROOT}/system/version`]({}, {}, response);
    expect(result.body.savedObjectsBridge).toMatchObject({ indexPatterns: 'ok', version: 15002, objects: {} });
    expect(result.body.savedObjectsBridge.message).not.toContain('detailed');
  });
});

describe('GET /system/capabilities', () => {
  const PLUGIN_ADMIN = { name: 'lead', source: 'security_plugin', roles: [], securityRoles: ['wazuh_alert_manager_admin'], backendRoles: [] };
  const VIEWER = { name: 'auditor', source: 'security_plugin', roles: [], securityRoles: ['wazuh_alert_manager_readonly'], backendRoles: [] };
  const RULE_AUTHOR = { name: 'rita', source: 'security_plugin', roles: [], securityRoles: ['soc_rules', 'index_management_full_access'], backendRoles: [] };

  beforeEach(() => {
    trustedIdentity.mockReset();
    // No policy document: the built-in behaviour.
    primeAccessPolicyCache({ roles: {}, defaultAccess: 'analyst' });
  });
  afterAll(() => invalidateAccessPolicyCache());

  test.each([
    ['an all_access administrator', ADMIN, { isPluginAdmin: true, canManageLifecycle: true, readOnly: false, capabilities: ALL_CAPABILITY_IDS }],
    ['the plugin admin role', PLUGIN_ADMIN, { isPluginAdmin: true, canManageLifecycle: false, readOnly: false, capabilities: ALL_CAPABILITY_IDS }],
    ['an analyst', ANALYST, { isPluginAdmin: false, canManageLifecycle: false, readOnly: false, capabilities: ANALYST_CAPABILITIES }],
    ['a read-only viewer', VIEWER, { isPluginAdmin: false, canManageLifecycle: false, readOnly: true, capabilities: [] }],
    ['an anonymous caller', ANONYMOUS, { isPluginAdmin: false, canManageLifecycle: false, readOnly: false, capabilities: ANALYST_CAPABILITIES }],
  ])('reports the flags and the capability list for %s', async (_label, identity, expected) => {
    trustedIdentity.mockResolvedValue(identity);
    const handlers = captureRoutes();
    const result = await handlers[`get ${API_ROOT}/system/capabilities`]({}, {}, response);
    expect(result.status).toBe(200);
    expect(result.body).toEqual({ ...expected, authorizationSource: (identity as any).source });
  });

  test('a custom role reports exactly its capabilities; lifecycle stays a role-name answer', async () => {
    primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage', 'comments.write'] }, defaultAccess: 'analyst' });
    trustedIdentity.mockResolvedValue(RULE_AUTHOR);
    const result = await captureRoutes()[`get ${API_ROOT}/system/capabilities`]({}, {}, response);
    expect(result.body).toEqual({
      capabilities: ['comments.write', 'rules.manage'],
      isPluginAdmin: false,
      readOnly: false,
      canManageLifecycle: true,
      authorizationSource: 'security_plugin',
    });
  });

  test('defaultAccess readonly: a user with no listed role (and an anonymous caller) is read-only', async () => {
    primeAccessPolicyCache({ roles: {}, defaultAccess: 'readonly' });
    for (const identity of [ANALYST, ANONYMOUS]) {
      trustedIdentity.mockResolvedValue(identity);
      const result = await captureRoutes()[`get ${API_ROOT}/system/capabilities`]({}, {}, response);
      expect(result.body).toMatchObject({ capabilities: [], readOnly: true, isPluginAdmin: false });
    }
  });
});

describe('access policy routes', () => {
  const STORED = { roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst', updated_at: '2026-12-01T10:00:00.000Z', updated_by: 'admin', source: 'workbench' };

  function clientWith(source: any) {
    const client: any = {
      get: jest.fn(async () => {
        if (!source) throw Object.assign(new Error('missing'), { meta: { statusCode: 404 } });
        return { body: { _source: source } };
      }),
      index: jest.fn(async () => ({ body: { result: 'created' } })),
    };
    return client;
  }
  const contextWith = (client: any): any => ({ core: { opensearch: { client: { asCurrentUser: client } } } });

  beforeEach(() => {
    trustedIdentity.mockReset();
    trustedIdentity.mockResolvedValue(ADMIN);
    invalidateAccessPolicyCache();
  });
  afterAll(() => invalidateAccessPolicyCache());

  test('GET answers the policy, the fixed presets, the catalogue and the limits; no document is the default policy', async () => {
    const handlers = captureRoutes();
    const result = await handlers[`get ${API_ROOT}/system/access-policy`](contextWith(clientWith(STORED)), {}, response);
    expect(result.status).toBe(200);
    expect(result.body.policy).toEqual({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst', updated_at: STORED.updated_at, updated_by: 'admin' });
    expect(result.body.presets.map((preset: any) => [preset.role, preset.capabilities.length])).toEqual([
      ['all_access', ALL_CAPABILITY_IDS.length],
      ['wazuh_alert_manager_admin', ALL_CAPABILITY_IDS.length],
      ['wazuh_alert_manager_analyst', ANALYST_CAPABILITIES.length],
      ['wazuh_alert_manager_readonly', 0],
    ]);
    expect(result.body.catalogue.map((capability: any) => capability.id)).toEqual(ALL_CAPABILITY_IDS);
    expect(result.body.groups.map((group: any) => group.id)).toEqual(['findings', 'cases', 'intelligence', 'automation', 'settings', 'administration']);
    expect(result.body.limits).toEqual({ maxRoles: 50, roleNameMaxLength: 128 });

    const fresh = await handlers[`get ${API_ROOT}/system/access-policy`](contextWith(clientWith(null)), {}, response);
    expect(fresh.body.policy).toEqual({ roles: {}, defaultAccess: 'analyst' });
  });

  test('GET and PUT are refused for a non-administrator calling the handler directly (the guard grants access.manage in production)', async () => {
    trustedIdentity.mockResolvedValue(ANALYST);
    const handlers = captureRoutes();
    const client = clientWith(STORED);
    expect((await handlers[`get ${API_ROOT}/system/access-policy`](contextWith(client), {}, response)).status).toBe(403);
    const put = await handlers[`put ${API_ROOT}/system/access-policy`](contextWith(client), { body: { roles: {}, defaultAccess: 'readonly' } }, response);
    expect(put.status).toBe(403);
    expect(client.index).not.toHaveBeenCalled();
  });

  test('PUT validates, stores the whole policy, writes an audit event and takes effect in this process at once', async () => {
    const handlers = captureRoutes();
    const client = clientWith(STORED);
    const body = { roles: { soc_tier1: ['alerts.triage', 'comments.write'], soc_rules: ['rules.manage', 'automation.operate'] }, defaultAccess: 'readonly' };
    const result = await handlers[`put ${API_ROOT}/system/access-policy`](contextWith(client), { body }, response);
    expect(result.status).toBe(200);
    expect(result.body.policy).toMatchObject({ roles: { soc_tier1: ['alerts.triage', 'comments.write'], soc_rules: ['rules.manage', 'automation.operate'] }, defaultAccess: 'readonly', updated_by: 'admin' });

    const [policyWrite, auditWrite] = client.index.mock.calls.map((call: any[]) => call[0]);
    expect(policyWrite).toMatchObject({ index: META_INDEX, id: 'access_policy', refresh: 'wait_for' });
    expect(policyWrite.body).toMatchObject({ ...body, updated_by: 'admin', source: 'workbench' });
    expect(auditWrite.index).toBe(ACTIVITY_WRITE_ALIAS);
    expect(auditWrite.body).toMatchObject({
      target_type: 'system',
      target_id: 'access_policy',
      user: 'admin',
      action: 'access_policy_updated',
      from: 'default=analyst;roles=1;soc_rules=[rules.manage]',
      to: 'default=readonly;roles=2;soc_rules=[rules.manage,automation.operate];soc_tier1=[alerts.triage,comments.write]',
    });

    // The saving process serves the new policy without waiting for the cache TTL.
    trustedIdentity.mockResolvedValue({ ...ANALYST, securityRoles: ['soc_tier1'] });
    const capabilities = await handlers[`get ${API_ROOT}/system/capabilities`]({}, {}, response);
    expect(capabilities.body.capabilities).toEqual(['alerts.triage', 'comments.write']);
    trustedIdentity.mockResolvedValue(ANALYST);
    expect((await handlers[`get ${API_ROOT}/system/capabilities`]({}, {}, response)).body.readOnly).toBe(true);
  });

  test.each([
    ['a preset role name', { roles: { wazuh_alert_manager_analyst: ['rules.manage'] }, defaultAccess: 'analyst' }, /preset role/],
    ['all_access', { roles: { all_access: [] }, defaultAccess: 'analyst' }, /preset role/],
    ['an unknown capability', { roles: { soc: ['rules.manage', 'lifecycle.manage'] }, defaultAccess: 'analyst' }, /unknown capability "lifecycle.manage"/],
    ['a malformed role name', { roles: { 'soc tier*': [] }, defaultAccess: 'analyst' }, /letters, digits/],
    ['too many roles', { roles: Object.fromEntries(Array.from({ length: 51 }, (_v, i) => [`role_${i}`, []])), defaultAccess: 'analyst' }, /At most 50 custom roles/],
  ])('PUT rejects %s with a 400 and stores nothing', async (_label, body, message) => {
    const handlers = captureRoutes();
    const client = clientWith(STORED);
    const result = await handlers[`put ${API_ROOT}/system/access-policy`](contextWith(client), { body }, response);
    expect(result.status).toBe(400);
    expect(result.body.message).toMatch(message);
    expect(client.index).not.toHaveBeenCalled();
  });

  test('PUT refuses a change that would remove the caller’s own access.manage', async () => {
    const handlers = captureRoutes();
    const client = clientWith({ roles: { soc_lead: ['access.manage', 'rules.manage'] }, defaultAccess: 'analyst' });
    // In production the guard vouches for this custom-role caller; here the handler is entered as the guard would leave it.
    const request = { body: { roles: { soc_lead: ['rules.manage'] }, defaultAccess: 'analyst' } };
    markGuardAuthorized(request, ['access.manage']);
    trustedIdentity.mockResolvedValue({ ...ANALYST, name: 'lead', securityRoles: ['soc_lead'] });
    const result = await handlers[`put ${API_ROOT}/system/access-policy`](contextWith(client), request, response);
    expect(result.status).toBe(400);
    expect(result.body.message).toContain('your own "Manage access" capability');
    expect(client.index).not.toHaveBeenCalled();

    const kept = { body: { roles: { soc_lead: ['access.manage'] }, defaultAccess: 'readonly' } };
    markGuardAuthorized(kept, ['access.manage']);
    expect((await handlers[`put ${API_ROOT}/system/access-policy`](contextWith(client), kept, response)).status).toBe(200);
  });
});
