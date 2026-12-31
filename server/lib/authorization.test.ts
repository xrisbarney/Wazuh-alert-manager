import {
  accessFor,
  canManageLifecycle,
  hasCapability,
  isPluginAdmin,
  markGuardAuthorized,
  missingCapabilityMessage,
  READ_ONLY_MESSAGE,
  requestAccess,
  requireCapability,
  requirePluginAdmin,
} from './authorization';
import { invalidateAccessPolicyCache, primeAccessPolicyCache, resolveCapabilities } from './access_policy';
import { ALL_CAPABILITY_IDS, ANALYST_CAPABILITIES, DEFAULT_ACCESS_POLICY } from '../../common/capabilities';
import { TrustedIdentity } from './identity';

const identity = (securityRoles: string[], backendRoles: string[] = []): TrustedIdentity => ({
  name: 'test',
  securityRoles,
  backendRoles,
  roles: [...securityRoles, ...backendRoles],
  source: 'security_plugin',
});

/** The access of an identity when no policy document exists (the upgrade path). */
const withoutPolicy = (who: TrustedIdentity) => accessFor(who, resolveCapabilities(who, DEFAULT_ACCESS_POLICY));

describe('Wazuh/OpenSearch role gating', () => {
  test('allows mapped cluster administrators', () => {
    expect(isPluginAdmin(identity(['all_access'], ['wazuh-admins']))).toBe(true);
    expect(canManageLifecycle(identity(['all_access'], ['wazuh-admins']))).toBe(true);
    expect(withoutPolicy(identity(['all_access'])).isAdmin).toBe(true);
  });

  test('allows the existing delegated index-management role for lifecycle only', () => {
    const delegated = identity(['index_management_full_access'], ['security-operations']);
    expect(canManageLifecycle(delegated)).toBe(true);
    expect(isPluginAdmin(delegated)).toBe(false);
    // Lifecycle is not a capability: the role grants nothing beyond the default access.
    expect(Array.from(withoutPolicy(delegated).capabilities)).toEqual(ANALYST_CAPABILITIES);
  });

  test('does not trust arbitrary IdP or LDAP group names without an effective role mapping', () => {
    const grouped = identity(['readall'], ['admin', 'wazuh-admins', 'all_access']);
    expect(canManageLifecycle(grouped)).toBe(false);
    expect(isPluginAdmin(grouped)).toBe(false);
    expect(withoutPolicy(grouped).isAdmin).toBe(false);
  });

  test('the plugin admin role administers the plugin without all_access, but not lifecycle', () => {
    const admin = identity(['wazuh_alert_manager_admin', 'kibana_user']);
    expect(isPluginAdmin(admin)).toBe(true);
    expect(canManageLifecycle(admin)).toBe(false);
    expect(Array.from(withoutPolicy(admin).capabilities)).toEqual(ALL_CAPABILITY_IDS);
    expect(withoutPolicy(admin).readOnly).toBe(false);
  });

  test('the plugin roles count only as effective security roles, never as backend role names', () => {
    const spoofed = identity(['kibana_user'], ['wazuh_alert_manager_admin', 'wazuh_alert_manager_readonly']);
    expect(isPluginAdmin(spoofed)).toBe(false);
    const access = withoutPolicy(spoofed);
    expect(access.isAdmin).toBe(false);
    expect(access.readOnly).toBe(false);
    expect(Array.from(access.capabilities)).toEqual(ANALYST_CAPABILITIES);
  });

  test('the read-only role holds no capability; analysts and the analyst role hold the analyst set', () => {
    expect(withoutPolicy(identity(['wazuh_alert_manager_readonly', 'kibana_user'])).readOnly).toBe(true);
    expect(withoutPolicy(identity(['wazuh_alert_manager_readonly'])).capabilities.size).toBe(0);
    for (const roles of [['kibana_user'], ['wazuh_alert_manager_analyst']]) {
      const access = withoutPolicy(identity(roles));
      expect(access.readOnly).toBe(false);
      expect(access.isAdmin).toBe(false);
      expect(Array.from(access.capabilities)).toEqual(ANALYST_CAPABILITIES);
    }
  });

  test('an administrator is never read-only, even when also mapped to the read-only role', () => {
    expect(withoutPolicy(identity(['all_access', 'wazuh_alert_manager_readonly'])).isAdmin).toBe(true);
    expect(withoutPolicy(identity(['wazuh_alert_manager_admin', 'wazuh_alert_manager_readonly'])).readOnly).toBe(false);
  });

  test('lifecycle delegation alone does not lift the read-only role', () => {
    const viewer = identity(['index_management_full_access', 'wazuh_alert_manager_readonly']);
    expect(canManageLifecycle(viewer)).toBe(true);
    expect(withoutPolicy(viewer).readOnly).toBe(true);
  });

  test('an identity the Security plugin did not name matches no role: default access only, never admin', () => {
    const anonymous: TrustedIdentity = {
      name: 'dashboard_user',
      securityRoles: ['wazuh_alert_manager_admin', 'wazuh_alert_manager_readonly', 'all_access'],
      backendRoles: [],
      roles: [],
      source: 'anonymous',
    };
    expect(isPluginAdmin(anonymous)).toBe(false);
    expect(canManageLifecycle(anonymous)).toBe(false);
    const access = withoutPolicy(anonymous);
    expect(access.isAdmin).toBe(false);
    expect(Array.from(access.capabilities)).toEqual(ANALYST_CAPABILITIES);
    // A custom role cannot reach it either, and a read-only default leaves it with nothing.
    const strict = resolveCapabilities(anonymous, { roles: { all_ops: ['rules.manage'] }, defaultAccess: 'readonly' });
    expect(strict).toEqual([]);
  });
});

/** A request context: the Security account call names a user with `roles`; the internal client serves `policySource`. */
function contextFor(roles: string[] | null, policySource?: Record<string, unknown> | Error | null): any {
  const account = roles
    ? jest.fn().mockResolvedValue({ body: { user_name: 'someone', roles, backend_roles: [] } })
    : jest.fn().mockRejectedValue(new Error('security plugin disabled'));
  const get = jest.fn(async () => {
    if (policySource instanceof Error) throw policySource;
    if (!policySource) throw Object.assign(new Error('not found'), { meta: { statusCode: 404 } });
    return { body: { _source: policySource } };
  });
  return {
    core: { opensearch: { client: { asCurrentUser: { transport: { request: account }, get: jest.fn() }, asInternalUser: { get } } } },
    wazuhAlertManager: { logger: { warn: jest.fn() } },
    account,
    policyGet: get,
  };
}

describe('requestAccess / hasCapability / requireCapability', () => {
  beforeEach(() => invalidateAccessPolicyCache());
  afterAll(() => invalidateAccessPolicyCache());

  test('reads the policy with the INTERNAL client, never the caller client, once per request', async () => {
    const context = contextFor(['soc_rules'], { roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' });
    const request = {} as any;
    const access = await requestAccess(context, request);
    expect(Array.from(access.capabilities)).toEqual(['rules.manage']);
    expect(await hasCapability(context, request, 'rules.manage')).toBe(true);
    expect(await hasCapability(context, request, 'cases.close')).toBe(false);
    expect(context.policyGet).toHaveBeenCalledTimes(1);
    expect(context.core.opensearch.client.asCurrentUser.get).not.toHaveBeenCalled();
    // Same request object: the same resolution, no second account lookup through requestAccess.
    expect(await requestAccess(context, request)).toBe(access);
  });

  test('the policy is cached across requests for the TTL', async () => {
    const context = contextFor(['soc_rules'], { roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' });
    await requestAccess(context, {} as any);
    await requestAccess(context, {} as any);
    expect(context.policyGet).toHaveBeenCalledTimes(1);
  });

  test('no policy document: every existing user keeps exactly what they had', async () => {
    for (const [roles, expected] of [
      [['all_access'], ALL_CAPABILITY_IDS],
      [['wazuh_alert_manager_admin'], ALL_CAPABILITY_IDS],
      [['wazuh_alert_manager_analyst'], ANALYST_CAPABILITIES],
      [['kibana_user', 'some_custom_role'], ANALYST_CAPABILITIES],
      [['wazuh_alert_manager_readonly'], []],
    ] as Array<[string[], readonly string[]]>) {
      invalidateAccessPolicyCache();
      const access = await requestAccess(contextFor(roles, null), {} as any);
      expect({ roles, capabilities: Array.from(access.capabilities) }).toEqual({ roles, capabilities: expected });
    }
    // Security plugin absent: the anonymous identity works as before (analyst level, never admin).
    invalidateAccessPolicyCache();
    const anonymous = await requestAccess(contextFor(null, null), {} as any);
    expect(anonymous.identity.source).toBe('anonymous');
    expect(Array.from(anonymous.capabilities)).toEqual(ANALYST_CAPABILITIES);
  });

  test('fails closed when the policy cannot be read: presets still work, unlisted users get nothing', async () => {
    const outage = new Error('cluster_block_exception');
    const analyst = contextFor(['kibana_user'], outage);
    const access = await requestAccess(analyst, {} as any);
    expect(access.readOnly).toBe(true);
    expect(analyst.wazuhAlertManager.logger.warn).toHaveBeenCalledWith(expect.stringContaining('could not read access_policy'));
    expect((await requestAccess(contextFor(['wazuh_alert_manager_analyst'], outage), {} as any)).capabilities.has('alerts.close')).toBe(true);
    expect((await requestAccess(contextFor(['all_access'], outage), {} as any)).isAdmin).toBe(true);
    // A context without an internal client is the same failure, not an open door.
    expect((await requestAccess({ core: { opensearch: { client: { asCurrentUser: analyst.core.opensearch.client.asCurrentUser } } } } as any, {} as any)).readOnly).toBe(true);
  });

  test('a failed read after a good one keeps the last policy read', async () => {
    primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' }, -1);
    const access = await requestAccess(contextFor(['soc_rules'], new Error('timeout')), {} as any);
    expect(Array.from(access.capabilities)).toEqual(['rules.manage']);
  });

  test('requireCapability returns the identity or throws a 403 naming the capability', async () => {
    primeAccessPolicyCache({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' });
    const context = contextFor(['soc_rules']);
    expect((await requireCapability(context, {} as any, 'rules.manage')).name).toBe('someone');
    await expect(requireCapability(context, {} as any, 'cases.close')).rejects.toMatchObject({
      statusCode: 403,
      message: missingCapabilityMessage(['cases.close']),
    });
    await expect(requireCapability(contextFor(['wazuh_alert_manager_readonly']), {} as any, 'cases.close')).rejects.toMatchObject({
      statusCode: 403,
      message: READ_ONLY_MESSAGE,
    });
  });

  test('missingCapabilityMessage names every missing capability by its label', () => {
    expect(missingCapabilityMessage(['alerts.close'])).toBe(
      'This action needs the "Close findings" capability. An administrator can grant it to one of your roles under Settings > Access.'
    );
    expect(missingCapabilityMessage(['alerts.triage', 'alerts.close'])).toContain('"Triage findings" and "Close findings" capabilities');
  });
});

describe('requirePluginAdmin', () => {
  beforeEach(() => invalidateAccessPolicyCache());

  test('standalone: accepts the plugin admin role and returns the identity', async () => {
    const result = await requirePluginAdmin(contextFor(['wazuh_alert_manager_admin']), {} as any);
    expect(result.name).toBe('someone');
  });

  test('standalone: rejects an analyst with a 403', async () => {
    await expect(requirePluginAdmin(contextFor(['wazuh_alert_manager_analyst']), {} as any)).rejects.toMatchObject({
      statusCode: 403,
      message: 'Administrator permission is required for this operation.',
    });
  });

  test('standalone: a custom role holding every capability is still refused (only the guard can vouch for a request)', async () => {
    primeAccessPolicyCache({ roles: { soc_admin: [...ALL_CAPABILITY_IDS] }, defaultAccess: 'analyst' });
    await expect(requirePluginAdmin(contextFor(['soc_admin']), {} as any)).rejects.toMatchObject({ statusCode: 403 });
  });

  test('honours a request the guard authorized against an administrative capability', async () => {
    const request = {} as any;
    markGuardAuthorized(request, ['rules.manage']);
    expect((await requirePluginAdmin(contextFor(['soc_rules']), request)).name).toBe('someone');
    // The marker belongs to that request object only.
    await expect(requirePluginAdmin(contextFor(['soc_rules']), {} as any)).rejects.toMatchObject({ statusCode: 403 });
  });

  test('an analyst-level requirement never satisfies the administrator check', async () => {
    const request = {} as any;
    markGuardAuthorized(request, ['comments.write']);
    markGuardAuthorized(request, ['cases.create', 'cases.tasks']);
    markGuardAuthorized(request, []);
    await expect(requirePluginAdmin(contextFor(['wazuh_alert_manager_analyst']), request)).rejects.toMatchObject({ statusCode: 403 });
  });
});
