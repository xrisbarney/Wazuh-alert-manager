import { META_INDEX } from '../../common';
import {
  ACCESS_POLICY_CACHE_TTL_MS,
  ACCESS_PRESETS,
  ALL_CAPABILITY_IDS,
  ANALYST_CAPABILITIES,
  CAPABILITIES,
  CAPABILITY_GROUPS,
  DEFAULT_ACCESS_POLICY,
  accessRoleNameProblem,
  capabilitiesForRoles,
} from '../../common/capabilities';
import {
  UNREADABLE_ACCESS_POLICY,
  getAccessPolicy,
  invalidateAccessPolicyCache,
  loadAccessPolicy,
  normaliseStoredAccessPolicy,
  primeAccessPolicyCache,
  resolveCapabilities,
  saveAccessPolicy,
  validateAccessPolicy,
} from './access_policy';
import { TrustedIdentity } from './identity';

const user = (securityRoles: string[], source: TrustedIdentity['source'] = 'security_plugin'): TrustedIdentity => ({
  name: 'u',
  securityRoles,
  backendRoles: [],
  roles: securityRoles,
  source,
});

const notFound = () => Object.assign(new Error('not found'), { meta: { statusCode: 404 } });

describe('capability catalogue', () => {
  test('ids are unique, every capability sits in a known group, and every group has one', () => {
    expect(new Set(ALL_CAPABILITY_IDS).size).toBe(ALL_CAPABILITY_IDS.length);
    const groups = CAPABILITY_GROUPS.map((group) => group.id);
    for (const capability of CAPABILITIES) {
      expect(groups).toContain(capability.group);
      expect(capability.label.length).toBeGreaterThan(0);
      expect(capability.description.length).toBeGreaterThan(0);
    }
    for (const group of groups) expect(CAPABILITIES.some((capability) => capability.group === group)).toBe(true);
  });

  test('the presets: administrators hold everything, the analyst set is the pre-capability analyst, read-only holds nothing', () => {
    const byRole = Object.fromEntries(ACCESS_PRESETS.map((preset) => [preset.role, preset.capabilities]));
    expect(Object.keys(byRole)).toEqual(['all_access', 'wazuh_alert_manager_admin', 'wazuh_alert_manager_analyst', 'wazuh_alert_manager_readonly']);
    expect(byRole.all_access).toEqual(ALL_CAPABILITY_IDS);
    expect(byRole.wazuh_alert_manager_admin).toEqual(ALL_CAPABILITY_IDS);
    expect(byRole.wazuh_alert_manager_readonly).toEqual([]);
    expect(byRole.wazuh_alert_manager_analyst).toEqual([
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
    ]);
    // Nothing administrative leaks into the analyst set.
    for (const id of ANALYST_CAPABILITIES) expect(id).not.toMatch(/^(settings|rules|automation|content|access|system)\./);
  });
});

describe('resolveCapabilities', () => {
  const policy = {
    roles: { soc_rules: ['rules.manage'], soc_tier1: ['alerts.triage', 'comments.write'], empty_role: [] },
    defaultAccess: 'analyst',
  } as any;

  test('no policy: presets and the analyst default reproduce the old tiers', () => {
    expect(resolveCapabilities(user(['all_access']), DEFAULT_ACCESS_POLICY)).toEqual(ALL_CAPABILITY_IDS);
    expect(resolveCapabilities(user(['wazuh_alert_manager_admin']), DEFAULT_ACCESS_POLICY)).toEqual(ALL_CAPABILITY_IDS);
    expect(resolveCapabilities(user(['wazuh_alert_manager_analyst']), DEFAULT_ACCESS_POLICY)).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(user(['kibana_user']), DEFAULT_ACCESS_POLICY)).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(user([]), DEFAULT_ACCESS_POLICY)).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'kibana_user']), DEFAULT_ACCESS_POLICY)).toEqual([]);
  });

  test('a custom role grants exactly its capabilities: rules without closing cases', () => {
    const held = resolveCapabilities(user(['soc_rules', 'kibana_user']), policy);
    expect(held).toEqual(['rules.manage']);
    expect(held).not.toContain('cases.close');
  });

  test('the union of every matched role, in catalogue order', () => {
    expect(resolveCapabilities(user(['soc_rules', 'soc_tier1']), policy)).toEqual(['alerts.triage', 'comments.write', 'rules.manage']);
    expect(resolveCapabilities(user(['soc_rules', 'wazuh_alert_manager_analyst']), policy)).toEqual([...ANALYST_CAPABILITIES, 'rules.manage']);
  });

  test('the read-only preset wins over every other role except the administrator presets, as it always did', () => {
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'wazuh_alert_manager_analyst']), DEFAULT_ACCESS_POLICY)).toEqual([]);
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'soc_rules']), policy)).toEqual([]);
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'kibana_user']), policy)).toEqual([]);
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'all_access']), policy)).toEqual(ALL_CAPABILITY_IDS);
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly', 'wazuh_alert_manager_admin']), policy)).toEqual(ALL_CAPABILITY_IDS);
    // An untrusted identity carrying the name is not restricted by it (it matches no role at all).
    expect(resolveCapabilities(user(['wazuh_alert_manager_readonly'], 'anonymous'), DEFAULT_ACCESS_POLICY)).toEqual(ANALYST_CAPABILITIES);
  });

  test('a matched role with no capability is a match: the default does not apply', () => {
    expect(resolveCapabilities(user(['empty_role']), policy)).toEqual([]);
  });

  test('defaultAccess decides for users with no listed role, both ways', () => {
    expect(resolveCapabilities(user(['kibana_user']), policy)).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(user(['kibana_user']), { ...policy, defaultAccess: 'readonly' })).toEqual([]);
    // Presets and custom roles are unaffected by the default.
    expect(resolveCapabilities(user(['wazuh_alert_manager_analyst']), { ...policy, defaultAccess: 'readonly' })).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(user(['soc_rules']), { ...policy, defaultAccess: 'readonly' })).toEqual(['rules.manage']);
  });

  test('an untrusted identity never matches a role, whatever role names it carries', () => {
    const anonymous = user(['all_access', 'soc_rules'], 'anonymous');
    expect(resolveCapabilities(anonymous, policy)).toEqual(ANALYST_CAPABILITIES);
    expect(resolveCapabilities(anonymous, { ...policy, defaultAccess: 'readonly' })).toEqual([]);
  });

  test('role names are matched as own keys only', () => {
    expect(capabilitiesForRoles(['constructor', 'toString', '__proto__'], { roles: {}, defaultAccess: 'readonly' })).toEqual([]);
  });
});

describe('validateAccessPolicy', () => {
  test('normalises a valid policy: capabilities de-duplicated in catalogue order', () => {
    expect(validateAccessPolicy({ roles: { 'soc:tier-1@corp/eu.west': ['comments.write', 'alerts.triage', 'comments.write'] }, defaultAccess: 'readonly' })).toEqual({
      roles: { 'soc:tier-1@corp/eu.west': ['alerts.triage', 'comments.write'] },
      defaultAccess: 'readonly',
    });
    expect(validateAccessPolicy({})).toEqual({ roles: {}, defaultAccess: 'analyst' });
    expect(validateAccessPolicy({ roles: { viewers: [] } })).toEqual({ roles: { viewers: [] }, defaultAccess: 'analyst' });
  });

  test.each([
    ['a non-object', 'nope', /must be an object/],
    ['an unknown default mode', { defaultAccess: 'admin' }, /defaultAccess must be one of analyst, readonly/],
    ['roles as a list', { roles: [] }, /roles must be an object/],
    ['a preset name', { roles: { wazuh_alert_manager_readonly: ['alerts.triage'] } }, /preset role/],
    ['all_access', { roles: { all_access: ALL_CAPABILITY_IDS } }, /preset role/],
    ['a name with a space', { roles: { 'soc tier1': [] } }, /letters, digits/],
    ['a wildcard name', { roles: { 'soc_*': [] } }, /letters, digits/],
    ['a name that is too long', { roles: { ['r'.repeat(129)]: [] } }, /at most 128 characters/],
    ['capabilities that are not a list', { roles: { soc: 'rules.manage' } }, /capabilities must be a list/],
    ['an unknown capability', { roles: { soc: ['rules.manage', 'lifecycle.manage'] } }, /unknown capability "lifecycle.manage"/],
    ['a non-string capability', { roles: { soc: [42] } }, /unknown capability "42"/],
    ['more than 50 roles', { roles: Object.fromEntries(Array.from({ length: 51 }, (_v, i) => [`role_${i}`, []])) }, /At most 50 custom roles/],
  ])('rejects %s with a 400', (_label, input, message) => {
    let thrown: any;
    try {
      validateAccessPolicy(input);
    } catch (e) {
      thrown = e;
    }
    expect(thrown?.statusCode).toBe(400);
    expect(thrown?.message).toMatch(message);
  });

  test('accepts exactly 50 roles', () => {
    const roles = Object.fromEntries(Array.from({ length: 50 }, (_v, i) => [`role_${i}`, ['comments.write']]));
    expect(Object.keys(validateAccessPolicy({ roles }).roles)).toHaveLength(50);
  });

  test('accessRoleNameProblem', () => {
    expect(accessRoleNameProblem('soc_tier1')).toBeNull();
    expect(accessRoleNameProblem('')).toMatch(/Enter a security role name/);
    expect(accessRoleNameProblem('__proto__')).toMatch(/cannot be used/);
    expect(accessRoleNameProblem('-leading')).toMatch(/letters, digits/);
  });
});

describe('normaliseStoredAccessPolicy (lenient read)', () => {
  test('drops what this build does not understand instead of failing, and never widens', () => {
    expect(
      normaliseStoredAccessPolicy({
        roles: { soc: ['rules.manage', 'future.capability', 7], 'bad name': ['rules.manage'], all_access: [], broken: 'x' },
        defaultAccess: 'something-new',
        updated_at: '2026-12-01T00:00:00.000Z',
        updated_by: 'admin',
        source: 'workbench',
      })
    ).toEqual({ roles: { soc: ['rules.manage'], broken: [] }, defaultAccess: 'readonly', updated_at: '2026-12-01T00:00:00.000Z', updated_by: 'admin' });
    expect(normaliseStoredAccessPolicy(null)).toEqual({ roles: {}, defaultAccess: 'analyst' });
    expect(normaliseStoredAccessPolicy({ roles: [] })).toEqual({ roles: {}, defaultAccess: 'analyst' });
  });
});

describe('storage and cache', () => {
  beforeEach(() => invalidateAccessPolicyCache());
  afterAll(() => {
    invalidateAccessPolicyCache();
    jest.useRealTimers();
  });

  test('loadAccessPolicy: a missing document or index is the default policy; other failures propagate', async () => {
    expect(await loadAccessPolicy({ get: jest.fn(async () => { throw notFound(); }) })).toEqual({ roles: {}, defaultAccess: 'analyst' });
    await expect(loadAccessPolicy({ get: jest.fn(async () => { throw new Error('boom'); }) })).rejects.toThrow('boom');
    const get = jest.fn(async () => ({ body: { _source: { roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' } } }));
    expect(await loadAccessPolicy({ get })).toEqual({ roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' });
    expect(get).toHaveBeenCalledWith({ index: META_INDEX, id: 'access_policy' });
  });

  test('saveAccessPolicy replaces the document (a removed role is gone) and primes the cache', async () => {
    const index = jest.fn(async () => ({}));
    const get = jest.fn();
    const saved = await saveAccessPolicy({ index, get }, { roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' }, { updatedBy: 'admin' });
    expect(saved).toMatchObject({ roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly', updated_by: 'admin' });
    const write = (index.mock.calls as any[])[0][0];
    expect(write).toMatchObject({ index: META_INDEX, id: 'access_policy', refresh: 'wait_for' });
    expect(Object.keys(write.body).sort()).toEqual(['defaultAccess', 'roles', 'source', 'updated_at', 'updated_by']);
    expect(write.body.roles).toEqual({ soc: ['rules.manage'] });
    // Served from the primed cache: no read.
    expect(await getAccessPolicy({ get })).toMatchObject({ roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' });
    expect(get).not.toHaveBeenCalled();
    await expect(saveAccessPolicy({ index }, { roles: { all_access: [] } }, { updatedBy: 'admin' })).rejects.toMatchObject({ statusCode: 400 });
    expect(index).toHaveBeenCalledTimes(1);
  });

  test('getAccessPolicy caches for the TTL, shares one in-flight read, and re-reads after expiry', async () => {
    jest.useFakeTimers();
    const get = jest.fn(async () => ({ body: { _source: { roles: { soc: ['rules.manage'] }, defaultAccess: 'analyst' } } }));
    const [a, b] = await Promise.all([getAccessPolicy({ get }), getAccessPolicy({ get })]);
    expect(a).toBe(b);
    await getAccessPolicy({ get });
    expect(get).toHaveBeenCalledTimes(1);
    jest.advanceTimersByTime(ACCESS_POLICY_CACHE_TTL_MS + 1);
    await getAccessPolicy({ get });
    expect(get).toHaveBeenCalledTimes(2);
    jest.useRealTimers();
  });

  test('getAccessPolicy never throws: unreadable with nothing cached is the fail-closed policy, and is not cached', async () => {
    const warn = jest.fn();
    const failing = { get: jest.fn(async () => { throw new Error('unavailable'); }) };
    expect(await getAccessPolicy(failing, { warn })).toBe(UNREADABLE_ACCESS_POLICY);
    expect(UNREADABLE_ACCESS_POLICY).toEqual({ roles: {}, defaultAccess: 'readonly' });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('the preset roles only'));
    expect(await getAccessPolicy(undefined)).toBe(UNREADABLE_ACCESS_POLICY);
    // The next request retries and recovers.
    const healthy = { get: jest.fn(async () => { throw notFound(); }) };
    expect(await getAccessPolicy(healthy)).toEqual({ roles: {}, defaultAccess: 'analyst' });
  });

  test('getAccessPolicy keeps the last policy read when a later read fails', async () => {
    primeAccessPolicyCache({ roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' }, -1);
    const warn = jest.fn();
    const policy = await getAccessPolicy({ get: jest.fn(async () => { throw new Error('timeout'); }) }, { warn });
    expect(policy).toEqual({ roles: { soc: ['rules.manage'] }, defaultAccess: 'readonly' });
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('the last policy read'));
  });

  test('a read that overlaps a save cannot install the pre-save document', async () => {
    let release: (value: any) => void = () => undefined;
    const get = jest.fn(() => new Promise((resolve) => { release = resolve; }));
    const pending = getAccessPolicy({ get });
    primeAccessPolicyCache({ roles: { fresh: ['comments.write'] }, defaultAccess: 'readonly' });
    release({ body: { _source: { roles: { stale: ['rules.manage'] }, defaultAccess: 'analyst' } } });
    expect(await pending).toEqual({ roles: { fresh: ['comments.write'] }, defaultAccess: 'readonly' });
    expect(await getAccessPolicy({ get })).toEqual({ roles: { fresh: ['comments.write'] }, defaultAccess: 'readonly' });
    expect(get).toHaveBeenCalledTimes(1);
  });
});
