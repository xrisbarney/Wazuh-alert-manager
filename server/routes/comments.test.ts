import { API_ROOT } from '../../common';
import { defineCommentRoutes, listComments } from './comments';
import { invalidateAccessPolicyCache, primeAccessPolicyCache } from '../lib/access_policy';

jest.mock('../lib/identity', () => ({ trustedIdentity: jest.fn() }));
jest.mock('../lib/index_resolution', () => ({
  ...(jest.requireActual('../lib/index_resolution') as object),
  resolveManagedDocuments: jest.fn(),
}));
jest.mock('../lib/activity', () => ({ appendActivity: jest.fn(async () => undefined) }));

/* eslint-disable @typescript-eslint/no-var-requires */
const trustedIdentity: jest.Mock = require('../lib/identity').trustedIdentity;
const resolveManagedDocuments: jest.Mock = require('../lib/index_resolution').resolveManagedDocuments;
/* eslint-enable @typescript-eslint/no-var-requires */

describe('comment pagination', () => {
  test('paginates 201 comments without materializing an unbounded result', async () => {
    const hits = Array.from({ length: 201 }, (_, index) => ({
      _id: `comment-${index}`,
      _source: { event_type: 'comment', alert_id: 'a1', text: String(index), author: 'analyst', created_at: '2026-08-28T00:00:00Z' },
      sort: [index, `comment-${index}`],
    }));
    const search = jest
      .fn()
      .mockResolvedValueOnce({ body: { hits: { total: { value: 201, relation: 'eq' }, hits } } })
      .mockResolvedValueOnce({ body: { hits: { total: { value: 201, relation: 'eq' }, hits: [hits[200]] } } });

    const first = await listComments({ search } as any, { alertId: 'a1' });
    expect(search.mock.calls[0][0].body.sort).toEqual([
      { created_at: { order: 'asc' } },
      { _doc: { order: 'asc' } },
    ]);
    expect(JSON.stringify(search.mock.calls[0][0].body.sort)).not.toContain('_id');
    expect(first.comments).toHaveLength(200);
    expect(first).toEqual(expect.objectContaining({ total: 201, truncated: true }));
    expect(first.nextCursor).toEqual(expect.any(String));

    const second = await listComments({ search } as any, { alertId: 'a1' }, { cursor: first.nextCursor! });
    expect(second.comments.map((comment) => comment.id)).toEqual(['comment-200']);
    expect(second).toEqual(expect.objectContaining({ total: 201, truncated: false, nextCursor: null }));
    expect(search.mock.calls[1][0].body.search_after).toEqual([199, 'comment-199']);
    await expect(listComments({ search } as any, { caseId: 'a1' }, { cursor: first.nextCursor! })).rejects.toThrow(/mismatched/i);
  });
});

describe('DELETE /comments/{id}: the author, or a user holding content.moderate', () => {
  const who = (name: string, securityRoles: string[], source = 'security_plugin') => ({ name, roles: [], securityRoles, backendRoles: [], source });
  const response = {
    ok: (payload: any) => ({ status: 200, ...payload }),
    forbidden: (payload: any) => ({ status: 403, ...payload }),
    notFound: (payload: any) => ({ status: 404, ...payload }),
    customError: (payload: any) => ({ status: payload.statusCode, ...payload }),
  };

  function setup() {
    let remove: any;
    const register = (method: string) => (config: any, handler: any) => {
      if (method === 'delete' && config.path === `${API_ROOT}/comments/{id}`) remove = handler;
    };
    defineCommentRoutes({ get: register('get'), post: register('post'), put: register('put'), delete: register('delete') } as any);
    const client = { delete: jest.fn(async () => ({})) };
    resolveManagedDocuments.mockResolvedValue(
      new Map([['c1', { index: 'wazuh-alert-manager-v2-activity-000001', source: { event_type: 'comment', author: 'alice', alert_id: 'a1' } }]])
    );
    const call = () => remove({ core: { opensearch: { client: { asCurrentUser: client } } } }, { params: { id: 'c1' } }, response);
    return { client, call };
  }

  beforeEach(() => primeAccessPolicyCache({ roles: { soc_lead: ['comments.write', 'content.moderate'], soc_tier1: ['comments.write'] }, defaultAccess: 'analyst' }));
  afterAll(() => invalidateAccessPolicyCache());

  test('the author deletes their own comment', async () => {
    const { client, call } = setup();
    trustedIdentity.mockResolvedValue(who('alice', ['soc_tier1']));
    expect((await call()).status).toBe(200);
    expect(client.delete).toHaveBeenCalledWith({ index: 'wazuh-alert-manager-v2-activity-000001', id: 'c1' });
  });

  test('someone else is refused without content.moderate, whatever else their role holds', async () => {
    const { client, call } = setup();
    for (const identity of [who('bob', ['soc_tier1']), who('bob', ['wazuh_alert_manager_analyst']), who('bob', ['kibana_user'])]) {
      trustedIdentity.mockResolvedValue(identity);
      const result = await call();
      expect(result.status).toBe(403);
      expect(result.body.message).toContain('"Moderate content" capability');
    }
    expect(client.delete).not.toHaveBeenCalled();
  });

  test('a custom role holding content.moderate, and the administrator presets, may delete it', async () => {
    for (const identity of [who('lead', ['soc_lead']), who('root', ['all_access']), who('padmin', ['wazuh_alert_manager_admin'])]) {
      const { client, call } = setup();
      trustedIdentity.mockResolvedValue(identity);
      expect((await call()).status).toBe(200);
      expect(client.delete).toHaveBeenCalledTimes(1);
    }
  });

  test('an untrusted identity is refused even when its name matches the author', async () => {
    const { client, call } = setup();
    trustedIdentity.mockResolvedValue(who('alice', ['all_access'], 'anonymous'));
    expect((await call()).status).toBe(403);
    expect(client.delete).not.toHaveBeenCalled();
  });
});
