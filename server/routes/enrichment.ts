import { schema } from '@osd/config-schema';
import { IRouter } from '../../../../src/core/server';
import {
  API_ROOT,
  ENRICHMENT_AUTO_SEVERITY_BANDS,
  ENRICHMENT_LOOKUP_TYPES,
  ENRICHMENT_MAX_SOURCES,
  ENRICHMENT_SETTINGS_DOC_ID,
  ENRICHMENT_SOURCE_KINDS,
  ENRICHMENT_VERDICTS,
} from '../../common';
import type { EnrichmentAutoStatusResponse, EnrichmentSettingsResponse } from '../../common';
import { requirePluginAdmin } from '../lib/authorization';
import { appendActivity } from '../lib/activity';
import { readEgressAllowedHosts } from '../lib/egress/url_policy';
import { getCurrentUsername } from '../lib/opensearch';
import { getEncryptionKey } from '../lib/secrets_config';
import { enrichmentSettings, normaliseEnrichmentAuto, runEnrichmentLookup, testEnrichmentSource, withBuiltInSources } from '../lib/enrichment';
import { lookupAndStoreAlertEnrichment } from '../lib/enrichment/alert_lookup';
import { getEnrichmentAutoRuntime, readEnrichmentAutoStatus } from '../lib/enrichment/auto';

// The stored lookup lives in lib/ since v3.1 (the automatic job runs it too).
export { ENRICHMENT_WRITE_ATTEMPTS, lookupAndStoreAlertEnrichment } from '../lib/enrichment/alert_lookup';

const lookupTypeSchema = schema.oneOf(ENRICHMENT_LOOKUP_TYPES.map((type) => schema.literal(type)) as any);

/**
 * PUT body: the whole source list. Shape only; `normaliseEnrichmentSettings`
 * (run inside the settings doc write) does the semantic checks (kind
 * capabilities, egress policy on URLs, bounds) and answers 400.
 */
const sourceSchema = schema.object(
  {
    id: schema.string({ minLength: 1, maxLength: 64 }),
    name: schema.string({ minLength: 1, maxLength: 120 }),
    kind: schema.oneOf(ENRICHMENT_SOURCE_KINDS.map((kind) => schema.literal(kind)) as any),
    enabled: schema.boolean({ defaultValue: false }),
    supports: schema.maybe(schema.arrayOf(lookupTypeSchema, { maxSize: ENRICHMENT_LOOKUP_TYPES.length })),
    cacheTtlSeconds: schema.maybe(schema.number()),
    timeoutMs: schema.maybe(schema.number()),
    baseUrl: schema.maybe(schema.string({ maxLength: 2048 })),
    urlTemplate: schema.maybe(schema.string({ maxLength: 2048 })),
    headers: schema.maybe(schema.recordOf(schema.string({ maxLength: 128 }), schema.string({ maxLength: 2048 }))),
    verdictPath: schema.maybe(schema.string({ maxLength: 512 })),
    scorePath: schema.maybe(schema.string({ maxLength: 512 })),
    tagsPath: schema.maybe(schema.string({ maxLength: 512 })),
    linkPath: schema.maybe(schema.string({ maxLength: 512 })),
    allowInsecure: schema.maybe(schema.boolean()),
    verdictMap: schema.maybe(
      schema.recordOf(schema.string({ maxLength: 256 }), schema.oneOf(ENRICHMENT_VERDICTS.map((v) => schema.literal(v)) as any))
    ),
    /** New plaintext key; '' or absent keeps the stored one, null clears it. */
    apiKey: schema.maybe(schema.nullable(schema.string({ maxLength: 4096 }))),
    /** Echoed read-only flags are accepted and ignored. */
    apiKeyConfigured: schema.maybe(schema.boolean()),
    builtIn: schema.maybe(schema.boolean()),
  },
  { unknowns: 'forbid' }
);

/**
 * Automatic enrichment (v3.1). Shape only; `normaliseEnrichmentAuto` clamps
 * the numbers and checks the rest. Optional: a body without it leaves the
 * stored block as it is.
 */
const autoSchema = schema.object(
  {
    enabled: schema.boolean({ defaultValue: false }),
    minSeverity: schema.maybe(schema.oneOf(ENRICHMENT_AUTO_SEVERITY_BANDS.map((band) => schema.literal(band)) as any)),
    indicatorTypes: schema.maybe(schema.arrayOf(lookupTypeSchema, { maxSize: ENRICHMENT_LOOKUP_TYPES.length })),
    maxLookupsPerTick: schema.maybe(schema.number()),
    maxAgeMinutes: schema.maybe(schema.number()),
  },
  { unknowns: 'forbid' }
);

function failure(response: any, e: any) {
  const statusCode = e?.statusCode || e?.meta?.statusCode || 500;
  if (statusCode === 400) return response.badRequest({ body: { message: e.message } });
  if (statusCode === 403) return response.forbidden({ body: { message: e.message } });
  if (statusCode === 404) return response.notFound({ body: { message: e.message } });
  return response.customError({ statusCode, body: { message: e.message } });
}

function settingsBody(masked: any): EnrichmentSettingsResponse {
  return {
    sources: withBuiltInSources(masked.sources || []) as any,
    auto: normaliseEnrichmentAuto(masked.auto),
    encryptionConfigured: Boolean(getEncryptionKey()),
    egressAllowedHosts: readEgressAllowedHosts(),
    updated_at: masked.updated_at,
    updated_by: masked.updated_by,
  };
}

export function defineEnrichmentRoutes(router: IRouter) {
  router.get({ path: `${API_ROOT}/enrichment/settings`, validate: false }, async (context, request, response) => {
    try {
      await requirePluginAdmin(context, request);
      const client = context.core.opensearch.client.asCurrentUser;
      return response.ok({ body: settingsBody(await enrichmentSettings.read(client)) });
    } catch (e: any) {
      return failure(response, e);
    }
  });

  router.put(
    {
      path: `${API_ROOT}/enrichment/settings`,
      validate: {
        body: schema.object({
          sources: schema.arrayOf(sourceSchema, { maxSize: ENRICHMENT_MAX_SOURCES }),
          auto: schema.maybe(autoSchema),
        }),
      },
    },
    async (context, request, response) => {
      try {
        const identity = await requirePluginAdmin(context, request);
        const client = context.core.opensearch.client.asCurrentUser;
        const { sources, auto } = request.body as any;
        const masked = await enrichmentSettings.write(client, auto === undefined ? { sources } : { sources, auto }, { actor: identity.name });
        await appendActivity(client, {
          targetType: 'system',
          targetId: ENRICHMENT_SETTINGS_DOC_ID,
          user: identity.name,
          action: 'enrichment_settings_updated',
          to: String((masked.sources || []).length),
        });
        return response.ok({ body: settingsBody(masked) });
      } catch (e: any) {
        return failure(response, e);
      }
    }
  );

  // What the automatic job did on its last tick. Administrators only, like
  // the settings it sits next to.
  router.get({ path: `${API_ROOT}/enrichment/auto/status`, validate: false }, async (context, request, response) => {
    try {
      await requirePluginAdmin(context, request);
      const client = context.core.opensearch.client.asCurrentUser;
      const [masked, status] = await Promise.all([enrichmentSettings.read(client), readEnrichmentAutoStatus(client)]);
      const body: EnrichmentAutoStatusResponse = {
        ...getEnrichmentAutoRuntime(),
        settings: normaliseEnrichmentAuto((masked as any).auto),
        status,
      };
      return response.ok({ body });
    } catch (e: any) {
      return failure(response, e);
    }
  });

  router.post(
    {
      path: `${API_ROOT}/enrichment/lookup`,
      validate: {
        query: schema.object({ refresh: schema.maybe(schema.boolean()) }),
        body: schema.object({
          type: lookupTypeSchema,
          value: schema.string({ minLength: 1, maxLength: 2048 }),
          sourceIds: schema.maybe(schema.arrayOf(schema.string({ minLength: 1, maxLength: 64 }), { maxSize: ENRICHMENT_MAX_SOURCES + 1 })),
        }),
      },
    },
    async (context, request, response) => {
      try {
        const client = context.core.opensearch.client.asCurrentUser;
        const { type, value, sourceIds } = request.body as any;
        const refresh = (request.query as any)?.refresh === true;
        return response.ok({ body: await runEnrichmentLookup(client, { type, value, sourceIds, refresh }) });
      } catch (e: any) {
        return failure(response, e);
      }
    }
  );

  router.post(
    {
      path: `${API_ROOT}/enrichment/alerts/{alertId}/lookup`,
      validate: {
        params: schema.object({ alertId: schema.string({ minLength: 1, maxLength: 256 }) }),
        query: schema.object({ refresh: schema.maybe(schema.boolean()) }),
        body: schema.object({
          type: lookupTypeSchema,
          value: schema.string({ minLength: 1, maxLength: 2048 }),
          sourceIds: schema.maybe(schema.arrayOf(schema.string({ minLength: 1, maxLength: 64 }), { maxSize: ENRICHMENT_MAX_SOURCES + 1 })),
        }),
      },
    },
    async (context, request, response) => {
      try {
        const client = context.core.opensearch.client.asCurrentUser;
        const user = await getCurrentUsername(context, request);
        const { alertId } = request.params as any;
        const { type, value, sourceIds } = request.body as any;
        const refresh = (request.query as any)?.refresh === true;
        return response.ok({ body: await lookupAndStoreAlertEnrichment(client, { alertId, type, value, sourceIds, refresh, user }) });
      } catch (e: any) {
        return failure(response, e);
      }
    }
  );

  router.post(
    {
      path: `${API_ROOT}/enrichment/test/{sourceId}`,
      validate: { params: schema.object({ sourceId: schema.string({ minLength: 1, maxLength: 64 }) }) },
    },
    async (context, request, response) => {
      try {
        await requirePluginAdmin(context, request);
        const client = context.core.opensearch.client.asCurrentUser;
        const { sourceId } = request.params as any;
        return response.ok({ body: await testEnrichmentSource(client, sourceId) });
      } catch (e: any) {
        return failure(response, e);
      }
    }
  );
}
