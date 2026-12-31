/**
 * @jest-environment jsdom
 */
import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { EnrichmentSettingsView, ctiExplorerUrl, toPayload } from './enrichment_settings_view';

configure({ testIdAttribute: 'data-test-subj' });

function apiServiceWith(isPluginAdmin: boolean, settings: any) {
  return {
    fetchSystemCapabilities: jest.fn(async () => ({ isPluginAdmin })),
    fetchEnrichmentSettings: jest.fn(async () => settings),
    saveEnrichmentSettings: jest.fn(),
    testEnrichmentSource: jest.fn(),
    appUrl: jest.fn((path: string) => `/base${path}`),
  } as any;
}

const settings = {
  encryptionConfigured: true,
  egressAllowedHosts: ['misp.example.org'],
  sources: [
    { id: 'wazuh_cti_local', name: 'Wazuh CTI catalog (local)', kind: 'wazuh_cti_local', enabled: false, supports: ['ip', 'domain', 'url', 'hash'], cacheTtlSeconds: 3600, timeoutMs: 8000, builtIn: true },
    { id: 'misp-1', name: 'Corp MISP', kind: 'misp', enabled: true, supports: ['ip', 'hash'], cacheTtlSeconds: 600, timeoutMs: 8000, baseUrl: 'https://misp.example.org', apiKeyConfigured: true },
  ],
};

describe('EnrichmentSettingsView', () => {
  test('locks the tab for non-administrators without loading the settings form', async () => {
    const api = apiServiceWith(false, settings);
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByText(/administered by Wazuh administrators/)).toBeTruthy());
    expect(screen.queryByTestId('wamEnrichmentSave')).toBeNull();
  });

  test('lists the sources with masked credentials, the built-in marker and the egress allowlist', async () => {
    const api = apiServiceWith(true, settings);
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentSource-misp-1')).toBeTruthy());
    expect(screen.getByTestId('wamEnrichmentSource-wazuh_cti_local').textContent).toContain('built in');
    expect(screen.getByTestId('wamEnrichmentSource-misp-1').textContent).toContain('Configured');
    expect(screen.getByTestId('wamEnrichmentSource-misp-1').textContent).not.toContain('k3y');
    // Step 10.5d: name above the id (queue primary / secondary pattern), never beside it.
    const nameCell = screen.getByTestId('wamEnrichmentSource-misp-1').querySelector('[data-test-subj="wamEnrichmentSourceName"]')!;
    expect(nameCell.className).toContain('wamTablePrimary');
    // The 180px content floor only widens the column under auto layout.
    expect(screen.getByTestId('wamEnrichmentSource-misp-1').closest('table')!.className).toContain('euiTable--auto');
    expect(nameCell.querySelector('strong')!.textContent).toBe('Corp MISP');
    expect(nameCell.querySelector('.wamTableSecondary code')!.textContent).toBe('misp-1');
    expect(screen.getByTestId('wamEnrichmentSource-wazuh_cti_local').querySelector('strong .euiBadge')!.textContent).toBe('built in');
    expect(screen.getByText('misp.example.org')).toBeTruthy();
    expect(screen.getByText(/WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS/)).toBeTruthy();
    expect(screen.getByText(/private, loopback or link-local/)).toBeTruthy();
    expect((screen.getByTestId('wamEnrichmentSave') as HTMLButtonElement).disabled).toBe(true);
  });

  test('an administrator whose settings load fails sees a load error with retry, not the permission lock', async () => {
    const api = apiServiceWith(true, settings);
    api.fetchEnrichmentSettings.mockRejectedValueOnce(Object.assign(new Error('boom'), { body: { message: 'meta index unavailable' } }));
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentLoadError')).toBeTruthy());
    expect(screen.getByText('meta index unavailable')).toBeTruthy();
    expect(screen.queryByText(/administered by Wazuh administrators/)).toBeNull();
    fireEvent.click(screen.getByTestId('wamEnrichmentRetry'));
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentSource-misp-1')).toBeTruthy());
    expect(api.fetchEnrichmentSettings).toHaveBeenCalledTimes(2);
  });

  test('"Clear saved key" sends apiKey: null so the stored key is removed', async () => {
    const api = apiServiceWith(true, settings);
    api.saveEnrichmentSettings.mockResolvedValue({ ...settings, sources: settings.sources.map((s: any) => (s.id === 'misp-1' ? { ...s, apiKeyConfigured: false } : s)) });
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentSource-misp-1')).toBeTruthy());
    fireEvent.click(screen.getByLabelText('Edit Corp MISP'));
    fireEvent.click(screen.getByTestId('wamEnrichmentClearKey'));
    expect(screen.getByText('Will be cleared')).toBeTruthy();
    fireEvent.click(screen.getByTestId('wamEnrichmentApply'));
    expect(screen.getByTestId('wamEnrichmentSource-misp-1').textContent).toContain('Key cleared');
    fireEvent.click(screen.getByTestId('wamEnrichmentSave'));
    await waitFor(() => expect(api.saveEnrichmentSettings).toHaveBeenCalledTimes(1));
    const sent = api.saveEnrichmentSettings.mock.calls[0][0].sources.find((s: any) => s.id === 'misp-1');
    expect(sent.apiKey).toBeNull();
    expect(sent.apiKeyConfigured).toBeUndefined();
  });

  test('toPayload keeps the apiKey contract and the CTI Explorer link honours basePath on 5.0 builds only', () => {
    const base: any = { id: 'x', name: 'x', kind: 'misp', enabled: true, baseUrl: 'https://misp.example.org', apiKeyConfigured: true, builtIn: false };
    expect(toPayload({ ...base, apiKey: '' })).not.toHaveProperty('apiKey');
    expect(toPayload({ ...base, apiKey: undefined })).not.toHaveProperty('apiKey');
    expect(toPayload({ ...base, apiKey: 'new' }).apiKey).toBe('new');
    expect(toPayload({ ...base, apiKey: null }).apiKey).toBeNull();
    expect(toPayload(base)).not.toHaveProperty('apiKeyConfigured');
    const api = apiServiceWith(true, settings);
    const url = ctiExplorerUrl(api);
    // The checked-in build target is 4.x; a 5.0 build prepends the basePath.
    expect(url === null || url === '/base/app/cti-explorer').toBe(true);
  });
});

describe('EnrichmentSettingsView automatic enrichment (v3.1)', () => {
  const AUTO = { enabled: false, minSeverity: 'high', indicatorTypes: ['ip', 'domain', 'url', 'hash'], maxLookupsPerTick: 20, maxAgeMinutes: 60 };
  const STATUS = {
    enabled: true, tickSeconds: 30, settings: AUTO,
    status: { last_tick_at: '2026-09-01T12:00:00.000Z', records: 4, looked_up: 3, cache_hits: 1, stamped: 2, errors: [], backlog: 7, capped: true },
  };
  const autoSwitch = (): HTMLInputElement | HTMLButtonElement => screen.getByTestId('wamEnrichmentAutoEnabled') as any;
  const withAuto = (status: any = STATUS) => {
    const api = apiServiceWith(true, { ...settings, auto: AUTO });
    api.fetchEnrichmentAutoStatus = jest.fn(async () => status);
    return api;
  };

  test('a server that does not report the block shows no panel and asks for no status', async () => {
    const api = apiServiceWith(true, settings);
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentSource-misp-1')).toBeTruthy());
    expect(screen.queryByTestId('wamEnrichmentAuto')).toBeNull();
  });

  test('shows the toggle off by default with the last run next to it', async () => {
    const api = withAuto();
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentAuto')).toBeTruthy());
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentAutoStatus').textContent).toContain('4 records, 3 lookups, 1 from cache, 2 with a verdict'));
    expect(screen.getByTestId('wamEnrichmentAutoStatus').textContent).toContain('About 7 waiting (the lookup budget was used up)');
    expect(api.fetchEnrichmentAutoStatus).toHaveBeenCalledTimes(1);
    expect((screen.getByTestId('wamEnrichmentSave') as HTMLButtonElement).disabled).toBe(true);
  });

  test('says when the job has not run or is switched off in the yml', async () => {
    const never = withAuto({ ...STATUS, status: null });
    const first = render(<EnrichmentSettingsView apiService={never} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentAutoStatus').textContent).toContain('The job has not run yet.'));
    first.unmount();
    const off = withAuto({ ...STATUS, enabled: false });
    render(<EnrichmentSettingsView apiService={off} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentAutoStatus').textContent).toContain('wazuh_alert_manager.enrichment.auto.enabled'));
  });

  test('turning it on is saved with the sources in one request', async () => {
    const api = withAuto();
    api.saveEnrichmentSettings.mockResolvedValue({ ...settings, auto: { ...AUTO, enabled: true } });
    render(<EnrichmentSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamEnrichmentAuto')).toBeTruthy());
    fireEvent.click(autoSwitch());
    expect((screen.getByTestId('wamEnrichmentSave') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByTestId('wamEnrichmentSave'));
    await waitFor(() => expect(api.saveEnrichmentSettings).toHaveBeenCalledTimes(1));
    const sent = api.saveEnrichmentSettings.mock.calls[0][0];
    expect(sent.auto).toEqual({ ...AUTO, enabled: true });
    expect(sent.sources.map((source: any) => source.id)).toEqual(['wazuh_cti_local', 'misp-1']);
    await waitFor(() => expect(api.fetchEnrichmentAutoStatus).toHaveBeenCalledTimes(2));
  });
});
