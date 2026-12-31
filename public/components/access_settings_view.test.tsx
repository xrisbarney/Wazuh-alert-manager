/**
 * @jest-environment jsdom
 */
import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AccessSettingsView } from './access_settings_view';
import {
  ACCESS_PRESETS,
  ALL_CAPABILITY_IDS,
  ANALYST_CAPABILITIES,
  AccessPolicy,
  CAPABILITIES,
  CAPABILITY_GROUPS,
} from '../../common/capabilities';

configure({ testIdAttribute: 'data-test-subj' });

const TOTAL = ALL_CAPABILITY_IDS.length;

function body(policy: AccessPolicy) {
  return { policy, presets: ACCESS_PRESETS, catalogue: CAPABILITIES, groups: CAPABILITY_GROUPS, limits: { maxRoles: 50, roleNameMaxLength: 128 } };
}

function apiServiceWith(capabilities: any, policy: AccessPolicy = { roles: {}, defaultAccess: 'analyst' }, saveError?: any) {
  let stored = policy;
  return {
    fetchSystemCapabilities: jest.fn(async () => capabilities),
    fetchAccessPolicy: jest.fn(async () => body(stored)),
    saveAccessPolicy: jest.fn(async (next: any) => {
      if (saveError) throw saveError;
      stored = { ...next, updated_by: 'admin', updated_at: '2026-12-30T10:00:00.000Z' };
      return body(stored);
    }),
  } as any;
}

const ADMIN = { capabilities: [...ALL_CAPABILITY_IDS], isPluginAdmin: true };
const checkbox = (id: string) => screen.getByTestId(`wamAccessCap-${id}`) as HTMLInputElement;
const button = (subject: string) => screen.getByTestId(subject) as HTMLButtonElement;
const count = (role: string) => screen.getByTestId(`wamAccessRoleCount-${role}`).textContent;

async function open(api: any, onToast = jest.fn()) {
  render(<AccessSettingsView apiService={api} onToast={onToast} />);
  await waitFor(() => expect(screen.getByTestId('wamAccess')).toBeTruthy());
  return onToast;
}

function addRole(name: string) {
  fireEvent.change(screen.getByTestId('wamAccessNewRole'), { target: { value: name } });
  fireEvent.click(button('wamAccessAddRole'));
}

describe('AccessSettingsView', () => {
  test('is locked without access.manage and never asks for the policy', async () => {
    const api = apiServiceWith({ capabilities: [...ANALYST_CAPABILITIES, 'rules.manage'], isPluginAdmin: false });
    render(<AccessSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamAccessLocked')).toBeTruthy());
    expect(screen.getByText(/administered by Wazuh administrators/)).toBeTruthy();
    expect(screen.getByTestId('wamAccessLocked').textContent).toContain('"Manage access"');
    expect(api.fetchAccessPolicy).not.toHaveBeenCalled();
    expect(screen.queryByTestId('wamAccessSave')).toBeNull();
  });

  test('a failed capabilities call keeps the page locked', async () => {
    const api = apiServiceWith(null);
    api.fetchSystemCapabilities = jest.fn(async () => { throw new Error('offline'); });
    render(<AccessSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamAccessLocked')).toBeTruthy());
  });

  test('a custom role holding access.manage (not an administrator) may use the page', async () => {
    await open(apiServiceWith({ capabilities: ['access.manage'], isPluginAdmin: false }));
    expect(screen.getByTestId('wamAccessRoles')).toBeTruthy();
  });

  test('shows the two layers, the lifecycle note, and the four presets locked with their counts', async () => {
    await open(apiServiceWith(ADMIN));
    expect(screen.getByTestId('wamAccessLayers').textContent).toContain('OpenSearch index permissions');
    expect(screen.getByTestId('wamAccessLayers').textContent).toContain('wazuh_alert_manager_analyst');
    expect(screen.getByTestId('wamAccessLifecycleNote').textContent).toContain('index_management_full_access');
    expect(count('all_access')).toBe(`${TOTAL} of ${TOTAL}`);
    expect(count('wazuh_alert_manager_admin')).toBe(`${TOTAL} of ${TOTAL}`);
    expect(count('wazuh_alert_manager_analyst')).toBe(`${ANALYST_CAPABILITIES.length} of ${TOTAL}`);
    expect(count('wazuh_alert_manager_readonly')).toBe(`0 of ${TOTAL}`);
    for (const preset of ACCESS_PRESETS) expect(screen.queryByTestId(`wamAccessRoleRemove-${preset.role}`)).toBeNull();

    // The analyst preset is selected first: its checklist is shown, ticked as the preset, and cannot be edited.
    expect(screen.getByTestId('wamAccessSelectedRole').textContent).toBe('wazuh_alert_manager_analyst');
    expect(checkbox('alerts.close').checked).toBe(true);
    expect(checkbox('rules.manage').checked).toBe(false);
    expect(checkbox('alerts.close').disabled).toBe(true);
    expect(screen.queryByTestId('wamAccessUseAnalyst')).toBeNull();
    expect(button('wamAccessGroupAll-automation').disabled).toBe(true);
    // Every capability is listed with its description, under its group.
    for (const capability of CAPABILITIES) expect(screen.getByText(capability.description)).toBeTruthy();
    for (const group of CAPABILITY_GROUPS) expect(screen.getByTestId(`wamAccessGroup-${group.id}`)).toBeTruthy();
    expect(button('wamAccessSave').disabled).toBe(true);
    expect(screen.getByTestId('wamAccessMeta').textContent).toContain('Never saved');
  });

  test('add a role, tick capabilities, use group all/none, and save the whole policy', async () => {
    const api = apiServiceWith(ADMIN);
    const onToast = await open(api);

    addRole('soc_rules');
    expect(screen.getByTestId('wamAccessSelectedRole').textContent).toBe('soc_rules');
    expect(count('soc_rules')).toBe(`0 of ${TOTAL}`);
    expect(screen.getByTestId('wamAccessDirty')).toBeTruthy();
    expect(checkbox('rules.manage').disabled).toBe(false);

    fireEvent.click(checkbox('rules.manage'));
    fireEvent.click(checkbox('comments.write'));
    expect(count('soc_rules')).toBe(`2 of ${TOTAL}`);
    fireEvent.click(button('wamAccessGroupAll-automation'));
    expect(checkbox('automation.operate').checked).toBe(true);
    fireEvent.click(button('wamAccessGroupAll-cases'));
    expect(checkbox('cases.close').checked).toBe(true);
    fireEvent.click(button('wamAccessGroupNone-cases'));
    expect(checkbox('cases.close').checked).toBe(false);
    expect(checkbox('cases.edit').checked).toBe(false);

    fireEvent.click(screen.getByTestId('wamAccessDefault-readonly'));
    expect(screen.getByTestId('wamAccessDefaultHelp').textContent).toContain('view and export only');

    fireEvent.click(button('wamAccessSave'));
    await waitFor(() => expect(api.saveAccessPolicy).toHaveBeenCalledTimes(1));
    expect(api.saveAccessPolicy).toHaveBeenCalledWith({
      roles: { soc_rules: ['comments.write', 'rules.manage', 'automation.operate'] },
      defaultAccess: 'readonly',
    });
    await waitFor(() => expect(onToast).toHaveBeenCalledWith('Access policy saved', 'success', expect.stringContaining('30 seconds')));
    await waitFor(() => expect(screen.queryByTestId('wamAccessDirty')).toBeNull());
    expect(screen.getByTestId('wamAccessMeta').textContent).toContain('Last saved by admin');
    // The edited role stays selected after the save.
    expect(screen.getByTestId('wamAccessSelectedRole').textContent).toBe('soc_rules');
    expect(button('wamAccessSave').disabled).toBe(true);
  });

  test('"Use analyst set" and "Clear" fill a custom role; selecting another role shows its own list', async () => {
    await open(apiServiceWith(ADMIN, { roles: { soc_tier1: ['alerts.triage'] }, defaultAccess: 'analyst' }));
    // A stored custom role is selected first.
    expect(screen.getByTestId('wamAccessSelectedRole').textContent).toBe('soc_tier1');
    expect(checkbox('alerts.triage').checked).toBe(true);
    fireEvent.click(button('wamAccessUseAnalyst'));
    expect(count('soc_tier1')).toBe(`${ANALYST_CAPABILITIES.length} of ${TOTAL}`);
    expect(checkbox('cases.close').checked).toBe(true);
    fireEvent.click(button('wamAccessClear'));
    expect(count('soc_tier1')).toBe(`0 of ${TOTAL}`);

    fireEvent.click(button('wamAccessRoleSelect-all_access'));
    expect(screen.getByTestId('wamAccessSelectedRole').textContent).toBe('all_access');
    expect(checkbox('access.manage').checked).toBe(true);
    expect(checkbox('access.manage').disabled).toBe(true);
  });

  test('remove a role and discard restores it', async () => {
    const api = apiServiceWith(ADMIN, { roles: { soc_tier1: ['alerts.triage'], soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' });
    await open(api);
    fireEvent.click(button('wamAccessRoleRemove-soc_tier1'));
    expect(screen.queryByTestId('wamAccessRole-soc_tier1')).toBeNull();
    expect(screen.getByTestId('wamAccessDirty')).toBeTruthy();
    fireEvent.click(button('wamAccessDiscard'));
    expect(screen.getByTestId('wamAccessRole-soc_tier1')).toBeTruthy();
    expect(screen.queryByTestId('wamAccessDirty')).toBeNull();

    fireEvent.click(button('wamAccessRoleRemove-soc_tier1'));
    fireEvent.click(button('wamAccessSave'));
    await waitFor(() => expect(api.saveAccessPolicy).toHaveBeenCalledWith({ roles: { soc_rules: ['rules.manage'] }, defaultAccess: 'analyst' }));
  });

  test('rejects a preset name, a malformed name and a duplicate before anything is saved', async () => {
    const api = apiServiceWith(ADMIN, { roles: { soc_tier1: [] }, defaultAccess: 'analyst' });
    await open(api);
    addRole('wazuh_alert_manager_admin');
    expect(screen.getByText(/is a preset role/)).toBeTruthy();
    addRole('soc tier 2');
    expect(screen.getByText(/letters, digits/)).toBeTruthy();
    addRole('soc_tier1');
    expect(screen.getByText(/already listed/)).toBeTruthy();
    expect(screen.queryByTestId('wamAccessDirty')).toBeNull();
    // Typing again clears the error.
    fireEvent.change(screen.getByTestId('wamAccessNewRole'), { target: { value: 'soc_tier2' } });
    expect(screen.queryByText(/already listed/)).toBeNull();
    expect(api.saveAccessPolicy).not.toHaveBeenCalled();
  });

  test('a refused save shows the server message and keeps the draft', async () => {
    const api = apiServiceWith(ADMIN, { roles: {}, defaultAccess: 'analyst' }, { body: { message: 'This change would remove your own "Manage access" capability.' } });
    const onToast = await open(api);
    addRole('soc_rules');
    fireEvent.click(button('wamAccessSave'));
    await waitFor(() => expect(onToast).toHaveBeenCalledWith('Failed to save the access policy', 'danger', expect.stringContaining('your own "Manage access"')));
    expect(screen.getByTestId('wamAccessRole-soc_rules')).toBeTruthy();
    expect(screen.getByTestId('wamAccessDirty')).toBeTruthy();
  });

  test('a failed policy load shows the error instead of an empty editor', async () => {
    const api = apiServiceWith(ADMIN);
    api.fetchAccessPolicy = jest.fn(async () => { throw { body: { message: 'meta index unavailable' } }; });
    render(<AccessSettingsView apiService={api} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByTestId('wamAccessLoadError').textContent).toContain('meta index unavailable'));
  });
});
