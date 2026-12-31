import React, { useEffect, useMemo, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiButtonGroup,
  EuiButtonIcon,
  EuiCallOut,
  EuiCheckbox,
  EuiCode,
  EuiFieldText,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiIcon,
  EuiLoadingSpinner,
  EuiPanel,
  EuiSpacer,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import {
  ACCESS_POLICY_MAX_ROLES,
  ACCESS_PRESETS,
  ANALYST_CAPABILITIES,
  AccessDefaultMode,
  AccessPolicy,
  AccessPolicyResponse,
  AccessPreset,
  CAPABILITIES,
  CAPABILITY_GROUPS,
  CapabilityDefinition,
  CapabilityId,
  ROLE_PLUGIN_ANALYST,
  accessRoleNameProblem,
  sortCapabilities,
} from '../../common/capabilities';
import { AlertsApiService } from '../services/api';
import { formatRelative } from '../design';
import { capabilityAdminHelp, capabilityGranted } from '../permissions';
import { SettingsFormActions, SettingsPageHeader } from './settings_page';

/**
 * Settings > Access: which plugin capabilities each OpenSearch Security role
 * holds. The four preset roles are fixed and shown locked; an administrator
 * adds custom role names and ticks capabilities for them, and chooses what a
 * user with no listed role may do. The page edits a draft and saves the whole
 * policy at once (`PUT /system/access-policy`, needs `access.manage`).
 */

interface Props {
  apiService: AlertsApiService;
  onToast: (title: string, color: 'success' | 'danger' | 'primary', text?: string) => void;
}

type Roles = Record<string, CapabilityId[]>;

interface Draft {
  defaultAccess: AccessDefaultMode;
  roles: Roles;
}

const ADMIN_HELP = capabilityAdminHelp('access.manage');

const DEFAULT_MODE_OPTIONS = [
  { id: 'analyst', label: 'Analyst (default)' },
  { id: 'readonly', label: 'Read-only' },
];

/** DOM id prefix of the two default-mode buttons (`EuiButtonGroup` option ids are element ids). */
const DEFAULT_MODE_ID_PREFIX = 'wamAccessDefault-';

const DEFAULT_MODE_HELP: Record<AccessDefaultMode, string> = {
  analyst:
    'A signed-in user whose roles match none of the roles below works as an analyst: triage, cases, comments, enrichment lookups and AI analysis.',
  readonly:
    'A signed-in user whose roles match none of the roles below can view and export only. Map people to a preset or custom role to let them work.',
};

function toDraft(policy: AccessPolicy): Draft {
  const roles: Roles = {};
  for (const name of Object.keys(policy.roles || {})) roles[name] = sortCapabilities(policy.roles[name] || []);
  return { defaultAccess: policy.defaultAccess === 'readonly' ? 'readonly' : 'analyst', roles };
}

/** Order-independent comparison key of a draft. */
function draftKey(draft: Draft): string {
  const names = Object.keys(draft.roles).sort();
  return JSON.stringify([draft.defaultAccess, names.map((name) => [name, sortCapabilities(draft.roles[name])])]);
}

interface RoleRow {
  name: string;
  preset: AccessPreset | null;
  capabilities: readonly CapabilityId[];
}

export const AccessSettingsView: React.FC<Props> = ({ apiService, onToast }) => {
  const [loading, setLoading] = useState(true);
  const [capabilitiesLoaded, setCapabilitiesLoaded] = useState(false);
  const [canAdminister, setCanAdminister] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [response, setResponse] = useState<AccessPolicyResponse | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [selected, setSelected] = useState<string>(ROLE_PLUGIN_ANALYST);
  const [newRole, setNewRole] = useState('');
  const [newRoleError, setNewRoleError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const apply = (res: AccessPolicyResponse, keepSelection: boolean) => {
    const next = toDraft(res.policy);
    setResponse(res);
    setDraft(next);
    setSelected((current) => {
      if (keepSelection && (next.roles[current] || ACCESS_PRESETS.some((preset) => preset.role === current))) return current;
      const firstCustom = Object.keys(next.roles).sort()[0];
      return firstCustom || ROLE_PLUGIN_ANALYST;
    });
  };

  useEffect(() => {
    let live = true;
    (async () => {
      let granted = false;
      try {
        granted = capabilityGranted(await apiService.fetchSystemCapabilities(), 'access.manage');
      } catch (e) {
        granted = false;
      }
      if (!live) return;
      setCanAdminister(granted);
      setCapabilitiesLoaded(true);
      if (granted) {
        try {
          const res = await apiService.fetchAccessPolicy();
          if (!live) return;
          apply(res, false);
          setLoadError(null);
        } catch (e: any) {
          if (live) setLoadError(e?.body?.message || e?.message || 'Failed to load the access policy');
        }
      }
      if (live) setLoading(false);
    })();
    return () => {
      live = false;
    };
  }, [apiService]);

  const catalogue: readonly CapabilityDefinition[] = response?.catalogue?.length ? response.catalogue : CAPABILITIES;
  const groups = response?.groups?.length ? response.groups : CAPABILITY_GROUPS;
  const presets: readonly AccessPreset[] = response?.presets?.length ? response.presets : ACCESS_PRESETS;
  const maxRoles = response?.limits?.maxRoles ?? ACCESS_POLICY_MAX_ROLES;
  const total = catalogue.length;

  const rows: RoleRow[] = useMemo(() => {
    if (!draft) return [];
    return [
      ...presets.map((preset) => ({ name: preset.role, preset, capabilities: preset.capabilities })),
      ...Object.keys(draft.roles)
        .sort()
        .map((name) => ({ name, preset: null, capabilities: draft.roles[name] })),
    ];
  }, [draft, presets]);

  if (loading) return <div className="wamSettingsLoading"><EuiLoadingSpinner size="xl" /></div>;

  const header = (
    <SettingsPageHeader
      title="Access"
      description="Decide which OpenSearch Security roles may triage, close, manage cases, run automation and change each settings page."
      testSubj="wamAccessHeader"
    />
  );

  if (!capabilitiesLoaded || !canAdminister) {
    return (
      <div className="wamSettingsPage wamAccess">
        {header}
        <EuiCallOut size="s" color="warning" iconType="lock" title="Access is administered by Wazuh administrators" data-test-subj="wamAccessLocked">
          <p>{ADMIN_HELP} What your own role may do is unchanged by this page being locked.</p>
        </EuiCallOut>
      </div>
    );
  }

  if (loadError || !response || !draft) {
    return (
      <div className="wamSettingsPage wamAccess">
        {header}
        <EuiCallOut size="s" color="danger" iconType="alert" title="Failed to load the access policy" data-test-subj="wamAccessLoadError">
          <p>{loadError || 'The server sent no policy.'}</p>
        </EuiCallOut>
      </div>
    );
  }

  const saved = toDraft(response.policy);
  const dirty = draftKey(draft) !== draftKey(saved);
  const customCount = Object.keys(draft.roles).length;
  const current = rows.find((row) => row.name === selected) || rows[0];
  const locked = Boolean(current.preset);
  const held = new Set<string>(current.capabilities);

  const setRoleCapabilities = (name: string, ids: Iterable<string>) => {
    setDraft({ ...draft, roles: { ...draft.roles, [name]: sortCapabilities(ids) } });
  };

  const toggle = (id: CapabilityId, on: boolean) => {
    if (locked) return;
    const next = new Set<string>(current.capabilities);
    if (on) next.add(id);
    else next.delete(id);
    setRoleCapabilities(current.name, next);
  };

  const setGroup = (ids: CapabilityId[], on: boolean) => {
    if (locked) return;
    const next = new Set<string>(current.capabilities);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setRoleCapabilities(current.name, next);
  };

  const addRole = () => {
    const name = newRole.trim();
    const problem =
      accessRoleNameProblem(name) ||
      (draft.roles[name] ? `"${name}" is already listed.` : null) ||
      (customCount >= maxRoles ? `At most ${maxRoles} custom roles can be configured.` : null);
    if (problem) {
      setNewRoleError(problem);
      return;
    }
    setDraft({ ...draft, roles: { ...draft.roles, [name]: [] } });
    setSelected(name);
    setNewRole('');
    setNewRoleError(null);
  };

  const removeRole = (name: string) => {
    const roles = { ...draft.roles };
    delete roles[name];
    setDraft({ ...draft, roles });
    if (selected === name) setSelected(ROLE_PLUGIN_ANALYST);
  };

  const discard = () => {
    setDraft(saved);
    setNewRole('');
    setNewRoleError(null);
    if (!saved.roles[selected] && !presets.some((preset) => preset.role === selected)) setSelected(ROLE_PLUGIN_ANALYST);
  };

  const save = async () => {
    try {
      setSaving(true);
      const res = await apiService.saveAccessPolicy({ roles: draft.roles, defaultAccess: draft.defaultAccess });
      apply(res, true);
      onToast('Access policy saved', 'success', 'The change applies to new requests within 30 seconds on every dashboard replica. People see it in the interface after they reload the page.');
    } catch (e: any) {
      onToast('Failed to save the access policy', 'danger', e?.body?.message || e?.message);
    } finally {
      setSaving(false);
    }
  };

  const meta = response.policy.updated_by
    ? `Last saved by ${response.policy.updated_by}${response.policy.updated_at ? ` ${formatRelative(response.policy.updated_at)}` : ''}`
    : 'Never saved: the built-in behaviour is in effect';

  return (
    <div className="wamSettingsPage wamAccess" data-test-subj="wamAccess">
      {header}

      <EuiPanel paddingSize="m" hasShadow={false} hasBorder className="wamAccess__layers" data-test-subj="wamAccessLayers">
        <div className="wamAccess__layer">
          <EuiIcon type="lock" size="m" className="wamAccess__layerIcon" aria-hidden="true" />
          <EuiText size="s">
            <p>
              <strong>What a role may do</strong> is set here: each capability unlocks a group of actions in the Workbench and its API.
              A person holds the capabilities of every listed role they are mapped to.
            </p>
          </EuiText>
        </div>
        <div className="wamAccess__layer">
          <EuiIcon type="database" size="m" className="wamAccess__layerIcon" aria-hidden="true" />
          <EuiText size="s">
            <p>
              <strong>Which data a role can reach</strong> comes from OpenSearch index permissions, not from this page. To give a custom
              role data access, duplicate the <EuiCode>wazuh_alert_manager_analyst</EuiCode> role in Security &gt; Roles and map your
              users or groups to the copy.
            </p>
          </EuiText>
        </div>
      </EuiPanel>

      <EuiSpacer size="m" />

      <EuiPanel paddingSize="m" hasShadow={false} hasBorder className="wamAccess__default">
        <EuiFlexGroup gutterSize="l" alignItems="center" responsive={false}>
          <EuiFlexItem grow={false} className="wamAccess__defaultLabel">
            <EuiTitle size="xs">
              <h4>Users with no listed role</h4>
            </EuiTitle>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonGroup
              legend="Access for users with no listed role"
              buttonSize="compressed"
              color="primary"
              options={DEFAULT_MODE_OPTIONS.map((option) => ({ id: `${DEFAULT_MODE_ID_PREFIX}${option.id}`, label: option.label }))}
              idSelected={`${DEFAULT_MODE_ID_PREFIX}${draft.defaultAccess}`}
              onChange={(id) => setDraft({ ...draft, defaultAccess: id.slice(DEFAULT_MODE_ID_PREFIX.length) === 'readonly' ? 'readonly' : 'analyst' })}
              data-test-subj="wamAccessDefault"
            />
          </EuiFlexItem>
          <EuiFlexItem className="wamAccess__defaultHelp">
            <EuiText size="xs" color="subdued" data-test-subj="wamAccessDefaultHelp">
              {DEFAULT_MODE_HELP[draft.defaultAccess]}
            </EuiText>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>

      <EuiSpacer size="m" />

      <div className="wamAccess__columns">
        <EuiPanel paddingSize="none" hasShadow={false} hasBorder className="wamAccess__roles" data-test-subj="wamAccessRoles">
          <div className="wamAccess__panelHead">
            <EuiTitle size="xs">
              <h4>Roles</h4>
            </EuiTitle>
            <EuiText size="xs" color="subdued">
              {customCount} of {maxRoles} custom
            </EuiText>
          </div>
          <ul className="wamAccess__roleList" aria-label="Roles">
            {rows.map((row) => {
              const active = row.name === current.name;
              return (
                <li key={row.name} className={`wamAccess__role${active ? ' wamAccess__role--active' : ''}`} data-test-subj={`wamAccessRole-${row.name}`}>
                  <button
                    type="button"
                    className="wamAccess__roleButton"
                    aria-pressed={active}
                    onClick={() => setSelected(row.name)}
                    data-test-subj={`wamAccessRoleSelect-${row.name}`}
                  >
                    <span className="wamAccess__roleName" title={row.name}>{row.name}</span>
                    <span className="wamAccess__roleMeta">
                      {row.preset ? (
                        <EuiBadge color="hollow" iconType="lock" className="wamAccess__presetBadge">Preset</EuiBadge>
                      ) : null}
                      <span className="wamAccess__roleCount" data-test-subj={`wamAccessRoleCount-${row.name}`}>
                        {row.capabilities.length} of {total}
                      </span>
                    </span>
                  </button>
                  <span className="wamAccess__roleAction">
                    {row.preset ? null : (
                      <EuiToolTip content="Remove this role from the policy">
                        <EuiButtonIcon
                          size="s"
                          color="danger"
                          iconType="trash"
                          aria-label={`Remove ${row.name}`}
                          onClick={() => removeRole(row.name)}
                          data-test-subj={`wamAccessRoleRemove-${row.name}`}
                        />
                      </EuiToolTip>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
          <div className="wamAccess__add">
            <EuiFormRow
              label="Add a security role"
              helpText={newRoleError ? undefined : 'The exact role name from Security > Roles.'}
              isInvalid={Boolean(newRoleError)}
              error={newRoleError || undefined}
              fullWidth
              display="rowCompressed"
            >
              <EuiFlexGroup gutterSize="s" responsive={false}>
                <EuiFlexItem>
                  <EuiFieldText
                    fullWidth
                    compressed
                    placeholder="soc_tier1"
                    value={newRole}
                    isInvalid={Boolean(newRoleError)}
                    onChange={(e) => {
                      setNewRole(e.target.value);
                      setNewRoleError(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') addRole();
                    }}
                    aria-label="Security role name"
                    data-test-subj="wamAccessNewRole"
                  />
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButton size="s" iconType="plusInCircle" onClick={addRole} isDisabled={!newRole.trim()} data-test-subj="wamAccessAddRole">
                    Add
                  </EuiButton>
                </EuiFlexItem>
              </EuiFlexGroup>
            </EuiFormRow>
          </div>
        </EuiPanel>

        <EuiPanel paddingSize="none" hasShadow={false} hasBorder className="wamAccess__capabilities" data-test-subj="wamAccessCapabilities">
          <div className="wamAccess__panelHead">
            <div className="wamAccess__selected">
              <EuiTitle size="xs">
                <h4 data-test-subj="wamAccessSelectedRole">{current.name}</h4>
              </EuiTitle>
              <EuiText size="xs" color="subdued">
                {current.preset
                  ? `${current.preset.label} preset. ${current.preset.description} Its capabilities are fixed.`
                  : `Custom role: ${held.size} of ${total} capabilities.`}
              </EuiText>
            </div>
            {locked ? null : (
              <div className="wamAccess__quick">
                <EuiButtonEmpty size="xs" onClick={() => setRoleCapabilities(current.name, ANALYST_CAPABILITIES)} data-test-subj="wamAccessUseAnalyst">
                  Use analyst set
                </EuiButtonEmpty>
                <EuiButtonEmpty size="xs" onClick={() => setRoleCapabilities(current.name, [])} data-test-subj="wamAccessClear">
                  Clear
                </EuiButtonEmpty>
              </div>
            )}
          </div>
          {groups.map((group) => {
            const items = catalogue.filter((capability) => capability.group === group.id);
            if (!items.length) return null;
            const ids = items.map((capability) => capability.id);
            const count = ids.filter((id) => held.has(id)).length;
            return (
              <section key={group.id} className="wamAccess__group" data-test-subj={`wamAccessGroup-${group.id}`}>
                <div className="wamAccess__groupHead">
                  <span className="wamAccess__groupTitle">{group.label}</span>
                  <span className="wamAccess__groupCount">{count} of {ids.length}</span>
                  <span className="wamAccess__groupActions">
                    <EuiButtonEmpty size="xs" isDisabled={locked || count === ids.length} onClick={() => setGroup(ids, true)} data-test-subj={`wamAccessGroupAll-${group.id}`}>
                      All
                    </EuiButtonEmpty>
                    <EuiButtonEmpty size="xs" isDisabled={locked || count === 0} onClick={() => setGroup(ids, false)} data-test-subj={`wamAccessGroupNone-${group.id}`}>
                      None
                    </EuiButtonEmpty>
                  </span>
                </div>
                <div className="wamAccess__items">
                  {items.map((capability) => (
                    <EuiCheckbox
                      key={capability.id}
                      id={`wamAccessCap-${capability.id}`}
                      className="wamAccess__item"
                      checked={held.has(capability.id)}
                      disabled={locked}
                      onChange={(e) => toggle(capability.id, e.target.checked)}
                      data-test-subj={`wamAccessCap-${capability.id}`}
                      label={
                        <span className="wamAccess__itemLabel">
                          <span className="wamAccess__itemName">{capability.label}</span>
                          <span className="wamAccess__itemDescription">{capability.description}</span>
                        </span>
                      }
                    />
                  ))}
                </div>
              </section>
            );
          })}
        </EuiPanel>
      </div>

      <EuiSpacer size="m" />
      <EuiText size="xs" color="subdued" data-test-subj="wamAccessLifecycleNote">
        <p>
          Lifecycle actions (background sync, lifecycle policy, rollover, retirement, restore, purge, archived cases and evidence holds) are
          not capabilities. They stay with the <EuiCode>all_access</EuiCode> and <EuiCode>index_management_full_access</EuiCode> security
          roles; see Settings &gt; Storage &amp; lifecycle.
        </p>
      </EuiText>

      <EuiSpacer size="m" />
      <SettingsFormActions
        leading={dirty ? <EuiBadge color="warning" data-test-subj="wamAccessDirty">Unsaved changes</EuiBadge> : undefined}
        meta={<span data-test-subj="wamAccessMeta">{meta}</span>}
      >
        <EuiButtonEmpty size="s" onClick={discard} isDisabled={!dirty || saving} data-test-subj="wamAccessDiscard">
          Discard changes
        </EuiButtonEmpty>
        <EuiButton size="s" fill iconType="save" onClick={save} isLoading={saving} isDisabled={!dirty} data-test-subj="wamAccessSave">
          Save access policy
        </EuiButton>
      </SettingsFormActions>
    </div>
  );
};
