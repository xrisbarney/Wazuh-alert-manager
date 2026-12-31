import React, { useContext, useEffect, useState } from 'react';
import { EuiToolTip } from '@elastic/eui';
import { ALL_CAPABILITY_IDS, CapabilityId, capabilityLabel, isCapabilityId } from '../common/capabilities';

/**
 * What the signed-in user may do, as answered by `GET /system/capabilities`.
 * The server decides and enforces (a route answers 403 without its
 * capability); this only lets the UI lock the controls that would fail,
 * instead of offering them.
 */
export interface Permissions {
  /** False until the capabilities call answered (or failed). */
  loaded: boolean;
  /** Holds every capability. */
  isAdmin: boolean;
  /** Holds no capability at all. */
  readOnly: boolean;
  /** `all_access` or `index_management_full_access`; not a capability. */
  canManageLifecycle: boolean;
  /**
   * The capabilities held, or `null` while unknown (not loaded, the call
   * failed, no provider, or a server that predates capabilities). Unknown
   * locks nothing: the routes still refuse.
   */
  capabilities: readonly CapabilityId[] | null;
  /** Whether the user holds `capability`. True while the capabilities are unknown. */
  can: (capability: CapabilityId) => boolean;
}

const allowEverything = () => true;

/** Until the server answers nothing is locked: the routes still refuse. */
export const DEFAULT_PERMISSIONS: Permissions = {
  loaded: false,
  isAdmin: false,
  readOnly: false,
  canManageLifecycle: false,
  capabilities: null,
  can: allowEverything,
};

export const READ_ONLY_LABEL = 'Read-only access';
export const READ_ONLY_HELP = 'Your role can view and export, but not change anything. Ask an administrator for an analyst role to edit.';

/** Why a control is locked for a user who lacks `capability`. */
export function missingCapabilityHelp(capability: CapabilityId): string {
  return `Your role does not include the "${capabilityLabel(capability)}" capability. An administrator can grant it under Settings > Access.`;
}

/** The explanation a settings page shows a user who lacks the capability the page needs. */
export function capabilityAdminHelp(capability: CapabilityId): string {
  return `Your role does not include the "${capabilityLabel(capability)}" capability. The all_access and wazuh_alert_manager_admin roles hold it, and an administrator can grant it to any other OpenSearch Security role under Settings > Access.`;
}

/**
 * The capability list of a `GET /system/capabilities` answer, or `null` when
 * it carries none (an older server): then only the legacy flags are known.
 */
function capabilityList(response: any): CapabilityId[] | null {
  return Array.isArray(response?.capabilities) ? response.capabilities.filter(isCapabilityId) : null;
}

/**
 * Whether a raw `GET /system/capabilities` answer grants `capability`. For the
 * settings pages, which fetch the answer themselves and stay locked until it
 * says yes. An answer without a capability list (an older server) falls back
 * to its administrator flag.
 */
export function capabilityGranted(response: any, capability: CapabilityId): boolean {
  const list = capabilityList(response);
  return list ? list.includes(capability) : Boolean(response?.isPluginAdmin);
}

export function buildPermissions(input: {
  capabilities: readonly CapabilityId[] | null;
  isAdmin?: boolean;
  readOnly?: boolean;
  canManageLifecycle?: boolean;
  loaded?: boolean;
}): Permissions {
  const list = input.capabilities;
  const held = list ? new Set<string>(list) : null;
  const readOnly = input.readOnly ?? (held ? held.size === 0 : false);
  const isAdmin = input.isAdmin ?? (held ? ALL_CAPABILITY_IDS.every((id) => held.has(id)) : false);
  return {
    loaded: input.loaded ?? true,
    isAdmin,
    readOnly,
    canManageLifecycle: Boolean(input.canManageLifecycle),
    capabilities: list,
    // Without a list: a read-only user can do nothing, an administrator
    // everything, and anyone else is not locked client-side.
    can: held ? (capability) => held.has(capability) : readOnly ? () => false : allowEverything,
  };
}

export function permissionsFromCapabilities(response: any): Permissions {
  const list = capabilityList(response);
  return buildPermissions({
    capabilities: list,
    isAdmin: list ? undefined : Boolean(response?.isPluginAdmin),
    readOnly: list ? undefined : Boolean(response?.readOnly),
    canManageLifecycle: Boolean(response?.canManageLifecycle),
  });
}

export const PermissionsContext = React.createContext<Permissions>(DEFAULT_PERMISSIONS);

export function usePermissions(): Permissions {
  return useContext(PermissionsContext);
}

/** Loads the permissions once for the app shell, which provides them through `PermissionsContext`. */
export function useLoadedPermissions(apiService: { fetchSystemCapabilities: () => Promise<any> }): Permissions {
  const [permissions, setPermissions] = useState<Permissions>(DEFAULT_PERMISSIONS);
  useEffect(() => {
    let live = true;
    apiService
      .fetchSystemCapabilities()
      .then((capabilities) => {
        if (live) setPermissions(permissionsFromCapabilities(capabilities));
      })
      .catch(() => {
        if (live) setPermissions({ ...DEFAULT_PERMISSIONS, loaded: true });
      });
    return () => {
      live = false;
    };
  }, [apiService]);
  return permissions;
}

/** The tooltip text for a control locked on `capability`, or `null` when the user may use it. */
export function lockReason(permissions: Permissions, capability?: CapabilityId): string | null {
  if (permissions.readOnly) return READ_ONLY_HELP;
  if (capability && !permissions.can(capability)) return missingCapabilityHelp(capability);
  return null;
}

/**
 * Wraps a control the caller has disabled for a user who may not use it in the
 * explanation tooltip: the shared read-only text for a user with no capability
 * at all, otherwise the name of the missing `capability`. Renders the children
 * untouched for everyone else, so the markup of an editable control does not
 * change.
 */
export const ReadOnlyTip: React.FC<{ children: React.ReactElement; capability?: CapabilityId }> = ({ children, capability }) => {
  const reason = lockReason(usePermissions(), capability);
  if (!reason) return children;
  return (
    <EuiToolTip content={reason}>
      <span className="wamReadOnlyTip">{children}</span>
    </EuiToolTip>
  );
};
