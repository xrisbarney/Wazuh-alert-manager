import React, { useState } from 'react';
import { EuiFlexGroup, EuiFlexItem, EuiText, EuiButton, EuiPopover, EuiContextMenuPanel, EuiContextMenuItem, EuiSpacer, EuiPanel } from '@elastic/eui';
import { AlertStatus, CaseStatus } from '../../common';
import { STATUS_OPTIONS } from './status_badge';
import { AssigneePicker } from './assignee_picker';
import { CasePicker } from './case_picker';
import { AlertsApiService } from '../services/api';
import { ReadOnlyTip, missingCapabilityHelp, usePermissions } from '../permissions';
import type { CapabilityId } from '../../common/capabilities';

interface StatusOption<TStatus> {
  value: TStatus;
  text: string;
}

interface Props<TStatus extends AlertStatus | CaseStatus> {
  apiService: AlertsApiService;
  selectedCount: number;
  onSetStatus: (status: TStatus) => void;
  onAssign: (assignee: string | null) => void;
  onAddToCase?: (caseId: string | null) => void;
  onCreateCase?: () => void;
  onClear: () => void;
  busy: boolean;
  statusOptions?: Array<StatusOption<TStatus>>;
  statusHelpText?: string;
  /** Which records the bar acts on; decides the capability each action needs. Default `alerts`. */
  scope?: 'alerts' | 'cases';
}

export function BulkActionsBar<TStatus extends AlertStatus | CaseStatus>({
  apiService,
  selectedCount,
  onSetStatus,
  onAssign,
  onAddToCase,
  onCreateCase,
  onClear,
  busy,
  statusOptions,
  statusHelpText,
  scope = 'alerts',
}: Props<TStatus>) {
  const [isStatusMenuOpen, setIsStatusMenuOpen] = useState(false);
  const [isAssignPopoverOpen, setIsAssignPopoverOpen] = useState(false);
  const [pendingAssignee, setPendingAssignee] = useState<string | null>(null);
  const [isCasePopoverOpen, setIsCasePopoverOpen] = useState(false);
  const [pendingCaseId, setPendingCaseId] = useState<string | null>(null);
  const availableStatuses = statusOptions || (STATUS_OPTIONS as unknown as Array<StatusOption<TStatus>>);
  // Anyone may select rows (to count or export them); each action is locked
  // unless the user holds its capability.
  const { can } = usePermissions();
  const editCapability: CapabilityId = scope === 'cases' ? 'cases.edit' : 'alerts.triage';
  // Closing a finding is its own capability; the case bar offers no close.
  const statusCapability = (value: string): CapabilityId => (scope === 'alerts' && value === 'closed' ? 'alerts.close' : editCapability);
  const canSetAnyStatus = availableStatuses.some((opt) => can(statusCapability(opt.value)));
  const statusLockCapability: CapabilityId = availableStatuses.length ? statusCapability(availableStatuses[0].value) : editCapability;

  if (selectedCount === 0) return null;

  return (
    <EuiPanel color="subdued" paddingSize="s" hasShadow={false} hasBorder className="wamBulkActions">
    <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false} wrap>
      <EuiFlexItem grow={false}>
        <EuiText size="s">
          <strong>{selectedCount}</strong> selected
        </EuiText>
      </EuiFlexItem>
      <EuiFlexItem grow={false}>
        <EuiPopover
          button={
            <ReadOnlyTip capability={canSetAnyStatus ? undefined : statusLockCapability}>
              <EuiButton size="s" iconType="arrowDown" iconSide="right" onClick={() => setIsStatusMenuOpen((v) => !v)} isLoading={busy} isDisabled={!canSetAnyStatus} data-test-subj="wamBulkSetStatus">
                Set status
              </EuiButton>
            </ReadOnlyTip>
          }
          isOpen={isStatusMenuOpen}
          closePopover={() => setIsStatusMenuOpen(false)}
          panelPaddingSize="none"
        >
          <EuiContextMenuPanel
            items={availableStatuses.map((opt) => (
              <EuiContextMenuItem
                key={opt.value}
                data-test-subj={`wamBulkStatus-${opt.value}`}
                disabled={!can(statusCapability(opt.value))}
                toolTipContent={can(statusCapability(opt.value)) ? undefined : missingCapabilityHelp(statusCapability(opt.value))}
                toolTipPosition="right"
                onClick={() => {
                  setIsStatusMenuOpen(false);
                  onSetStatus(opt.value);
                }}
              >
                {opt.text}
              </EuiContextMenuItem>
            ))}
          />
          {statusHelpText && <EuiText size="xs" color="subdued"><p>{statusHelpText}</p></EuiText>}
        </EuiPopover>
      </EuiFlexItem>
      <EuiFlexItem grow={false}>
        <EuiPopover
          button={
            <ReadOnlyTip capability={editCapability}>
              <EuiButton size="s" iconType="user" iconSide="right" onClick={() => setIsAssignPopoverOpen((v) => !v)} isLoading={busy} isDisabled={!can(editCapability)} data-test-subj="wamBulkAssign">
                Assign
              </EuiButton>
            </ReadOnlyTip>
          }
          isOpen={isAssignPopoverOpen}
          closePopover={() => setIsAssignPopoverOpen(false)}
          panelPaddingSize="m"
        >
          <div style={{ width: 260 }}>
            <AssigneePicker apiService={apiService} value={pendingAssignee} onChange={setPendingAssignee} fullWidth />
            <EuiSpacer size="s" />
            <EuiFlexGroup gutterSize="s">
              <EuiFlexItem>
                <EuiButton
                  size="s"
                  fullWidth
                  onClick={() => {
                    onAssign(pendingAssignee);
                    setIsAssignPopoverOpen(false);
                  }}
                >
                  Assign
                </EuiButton>
              </EuiFlexItem>
              <EuiFlexItem>
                <EuiButton
                  size="s"
                  fullWidth
                  color="text"
                  onClick={() => {
                    onAssign(null);
                    setIsAssignPopoverOpen(false);
                  }}
                >
                  Unassign
                </EuiButton>
              </EuiFlexItem>
            </EuiFlexGroup>
          </div>
        </EuiPopover>
      </EuiFlexItem>
      {onAddToCase && <EuiFlexItem grow={false}>
        <EuiPopover
          button={
            <ReadOnlyTip capability="alerts.triage">
              <EuiButton size="s" iconType="link" iconSide="right" onClick={() => setIsCasePopoverOpen((v) => !v)} isLoading={busy} isDisabled={!can('alerts.triage')} data-test-subj="wamBulkAddToCase">
                Add to case
              </EuiButton>
            </ReadOnlyTip>
          }
          isOpen={isCasePopoverOpen}
          closePopover={() => setIsCasePopoverOpen(false)}
          panelPaddingSize="m"
        >
          <div style={{ width: 300 }}>
            <CasePicker apiService={apiService} value={pendingCaseId} onChange={setPendingCaseId} fullWidth />
            <EuiSpacer size="s" />
            <EuiButton
              size="s"
              fullWidth
              isDisabled={!pendingCaseId}
              onClick={() => {
                onAddToCase(pendingCaseId);
                setPendingCaseId(null);
                setIsCasePopoverOpen(false);
              }}
            >
              Add selected alerts to this case
            </EuiButton>
          </div>
        </EuiPopover>
      </EuiFlexItem>}
      {onCreateCase && <EuiFlexItem grow={false}>
        <ReadOnlyTip capability="cases.create">
          <EuiButton size="s" iconType="folderClosed" onClick={onCreateCase} isLoading={busy} isDisabled={!can('cases.create')} data-test-subj="wamBulkCreateCase">
            Create case from selected
          </EuiButton>
        </ReadOnlyTip>
      </EuiFlexItem>}
      <EuiFlexItem grow={false}>
        <EuiButton size="s" color="text" onClick={onClear}>
          Clear selection
        </EuiButton>
      </EuiFlexItem>
    </EuiFlexGroup>
    </EuiPanel>
  );
}
