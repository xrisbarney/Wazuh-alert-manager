/**
 * @jest-environment jsdom
 */
import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  DEFAULT_PERMISSIONS,
  Permissions,
  PermissionsContext,
  READ_ONLY_HELP,
  ReadOnlyTip,
  buildPermissions,
  capabilityGranted,
  lockReason,
  missingCapabilityHelp,
  permissionsFromCapabilities,
  useLoadedPermissions,
  usePermissions,
} from './permissions';
import { ALL_CAPABILITY_IDS, ANALYST_CAPABILITIES, CapabilityId } from '../common/capabilities';
import { BulkActionsBar } from './components/bulk_actions_bar';
import { CommentsThread } from './components/comments_thread';
import { AttachmentsTab } from './components/attachments_tab';
import { StatusButtonGroup } from './components/status_button_group';

configure({ testIdAttribute: 'data-test-subj' });

const ANALYST_SET = [...ANALYST_CAPABILITIES];
const VIEWER: Permissions = buildPermissions({ capabilities: [] });
const ANALYST: Permissions = buildPermissions({ capabilities: ANALYST_SET });
const holding = (...capabilities: CapabilityId[]): Permissions => buildPermissions({ capabilities });

const withPermissions = (permissions: Permissions, node: React.ReactElement) => (
  <PermissionsContext.Provider value={permissions}>{node}</PermissionsContext.Provider>
);

/** The serialisable part of a Permissions value (`can` is a function). */
const flags = ({ can, ...rest }: Permissions) => rest;

describe('permissionsFromCapabilities', () => {
  test('maps the capability list: can() answers per capability, the flags follow from the list', () => {
    const analyst = permissionsFromCapabilities({ capabilities: ANALYST_SET, isPluginAdmin: false, readOnly: false, canManageLifecycle: true });
    expect(flags(analyst)).toEqual({ loaded: true, isAdmin: false, readOnly: false, canManageLifecycle: true, capabilities: ANALYST_SET });
    expect(analyst.can('alerts.close')).toBe(true);
    expect(analyst.can('rules.manage')).toBe(false);

    const admin = permissionsFromCapabilities({ capabilities: [...ALL_CAPABILITY_IDS] });
    expect(admin.isAdmin).toBe(true);
    expect(ALL_CAPABILITY_IDS.every((id) => admin.can(id))).toBe(true);

    const viewer = permissionsFromCapabilities({ capabilities: [] });
    expect(viewer.readOnly).toBe(true);
    expect(ALL_CAPABILITY_IDS.some((id) => viewer.can(id))).toBe(false);
  });

  test('"rules but not closing cases": a custom combination is honoured exactly; unknown ids are ignored', () => {
    const custom = permissionsFromCapabilities({ capabilities: ['rules.manage', 'comments.write', 'made.up'] });
    expect(custom.capabilities).toEqual(['rules.manage', 'comments.write']);
    expect(custom.can('rules.manage')).toBe(true);
    expect(custom.can('cases.close')).toBe(false);
    expect(custom.readOnly).toBe(false);
    expect(custom.isAdmin).toBe(false);
  });

  test('an older server without a capability list: the flags decide, and nothing else is locked', () => {
    const legacyAnalyst = permissionsFromCapabilities({ isPluginAdmin: false, canManageLifecycle: false });
    expect(flags(legacyAnalyst)).toEqual({ loaded: true, isAdmin: false, readOnly: false, canManageLifecycle: false, capabilities: null });
    expect(legacyAnalyst.can('rules.manage')).toBe(true);
    const legacyViewer = permissionsFromCapabilities({ isPluginAdmin: false, readOnly: true });
    expect(legacyViewer.readOnly).toBe(true);
    expect(legacyViewer.can('comments.write')).toBe(false);
    expect(flags(permissionsFromCapabilities(undefined))).toEqual({ ...flags(DEFAULT_PERMISSIONS), loaded: true });
  });

  test('capabilityGranted reads a raw answer for the settings pages and falls back to the administrator flag', () => {
    expect(capabilityGranted({ capabilities: ['settings.sla'], isPluginAdmin: false }, 'settings.sla')).toBe(true);
    expect(capabilityGranted({ capabilities: ['settings.sla'], isPluginAdmin: false }, 'settings.ai')).toBe(false);
    // The list wins over the flag when both are present.
    expect(capabilityGranted({ capabilities: [], isPluginAdmin: true }, 'settings.ai')).toBe(false);
    expect(capabilityGranted({ isPluginAdmin: true }, 'settings.ai')).toBe(true);
    expect(capabilityGranted({ isPluginAdmin: false }, 'settings.ai')).toBe(false);
    expect(capabilityGranted(undefined, 'settings.ai')).toBe(false);
  });
});

describe('useLoadedPermissions', () => {
  const Probe: React.FC<{ apiService: any }> = ({ apiService }) => {
    const permissions = useLoadedPermissions(apiService);
    return <span data-test-subj="probe">{JSON.stringify({ ...flags(permissions), canClose: permissions.can('cases.close'), canRules: permissions.can('rules.manage') })}</span>;
  };
  const shown = () => JSON.parse(screen.getByTestId('probe').textContent || '{}');

  test('asks the server once and exposes the answer', async () => {
    const apiService = { fetchSystemCapabilities: jest.fn(async () => ({ capabilities: ['rules.manage'], isPluginAdmin: false, readOnly: false, canManageLifecycle: false })) };
    const view = render(<Probe apiService={apiService} />);
    expect(shown()).toEqual({ ...flags(DEFAULT_PERMISSIONS), canClose: true, canRules: true });
    await waitFor(() => expect(shown().loaded).toBe(true));
    expect(shown()).toEqual({ loaded: true, isAdmin: false, readOnly: false, canManageLifecycle: false, capabilities: ['rules.manage'], canClose: false, canRules: true });
    view.rerender(<Probe apiService={apiService} />);
    expect(apiService.fetchSystemCapabilities).toHaveBeenCalledTimes(1);
  });

  test('a failed call locks nothing: the server still enforces', async () => {
    const apiService = { fetchSystemCapabilities: jest.fn(async () => { throw new Error('offline'); }) };
    render(<Probe apiService={apiService} />);
    await waitFor(() => expect(shown().loaded).toBe(true));
    expect(shown()).toEqual({ ...flags(DEFAULT_PERMISSIONS), loaded: true, canClose: true, canRules: true });
  });
});

describe('usePermissions / ReadOnlyTip', () => {
  const Flag: React.FC = () => {
    const permissions = usePermissions();
    return <span data-test-subj="flag">{`${permissions.readOnly}/${permissions.can('cases.close')}`}</span>;
  };

  test('without a provider nothing is read-only and nothing is locked', () => {
    render(<Flag />);
    expect(screen.getByTestId('flag').textContent).toBe('false/true');
  });

  test('wraps the control for a viewer only', () => {
    const editable = render(withPermissions(ANALYST, <ReadOnlyTip><button data-test-subj="control">Edit</button></ReadOnlyTip>));
    expect(editable.container.querySelector('.wamReadOnlyTip')).toBeNull();
    editable.unmount();
    const locked = render(withPermissions(VIEWER, <ReadOnlyTip><button data-test-subj="control">Edit</button></ReadOnlyTip>));
    expect(locked.container.querySelector('.wamReadOnlyTip')).not.toBeNull();
    expect(screen.getByTestId('control')).toBeTruthy();
  });

  test('with a capability it wraps the control only for a user who lacks that capability', () => {
    const tip = <ReadOnlyTip capability="alerts.close"><button data-test-subj="control">Close</button></ReadOnlyTip>;
    const allowed = render(withPermissions(holding('alerts.close'), tip));
    expect(allowed.container.querySelector('.wamReadOnlyTip')).toBeNull();
    allowed.unmount();
    const lacking = render(withPermissions(holding('alerts.triage'), tip));
    expect(lacking.container.querySelector('.wamReadOnlyTip')).not.toBeNull();
  });

  test('lockReason: the read-only text for no capability, the capability name otherwise, null when allowed', () => {
    expect(lockReason(VIEWER, 'alerts.close')).toBe(READ_ONLY_HELP);
    expect(lockReason(holding('alerts.triage'), 'alerts.close')).toBe(missingCapabilityHelp('alerts.close'));
    expect(missingCapabilityHelp('alerts.close')).toContain('"Close findings"');
    expect(lockReason(holding('alerts.close'), 'alerts.close')).toBeNull();
    expect(lockReason(DEFAULT_PERMISSIONS, 'alerts.close')).toBeNull();
  });
});

describe('read-only gating of mutating controls', () => {
  const bulkBar = (
    <BulkActionsBar
      apiService={{} as any}
      selectedCount={2}
      onSetStatus={jest.fn()}
      onAssign={jest.fn()}
      onAddToCase={jest.fn()}
      onCreateCase={jest.fn()}
      onClear={jest.fn()}
      busy={false}
    />
  );
  const button = (label: string) => screen.getByText(label).closest('button') as HTMLButtonElement;

  test('the bulk actions bar disables every action for a viewer and keeps Clear selection', () => {
    render(withPermissions(VIEWER, bulkBar));
    expect((screen.getByTestId('wamBulkSetStatus') as HTMLButtonElement).disabled).toBe(true);
    expect(button('Assign').disabled).toBe(true);
    expect(button('Add to case').disabled).toBe(true);
    expect(button('Create case from selected').disabled).toBe(true);
    expect(button('Clear selection').disabled).toBe(false);
  });

  test('the bulk actions bar is unchanged for an analyst', () => {
    render(withPermissions(ANALYST, bulkBar));
    expect((screen.getByTestId('wamBulkSetStatus') as HTMLButtonElement).disabled).toBe(false);
    expect(button('Assign').disabled).toBe(false);
    expect(button('Create case from selected').disabled).toBe(false);
  });

  test('the comment thread shows comments but no composer to a viewer', async () => {
    const apiService: any = {
      fetchComments: jest.fn(async () => ({
        comments: [{ id: 'c1', author: 'analyst', text: 'Contained the host', created_at: '2026-11-20T10:00:00.000Z' }],
        total: 1,
        nextCursor: null,
      })),
      addComment: jest.fn(),
    };
    render(withPermissions(VIEWER, <CommentsThread apiService={apiService} target={{ alertId: 'a1' }} onError={jest.fn()} />));
    await waitFor(() => expect(screen.getByTestId('wamCommentsList')).toBeTruthy());
    expect(screen.getByText('Contained the host')).toBeTruthy();
    expect(screen.getByTestId('wamCommentsReadOnly')).toBeTruthy();
    expect(screen.queryByLabelText('New comment')).toBeNull();
    expect(screen.queryByText('Add comment')).toBeNull();
  });

  test('the comment thread keeps its composer for an analyst', async () => {
    const apiService: any = { fetchComments: jest.fn(async () => ({ comments: [], total: 0, nextCursor: null })), addComment: jest.fn() };
    render(withPermissions(ANALYST, <CommentsThread apiService={apiService} target={{ alertId: 'a1' }} onError={jest.fn()} />));
    await waitFor(() => expect(screen.getByTestId('wamCommentsThread')).toBeTruthy());
    expect(screen.getByLabelText('New comment')).toBeTruthy();
    expect(screen.queryByTestId('wamCommentsReadOnly')).toBeNull();
  });

  test('the attachments tab locks adding for a viewer', async () => {
    const apiService: any = {
      fetchCaseAttachments: jest.fn(async () => ({ attachments: [], total: 0, limit: 20 })),
      addCaseAttachment: jest.fn(),
      deleteCaseAttachment: jest.fn(),
      caseAttachmentDownloadUrl: () => '/download',
    };
    render(withPermissions(VIEWER, <AttachmentsTab caseId="case-1" apiService={apiService} onError={jest.fn()} />));
    await waitFor(() => expect(screen.getByTestId('wamCaseAttachments')).toBeTruthy());
    expect((screen.getByTestId('wamAttachmentAddLink') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('wamAttachmentUploadFile') as HTMLButtonElement).disabled).toBe(true);
  });

  describe('per-capability gating', () => {
    const disabled = (subject: string) => (screen.getByTestId(subject) as HTMLButtonElement).disabled;

    test('bulk bar: triage without close keeps Set status, Assign and Add to case, and locks only Close in the menu', () => {
      render(withPermissions(holding('alerts.triage'), bulkBar));
      expect(disabled('wamBulkSetStatus')).toBe(false);
      expect(disabled('wamBulkAssign')).toBe(false);
      expect(disabled('wamBulkAddToCase')).toBe(false);
      expect(disabled('wamBulkCreateCase')).toBe(true);
      fireEvent.click(screen.getByTestId('wamBulkSetStatus'));
      expect(disabled('wamBulkStatus-closed')).toBe(true);
      expect(disabled('wamBulkStatus-in_progress')).toBe(false);
    });

    test('bulk bar: close without triage offers only Closed and locks Assign and Add to case', () => {
      render(withPermissions(holding('alerts.close', 'cases.create'), bulkBar));
      expect(disabled('wamBulkSetStatus')).toBe(false);
      expect(disabled('wamBulkAssign')).toBe(true);
      expect(disabled('wamBulkAddToCase')).toBe(true);
      expect(disabled('wamBulkCreateCase')).toBe(false);
      fireEvent.click(screen.getByTestId('wamBulkSetStatus'));
      expect(disabled('wamBulkStatus-closed')).toBe(false);
      expect(disabled('wamBulkStatus-open')).toBe(true);
    });

    test('bulk bar: a rules-only role can select and clear but not act', () => {
      render(withPermissions(holding('rules.manage'), bulkBar));
      expect(disabled('wamBulkSetStatus')).toBe(true);
      expect(disabled('wamBulkAssign')).toBe(true);
      expect(button('Clear selection').disabled).toBe(false);
    });

    test('bulk bar on cases needs cases.edit, not alerts.triage', () => {
      const caseBar = (
        <BulkActionsBar<'open' | 'in_progress'>
          scope="cases"
          apiService={{} as any}
          selectedCount={1}
          onSetStatus={jest.fn()}
          onAssign={jest.fn()}
          onClear={jest.fn()}
          busy={false}
          statusOptions={[{ value: 'open', text: 'Open' }, { value: 'in_progress', text: 'In progress' }]}
        />
      );
      const triage = render(withPermissions(holding('alerts.triage', 'alerts.close'), caseBar));
      expect(disabled('wamBulkSetStatus')).toBe(true);
      expect(disabled('wamBulkAssign')).toBe(true);
      triage.unmount();
      render(withPermissions(holding('cases.edit'), caseBar));
      expect(disabled('wamBulkSetStatus')).toBe(false);
      expect(disabled('wamBulkAssign')).toBe(false);
    });

    test('the status control locks only the statuses the user may not set, and never hides the current one', () => {
      const onChange = jest.fn();
      render(<StatusButtonGroup status="open" onChange={onChange} idPrefix="t" lockedStatuses={['closed']} />);
      const option = (status: string) => screen.getByTestId(`t-${status}`) as HTMLInputElement;
      expect(option('closed').disabled).toBe(true);
      expect(option('in_progress').disabled).toBe(false);
      expect(option('open').disabled).toBe(false);
      fireEvent.click(option('in_progress'));
      expect(onChange).toHaveBeenCalledWith('in_progress');
    });

    test('a closed finding stays shown as closed to a user who cannot close', () => {
      render(<StatusButtonGroup status="closed" onChange={jest.fn()} idPrefix="c" lockedStatuses={['closed']} />);
      expect((screen.getByTestId('c-closed') as HTMLInputElement).disabled).toBe(false);
      expect((screen.getByTestId('c-closed') as HTMLInputElement).checked).toBe(true);
    });

    test('comments: a user who is not read-only but lacks comments.write gets no composer, with the reason', async () => {
      const apiService: any = { fetchComments: jest.fn(async () => ({ comments: [], total: 0, nextCursor: null })), addComment: jest.fn() };
      render(withPermissions(holding('alerts.triage'), <CommentsThread apiService={apiService} target={{ alertId: 'a1' }} onError={jest.fn()} />));
      await waitFor(() => expect(screen.getByTestId('wamCommentsThread')).toBeTruthy());
      expect(screen.queryByLabelText('New comment')).toBeNull();
      expect(screen.getByTestId('wamCommentsReadOnly').textContent).toContain('Write comments');
    });

    test('attachments follow cases.attachments, independent of the other case capabilities', async () => {
      const apiService: any = {
        fetchCaseAttachments: jest.fn(async () => ({ attachments: [], total: 0, limit: 20 })),
        addCaseAttachment: jest.fn(),
        deleteCaseAttachment: jest.fn(),
        caseAttachmentDownloadUrl: () => '/download',
      };
      const locked = render(withPermissions(holding('cases.edit', 'cases.tasks'), <AttachmentsTab caseId="case-1" apiService={apiService} onError={jest.fn()} />));
      await waitFor(() => expect(screen.getByTestId('wamCaseAttachments')).toBeTruthy());
      expect(disabled('wamAttachmentAddLink')).toBe(true);
      locked.unmount();
      render(withPermissions(holding('cases.attachments'), <AttachmentsTab caseId="case-1" apiService={apiService} onError={jest.fn()} />));
      await waitFor(() => expect(screen.getByTestId('wamCaseAttachments')).toBeTruthy());
      expect(disabled('wamAttachmentAddLink')).toBe(false);
    });
  });
});
