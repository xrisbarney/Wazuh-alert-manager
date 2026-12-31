/**
 * @jest-environment jsdom
 */
import React from 'react';
import { configure, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { RulesView } from './rules_view';

configure({ testIdAttribute: 'data-test-subj' });

const FIRED_AT = new Date(Date.now() - 5 * 60_000).toISOString();

const baseRule = (overrides: any) => ({
  schemaVersion: 2,
  revision: 2,
  if_seq_no: 10,
  if_primary_term: 1,
  priority: 100,
  sortOrder: 0,
  processingMode: 'continue',
  match: { ruleGroups: ['sshd'], agentNames: ['lab'] },
  trigger: { type: 'per_alert', entityExpression: { version: 1, groups: [] }, routing: 'separate_by_group' },
  actions: { setStatus: 'in_progress', createCase: false },
  preconditions: { statuses: ['open'], assignment: 'any' },
  safety: { acknowledgeMatchAll: false },
  created_by: 'admin',
  ...overrides,
});

const FIRED = baseRule({ id: 'r1', name: 'Fired rule', enabled: true, matchCount: 44, lastFired: FIRED_AT, counters: { matchedAlerts: 44, triggeredEntities: 3 } });
const DRAFT = baseRule({ id: 'r2', name: 'Draft rule', enabled: false, revision: 1 });

function apiServiceWith(rules: any[], isPluginAdmin = true) {
  return {
    fetchRules: jest.fn(async () => ({ rules })),
    fetchRule: jest.fn(async (id: string) => rules.find((rule) => rule.id === id)),
    fetchUsers: jest.fn(async () => ['admin', 'bob']),
    fetchTaskLists: jest.fn(async () => ({ taskLists: [], limit: 200 })),
    fetchNotificationSettings: jest.fn(async () => ({ channels: [] })),
    fetchSystemCapabilities: jest.fn(async () => ({ isPluginAdmin })),
    fetchAutomationQueue: jest.fn(async () => ({ lag: 0, oldestEvent: null, oldestAgeSeconds: null, retries: 0, dlq: 0, states: {}, paused: false, admissionOpen: true, deferred: 0, maxBacklog: 1000, maxDeferred: 5000, fencing: { generation: 1, holderId: 'w1' } })),
    fetchAutomationSettings: jest.fn(async () => ({ paused: false, maxBacklog: 1000, maxDeferred: 5000 })),
    fetchAutomationDlq: jest.fn(async () => ({ items: [], nextCursor: null })),
    fetchRuleRevisions: jest.fn(async () => ({ revisions: [], total: 0, page: 1, size: 100 })),
    updateRule: jest.fn(async (id: string, payload: any) => ({ ...rules.find((rule) => rule.id === id), ...payload, revision: 3, if_seq_no: 11 })),
    createRule: jest.fn(),
    previewRule: jest.fn(),
  } as any;
}

/** The "Enable after save" EuiSwitch control (checkbox input or switch button, depending on the EUI build). */
function enableSwitch(): HTMLInputElement | HTMLButtonElement {
  const label = screen.getByText('Enable after save');
  const host = label.closest('.euiSwitch') || label.parentElement!;
  return host.querySelector('input[type="checkbox"], button[role="switch"]') as HTMLInputElement | HTMLButtonElement;
}
const isChecked = (control: HTMLInputElement | HTMLButtonElement) => (control as HTMLInputElement).type === 'checkbox' ? (control as HTMLInputElement).checked : control.getAttribute('aria-checked') === 'true';

async function renderView(rules: any[]) {
  const apiService = apiServiceWith(rules);
  const onToast = jest.fn();
  render(<RulesView apiService={apiService} onToast={onToast} />);
  await waitFor(() => expect(screen.getByText('Fired rule')).toBeTruthy());
  await waitFor(() => expect(apiService.fetchSystemCapabilities).toHaveBeenCalled());
  return { apiService, onToast };
}

describe('RulesView execution state and enabled-rule edits (step 12.3)', () => {
  test('the list and the runtime card read matchCount / lastFired the runtime wrote', async () => {
    await renderView([FIRED, DRAFT]);
    const firedRow = screen.getByText('Fired rule').closest('tr')!;
    expect(within(firedRow).getByText(/44 matched/).textContent).toMatch(/ago · 44 matched/);
    const draftRow = screen.getByText('Draft rule').closest('tr')!;
    expect(within(draftRow).getByText('Never')).toBeTruthy();
    expect(screen.getByTestId('wamAutomationRuleCounters').textContent).toContain('Rules fired: Fired rule (44 matched,');
  });

  test('an enabled rule can be edited and saved without a preview; the revision bump is announced', async () => {
    const { apiService, onToast } = await renderView([FIRED, DRAFT]);
    await waitFor(() => expect((screen.getByLabelText('Edit Fired rule') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Edit Fired rule'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Edit Fired rule' })).toBeTruthy());
    const nameInput = screen.getByPlaceholderText('Authentication failures per host') as HTMLInputElement;
    expect(nameInput.value).toBe('Fired rule');
    fireEvent.change(nameInput, { target: { value: 'Fired rule v2' } });
    fireEvent.click(screen.getByRole('tab', { name: '6. Preview' }));
    const control = enableSwitch();
    expect(isChecked(control)).toBe(true);
    expect(control.disabled).toBe(false);
    const save = screen.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    fireEvent.click(save);
    await waitFor(() => expect(apiService.updateRule).toHaveBeenCalledTimes(1));
    expect(apiService.updateRule.mock.calls[0][0]).toBe('r1');
    expect(apiService.updateRule.mock.calls[0][1]).toEqual(expect.objectContaining({ name: 'Fired rule v2', enabled: true }));
    expect(apiService.updateRule.mock.calls[0][2]).toEqual({ revision: 2, if_seq_no: 10, if_primary_term: 1 });
    expect(apiService.previewRule).not.toHaveBeenCalled();
    expect(onToast).toHaveBeenCalledWith('Rule updated', 'success', 'Revision 3 is live; the rule stays enabled.');
  });

  test('a disabled draft still needs a current preview before it can be enabled', async () => {
    const { apiService } = await renderView([FIRED, DRAFT]);
    await waitFor(() => expect((screen.getByLabelText('Edit Draft rule') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Edit Draft rule'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Edit Draft rule' })).toBeTruthy());
    fireEvent.click(screen.getByRole('tab', { name: '6. Preview' }));
    expect(screen.getByText('Activation gate not satisfied')).toBeTruthy();
    expect(enableSwitch().disabled).toBe(true);
    expect(screen.getByRole('button', { name: 'Save draft' })).toBeTruthy();
    expect(apiService.updateRule).not.toHaveBeenCalled();
  });
});

describe('RulesView enabled-rule editor guards (step 12.3 review fixes)', () => {
  /** The Basics-stage "Enabled" EuiSwitch control. */
  const basicsSwitch = (): HTMLInputElement | HTMLButtonElement => {
    const label = screen.getAllByText('Enabled').find((node) => node.closest('.euiSwitch'))!;
    const host = label.closest('.euiSwitch')!;
    return host.querySelector('input[type="checkbox"], button[role="switch"]') as HTMLInputElement | HTMLButtonElement;
  };
  const openFired = async (rules: any[]) => {
    const view = await renderView(rules);
    await waitFor(() => expect((screen.getByLabelText('Edit Fired rule') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Edit Fired rule'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Edit Fired rule' })).toBeTruthy());
    return view;
  };

  test('the Basics switch of an enabled rule can be turned off and back on without a preview', async () => {
    const { onToast, apiService } = await openFired([FIRED, DRAFT]);
    expect(screen.getByText(/This rule is enabled; switch it off to disable it on save/)).toBeTruthy();
    expect(isChecked(basicsSwitch())).toBe(true);
    fireEvent.click(basicsSwitch());
    await waitFor(() => expect(isChecked(basicsSwitch())).toBe(false));
    fireEvent.click(basicsSwitch());
    await waitFor(() => expect(isChecked(basicsSwitch())).toBe(true));
    expect(onToast).not.toHaveBeenCalledWith('Preview the current definition before enabling', 'primary');
    // Still on the Basics stage (the name field is rendered there), not bounced to the preview stage.
    expect(screen.getByPlaceholderText('Authentication failures per host')).toBeTruthy();
    expect(apiService.previewRule).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('tab', { name: '6. Preview' }));
    expect((screen.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement).disabled).toBe(false);
  });

  test('an entity-group 409 keeps the edits and shows the server reason instead of reloading the rule', async () => {
    const message = 'Disable and save the rule before changing entity groups, then save, preview, and enable the new definition.';
    const { apiService, onToast } = await openFired([FIRED, DRAFT]);
    apiService.updateRule.mockRejectedValueOnce({ body: { statusCode: 409, message } });
    const nameInput = screen.getByPlaceholderText('Authentication failures per host') as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: 'Fired rule v2' } });
    fireEvent.click(screen.getByRole('tab', { name: '6. Preview' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(onToast).toHaveBeenCalledWith('Failed to save rule', 'danger', message));
    expect(onToast).not.toHaveBeenCalledWith('Rule changed on the server', 'primary', expect.anything());
    expect(apiService.fetchRule).not.toHaveBeenCalled();
    // The editor is still open with the user's edit.
    fireEvent.click(screen.getByRole('tab', { name: '1. Basics' }));
    expect((screen.getByPlaceholderText('Authentication failures per host') as HTMLInputElement).value).toBe('Fired rule v2');
  });

  test('a stale-revision 409 still reloads the server copy', async () => {
    const { apiService, onToast } = await openFired([FIRED, DRAFT]);
    apiService.updateRule.mockRejectedValueOnce({ body: { statusCode: 409, message: 'Rule revision is stale.' } });
    fireEvent.click(screen.getByRole('tab', { name: '6. Preview' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(onToast).toHaveBeenCalledWith('Rule changed on the server', 'primary', expect.any(String)));
    expect(apiService.fetchRule).toHaveBeenCalledWith('r1');
  });
});

describe('RulesView run on existing records (v3.1)', () => {
  const GATE_OK = { precondition: { allowed: true, reason: null }, previewEstimate: { matchingAlerts: 42, lookbackHours: 24, truncated: false } };
  const run = (overrides: any = {}) => ({
    ruleId: 'r1', ruleRevision: 2, state: 'queued', hours: 6, windowFrom: FIRED_AT, windowTo: FIRED_AT, maxRecords: 2000, truncated: false,
    counts: { scanned: 0, matched: 0, alreadyQueued: 0, processed: 0, acted: 0, skipped: 0, failed: 0 },
    requestedBy: 'admin', requestedAt: FIRED_AT, startedAt: null, finishedAt: null, waiting: null, error: null,
    ...overrides,
  });
  const confirmButton = () => screen.getByTestId('confirmModalConfirmButton') as HTMLButtonElement;
  const open = async (status: any) => {
    const view = await renderView([FIRED, DRAFT]);
    view.apiService.fetchRuleBackfill = jest.fn(async () => status);
    view.apiService.startRuleBackfill = jest.fn(async () => ({ ...GATE_OK, run: run() }));
    await waitFor(() => expect((screen.getByLabelText('Run Fired rule on existing records') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Run Fired rule on existing records'));
    await waitFor(() => expect(view.apiService.fetchRuleBackfill).toHaveBeenCalledWith('r1'));
    return view;
  };

  test('the action is offered on an enabled rule only', async () => {
    await renderView([FIRED, DRAFT]);
    await waitFor(() => expect((screen.getByLabelText('Run Fired rule on existing records') as HTMLButtonElement).disabled).toBe(false));
    expect((screen.getByLabelText('Run Draft rule on existing records') as HTMLButtonElement).disabled).toBe(true);
  });

  test('explains the run, shows the preview estimate, and starts it for the chosen window after an explicit confirm', async () => {
    const { apiService } = await open({ ...GATE_OK, run: null });
    await waitFor(() => expect(confirmButton().disabled).toBe(false));
    expect(screen.getByText(/never acted on twice/)).toBeTruthy();
    expect(screen.getByText(/The last preview matched 42 records in 24 hours/)).toBeTruthy();
    expect(apiService.startRuleBackfill).not.toHaveBeenCalled();
    fireEvent.change(screen.getByTestId('wamRuleBackfillWindow'), { target: { value: '6' } });
    fireEvent.click(confirmButton());
    await waitFor(() => expect(apiService.startRuleBackfill).toHaveBeenCalledWith('r1', { hours: 6 }));
    await waitFor(() => expect(screen.getByTestId('wamRuleBackfillRun').textContent).toContain('Run queued'));
    // A run in progress cannot be started again.
    expect(confirmButton().disabled).toBe(true);
  });

  test('says why a rule cannot be run and keeps the confirm disabled', async () => {
    await open({ precondition: { allowed: false, reason: 'Preview the current rule definition first.' }, previewEstimate: null, run: null });
    await waitFor(() => expect(screen.getByTestId('wamRuleBackfillBlocked').textContent).toContain('Preview the current rule definition first.'));
    expect(confirmButton().disabled).toBe(true);
  });

  test('shows the result of the last run, including truncation, and does not keep polling a finished run', async () => {
    const { apiService } = await open({
      ...GATE_OK,
      run: run({ state: 'done', truncated: true, finishedAt: FIRED_AT, counts: { scanned: 2000, matched: 1990, alreadyQueued: 10, processed: 1990, acted: 1200, skipped: 790, failed: 0 } }),
    });
    await waitFor(() => expect(screen.getByTestId('wamRuleBackfillRun').textContent).toContain('Last run finished'));
    const text = screen.getByTestId('wamRuleBackfillRun').textContent!;
    expect(text).toContain('1,990 matched and queued');
    expect(text).toContain('1,200 acted on, 790 skipped');
    expect(text).toContain('10 were queued by an earlier run');
    expect(text).toContain('more matching records than the cap of 2,000');
    expect(confirmButton().disabled).toBe(false);
    expect(apiService.fetchRuleBackfill).toHaveBeenCalledTimes(1);
  });

  test('a refused start shows the server reason in the dialog', async () => {
    const { apiService } = await open({ ...GATE_OK, run: null });
    apiService.startRuleBackfill.mockRejectedValueOnce({ body: { statusCode: 409, message: 'A run on existing records is already in progress for this rule.' } });
    await waitFor(() => expect(confirmButton().disabled).toBe(false));
    fireEvent.click(confirmButton());
    await waitFor(() => expect(screen.getByText('A run on existing records is already in progress for this rule.')).toBeTruthy());
  });
});

describe('RulesView enrichment verdict condition (v3.1)', () => {
  const VERDICT = baseRule({ id: 'r3', name: 'Verdict rule', enabled: false, revision: 1, match: { enrichmentVerdicts: ['malicious'] } });
  const openMatch = async (autoEnabled: boolean) => {
    const apiService = apiServiceWith([FIRED, VERDICT]);
    apiService.fetchEnrichmentSettings = jest.fn(async () => ({ sources: [], auto: { enabled: autoEnabled } }));
    render(<RulesView apiService={apiService} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByText('Verdict rule')).toBeTruthy());
    await waitFor(() => expect((screen.getByLabelText('Edit Verdict rule') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByLabelText('Edit Verdict rule'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Edit Verdict rule' })).toBeTruthy());
    fireEvent.click(screen.getByRole('tab', { name: '2. Match' }));
    return apiService;
  };

  test('the Match stage shows the condition and warns while automatic enrichment is off', async () => {
    const apiService = await openMatch(false);
    expect(within(screen.getByTestId('wamRuleEnrichmentVerdicts')).getByText('malicious')).toBeTruthy();
    expect(screen.getByText(/evaluated once, when a lookup stores one/)).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId('wamRuleVerdictAutoOff')).toBeTruthy());
    expect(apiService.fetchEnrichmentSettings).toHaveBeenCalledTimes(1);
    // The condition is a match restriction: no "matches every alert" acknowledgement.
    expect(screen.queryByText('This definition matches every alert')).toBeNull();
  });

  test('no warning while automatic enrichment is on; a rule without the condition never asks', async () => {
    const apiService = await openMatch(true);
    await waitFor(() => expect(apiService.fetchEnrichmentSettings).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('wamRuleVerdictAutoOff')).toBeNull();
  });
});

describe('RulesView capabilities: rules.manage and automation.operate are separate', () => {
  const queueSwitch = () => {
    const label = screen.getByText('Process automation queue');
    const host = label.closest('.euiSwitch') || label.parentElement!;
    return host.querySelector('input[type="checkbox"], button[role="switch"]') as HTMLInputElement | HTMLButtonElement;
  };
  const newRule = () => screen.getAllByText('New rule')[0].closest('button') as HTMLButtonElement;

  async function renderWith(capabilities: string[]) {
    const apiService = apiServiceWith([FIRED, DRAFT]);
    apiService.fetchSystemCapabilities = jest.fn(async () => ({ capabilities, isPluginAdmin: false }));
    render(<RulesView apiService={apiService} onToast={jest.fn()} />);
    await waitFor(() => expect(screen.getByText('Fired rule')).toBeTruthy());
    await waitFor(() => expect(screen.getByText('Process automation queue')).toBeTruthy());
    return apiService;
  }

  test('a rule author without automation.operate edits rules but cannot touch the queue', async () => {
    await renderWith(['rules.manage']);
    await waitFor(() => expect(newRule().disabled).toBe(false));
    expect(queueSwitch().disabled).toBe(true);
    expect((screen.getByText('Save queue settings').closest('button') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByText(/read only for your role/)).toBeNull();
  });

  test('a queue operator without rules.manage runs the queue but cannot edit rules', async () => {
    await renderWith(['automation.operate']);
    await waitFor(() => expect(queueSwitch().disabled).toBe(false));
    expect(newRule().disabled).toBe(true);
    expect(screen.getByText(/read only for your role/)).toBeTruthy();
  });

  test('an analyst holds neither', async () => {
    await renderWith(['alerts.triage', 'cases.close']);
    await waitFor(() => expect(screen.getByText(/read only for your role/)).toBeTruthy());
    expect(newRule().disabled).toBe(true);
    expect(queueSwitch().disabled).toBe(true);
    expect(screen.getByText(/Operate the automation queue/)).toBeTruthy();
  });
});
