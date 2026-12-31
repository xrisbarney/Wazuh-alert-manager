/**
 * @jest-environment jsdom
 */
import { clearQueueLink, queueLinkPath, readQueueLink, techniqueQuery } from './queue_link';

describe('queue deep link', () => {
  test('techniqueQuery quotes the id for the keyword field and escapes quotes', () => {
    expect(techniqueQuery('T1110')).toBe('rule.mitre.id:"T1110"');
    expect(techniqueQuery('T1136.001')).toBe('rule.mitre.id:"T1136.001"');
    expect(techniqueQuery('T1"x\\')).toBe('rule.mitre.id:"T1\\"x\\\\"');
  });

  test('queueLinkPath round-trips through readQueueLink', () => {
    const path = queueLinkPath({ q: techniqueQuery('T1136.001'), from: 'now-7d', to: 'now' });
    expect(path.startsWith('/app/wazuh-alert-manager?tab=alerts&')).toBe(true);
    expect(readQueueLink(path.slice(path.indexOf('?')))).toEqual({ q: 'rule.mitre.id:"T1136.001"', from: 'now-7d', to: 'now' });
    expect(queueLinkPath({ q: 'a', from: 'now-1d' })).toBe('/app/wazuh-alert-manager?tab=alerts&q=a');
  });

  test('readQueueLink takes a window only when both ends are date math or a date', () => {
    expect(readQueueLink('')).toEqual({});
    expect(readQueueLink('?tab=alerts&alert=abc')).toEqual({});
    expect(readQueueLink('?q=%20%20')).toEqual({});
    expect(readQueueLink('?q=x&from=now-30d%2Fd&to=now%2Fd')).toEqual({ q: 'x', from: 'now-30d/d', to: 'now/d' });
    expect(readQueueLink('?from=2026-11-14T00:00:00.000Z&to=2026-11-21T00:00:00.000Z')).toEqual({
      from: '2026-11-14T00:00:00.000Z',
      to: '2026-11-21T00:00:00.000Z',
    });
    expect(readQueueLink('?q=x&from=now-7d')).toEqual({ q: 'x' });
    expect(readQueueLink('?q=x&from=yesterday&to=now')).toEqual({ q: 'x' });
    expect(readQueueLink(`?q=${'a'.repeat(1001)}`)).toEqual({});
  });

  test('clearQueueLink drops only the link parameters from the address bar', () => {
    window.history.replaceState({}, '', '/app/wazuh-alert-manager?tab=alerts&q=x&from=now-7d&to=now&alert=abc');
    clearQueueLink();
    expect(window.location.search).toBe('?tab=alerts&alert=abc');
    clearQueueLink();
    expect(window.location.search).toBe('?tab=alerts&alert=abc');
  });
});
