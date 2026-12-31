import { shortRuleId } from './design';

describe('shortRuleId', () => {
  test('keeps a Wazuh 4.x numeric id as it is', () => {
    expect(shortRuleId('5710')).toBe('5710');
    expect(shortRuleId(5710)).toBe('5710');
  });

  test('cuts a Wazuh 5.0 UUID to its first block', () => {
    expect(shortRuleId('1e487526-76e8-52c4-8741-0119d86dfda1')).toBe('1e487526…');
  });

  test('is empty for a missing id', () => {
    expect(shortRuleId(undefined)).toBe('');
    expect(shortRuleId(null)).toBe('');
  });
});
