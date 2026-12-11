// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Skill label format (lib/skill-label.ts). The rules for where a label may be set
 * (child keys only) and what it does in records are proved through the real pipeline
 * in tests/mcp/key-skills.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { SKILL_LABEL_MAX, SKILL_LABEL_RE, isValidSkillLabel } from '../../src/lib/skill-label';

describe('isValidSkillLabel', () => {
  it('accepts short names of letters, digits and . _ : -, starting with a letter or digit', () => {
    const good = ['pdf', 'frontend-design', 'plugin:skill', 'v2.reader_x', '9lives', 'a'.repeat(SKILL_LABEL_MAX)];
    expect(good).toHaveLength(6);
    for (const g of good) expect(isValidSkillLabel(g)).toBe(true);
  });

  it('refuses everything else, including non-strings', () => {
    const bad: unknown[] = [
      '',
      '-pdf',
      '.pdf',
      'has space',
      'a/b',
      'quo"te',
      'line\nbreak',
      'a'.repeat(SKILL_LABEL_MAX + 1),
      'ünicode',
      null,
      undefined,
      7,
      ['pdf'],
    ];
    expect(bad).toHaveLength(13);
    for (const b of bad) expect(isValidSkillLabel(b)).toBe(false);
  });

  it('the length limit and the pattern agree', () => {
    expect(SKILL_LABEL_MAX).toBe(64);
    expect(SKILL_LABEL_RE.test('a'.repeat(SKILL_LABEL_MAX))).toBe(true);
    expect(SKILL_LABEL_RE.test('a'.repeat(SKILL_LABEL_MAX + 1))).toBe(false);
  });
});
