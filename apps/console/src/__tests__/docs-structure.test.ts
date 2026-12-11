/**
 * Behavioral tests for documentation structure requirements.
 *
 * QUICKSTART.md has exactly 5 numbered step headings, contains required
 *        sections, and contains NO credential interpolation in code blocks.
 *
 * AGENT_INTEGRATION.md "What agents get out of the box" section appears
 *        BEFORE "## 0. Setup", contains the three anti-patterns, and links to
 *        QUICKSTART.md.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// process.cwd() from the apps/console workspace = <repo root>/apps/console
const REPO_ROOT = resolve(process.cwd(), '../..');

function readDoc(relPath: string): string {
  return readFileSync(resolve(REPO_ROOT, relPath), 'utf-8');
}

// ---------------------------------------------------------------------------
// QUICKSTART.md structure
// ---------------------------------------------------------------------------
describe('QUICKSTART.md structure requirements', () => {
  let content: string;
  let lines: string[];

  // Load once before all tests in this describe block
  beforeAll(() => {
    content = readDoc('docs/QUICKSTART.md');
    lines = content.split('\n');
  });

  it('file exists and is non-empty', () => {
    expect(content.length).toBeGreaterThan(0);
  });

  it('contains exactly 5 "## Step N:" headings (Step 1 through Step 5)', () => {
    // Pattern: ## Step 1:  ## Step 2:  …  ## Step 5:
    const stepHeadings = lines.filter((l) => /^## Step [1-5]:/.test(l));
    expect(stepHeadings).toHaveLength(5);

    // Verify each step is present
    for (let n = 1; n <= 5; n++) {
      const found = lines.some((l) => l.startsWith(`## Step ${n}:`));
      expect(found, `Missing "## Step ${n}:" heading`).toBe(true);
    }
  });

  it('contains "What just happened" callout', () => {
    const match = lines.some((l) => l.includes('What just happened'));
    expect(match).toBe(true);
  });

  it('contains "Programmatic key provisioning" H2 section', () => {
    const match = lines.some((l) => l.includes('## Programmatic key provisioning'));
    expect(match).toBe(true);
  });

  it('contains no ${credential} template-literal interpolation in any code block', () => {
    // Check for ${credential} pattern anywhere
    const credInterpolation = content.includes('${credential}');
    expect(credInterpolation).toBe(false);
  });

  it('autoInstrument() call uses no-arg form (no `autoInstrument({` with credential arg)', () => {
    // Should not contain the old credential-arg call form
    const oldForm = content.includes('autoInstrument({');
    expect(oldForm).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// AGENT_INTEGRATION.md section ordering and content
// ---------------------------------------------------------------------------
describe('AGENT_INTEGRATION.md section ordering and content', () => {
  let content: string;
  let lines: string[];

  beforeAll(() => {
    content = readDoc('docs/AGENT_INTEGRATION.md');
    lines = content.split('\n');
  });

  it('file exists and is non-empty', () => {
    expect(content.length).toBeGreaterThan(0);
  });

  it('"## What agents get out of the box" section is present', () => {
    const match = lines.some((l) => l.includes('## What agents get out of the box'));
    expect(match).toBe(true);
  });

  it('"## 0. Setup" section is present', () => {
    const match = lines.some((l) => l.startsWith('## 0. Setup'));
    expect(match).toBe(true);
  });

  it('"What agents get out of the box" appears BEFORE "## 0. Setup" (section ordering)', () => {
    const valuePropsLineIndex = lines.findIndex((l) => l.includes('## What agents get out of the box'));
    const setupLineIndex = lines.findIndex((l) => l.startsWith('## 0. Setup'));

    // Both must exist
    expect(valuePropsLineIndex).toBeGreaterThanOrEqual(0);
    expect(setupLineIndex).toBeGreaterThanOrEqual(0);

    // The value-prop section must come before the setup section
    expect(valuePropsLineIndex).toBeLessThan(setupLineIndex);
  });

  it('contains "borrowed sessions" anti-pattern', () => {
    expect(content.includes('borrowed sessions')).toBe(true);
  });

  it('contains "shared service accounts" anti-pattern', () => {
    expect(content.includes('shared service accounts')).toBe(true);
  });

  it('contains "static unscoped keys" anti-pattern', () => {
    expect(content.includes('static unscoped keys')).toBe(true);
  });

  it('contains a link to QUICKSTART.md', () => {
    expect(content.includes('QUICKSTART.md')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// QUICKSTART.md curl example for POST /v1/console/keys
// ---------------------------------------------------------------------------
describe('QUICKSTART.md curl example for POST /v1/console/keys', () => {
  let content: string;
  let lines: string[];

  beforeAll(() => {
    content = readDoc('docs/QUICKSTART.md');
    lines = content.split('\n');
  });

  it('POST /v1/console/keys path is present in the curl example', () => {
    const match = lines.some((l) => l.includes('POST') && l.includes('/v1/console/keys'));
    expect(match, 'Expected "POST /v1/console/keys" path in curl example').toBe(true);
  });

  it("curl example includes -H 'Origin: https://console.sphyr.io'", () => {
    const match = lines.some((l) => l.includes('-H') && l.includes('Origin') && l.includes('console.sphyr.io'));
    expect(match, 'Expected "-H \'Origin: https://console.sphyr.io\'" in curl example').toBe(true);
  });

  it('CSRF note is present in the Programmatic key provisioning section', () => {
    const match = content.includes('CSRF');
    expect(match, 'Expected a CSRF note in the curl/provisioning section').toBe(true);
  });

  it('safe credential extraction pattern export SPHYR_CREDENTIAL= is shown', () => {
    // The pattern must appear as an assignment from jq output, not an inline literal
    const match = lines.some((l) => l.includes('export SPHYR_CREDENTIAL=') && l.includes('jq'));
    expect(match, 'Expected `export SPHYR_CREDENTIAL="$(jq -r .credential ...)"` safe extraction pattern').toBe(true);
  });
});
