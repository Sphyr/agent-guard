import { describe, expect, it } from 'vitest';
import fixtureData from './fixtures/sphyr_parity_fixtures.json';

interface FixtureCase {
  id: string;
  request: {
    mthd: string;
    cat: string;
    dry_run?: boolean;
  };
  response: {
    status: number;
    ok: boolean;
    outcome: string;
    remediation?: {
      action: string;
      parameters?: {
        retry_after_ms?: number;
      };
    };
  };
  expected: {
    classification: string;
    should_retry: boolean;
    retry_after_ms: number | null;
    dry_run: boolean;
    write_path: boolean;
  };
}

function classifyOutcome(outcome: string): string {
  if (outcome === 'ALLOWED') {
    return 'allow';
  }
  if (outcome === 'BLOCKED') {
    return 'block';
  }
  if (outcome === 'DRY_RUN_BLOCKED' || outcome === 'PREFLIGHT_OK') {
    return 'dry_run';
  }
  if (outcome === 'RATE_LIMITED') {
    return 'retryable_error';
  }
  return 'non_retryable_error';
}

function shouldRetry(caseData: FixtureCase): boolean {
  if (caseData.response.status >= 500) {
    return true;
  }
  if (caseData.response.outcome === 'RATE_LIMITED') {
    return true;
  }
  return false;
}

function isWritePath(method: string, category: string): boolean {
  if (method !== 'POST' && method !== 'DELETE' && method !== 'PATCH' && method !== 'PUT') {
    return false;
  }
  return (
    category.includes('grant') ||
    category.includes('revoke') ||
    category.includes('create') ||
    category.includes('topup')
  );
}

describe('shared TS/Python parity fixtures', () => {
  it('validates fixture outcomes for parity behavior', () => {
    expect(Array.isArray(fixtureData.cases)).toBe(true);
    expect(fixtureData.cases.length).toBeGreaterThan(0);

    for (const testCase of fixtureData.cases) {
      expect(classifyOutcome(testCase.response.outcome)).toBe(testCase.expected.classification);
      expect(shouldRetry(testCase)).toBe(testCase.expected.should_retry);
      expect(testCase.response.remediation?.parameters?.retry_after_ms ?? null).toBe(testCase.expected.retry_after_ms);
      expect(Boolean(testCase.request.dry_run)).toBe(testCase.expected.dry_run);
      expect(isWritePath(testCase.request.mthd, testCase.request.cat)).toBe(testCase.expected.write_path);
    }
  });
});
